"""Offline fscrypt v2 support using the bundled OpenSSL 3 EVP implementation.

The caller supplies an existing raw master key. No key files are discovered,
no keys are saved, and there is no HTTP parameter for secrets.
"""
import ctypes as ct
import functools
import hmac
import os
from pathlib import Path

if __name__ == "__main__" and not __package__:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    __package__ = "takeapart"

from .rootfs import UnsupportedRootfs, RootfsError


class _Param(ct.Structure):
    _fields_ = [("key", ct.c_char_p), ("type", ct.c_uint), ("data", ct.c_void_p),
                ("size", ct.c_size_t), ("returned", ct.c_size_t)]


@functools.lru_cache(maxsize=1)
def _openssl():
    path = Path(__file__).resolve().parents[1] / "vendor/python/libcrypto-3.dll"
    ptr, string, integer = ct.c_void_p, ct.c_char_p, ct.c_int
    try:
        lib = ct.CDLL(str(path) if os.name == "nt" else "libcrypto.so.3")
        for name, ret, args in (
            ("EVP_CIPHER_fetch", ptr, [ptr, string, string]),
            ("EVP_CIPHER_free", None, [ptr]),
            ("EVP_CIPHER_CTX_new", ptr, []),
            ("EVP_CIPHER_CTX_free", None, [ptr]),
            ("EVP_DecryptInit_ex2", integer, [ptr, ptr, string, string, ptr]),
            ("EVP_DecryptUpdate", integer, [ptr, ptr, ct.POINTER(integer), string, integer]),
            ("EVP_DecryptFinal_ex", integer, [ptr, ptr, ct.POINTER(integer)]),
        ):
            func = getattr(lib, name)
            func.restype, func.argtypes = ret, args
        return lib
    except (OSError, AttributeError) as exc:
        raise UnsupportedRootfs("解密需要 OpenSSL 3") from exc


def _decrypt(key, iv, raw, filename):
    if not 16 <= len(raw) <= 4096:
        raise RootfsError("UBIFS 密文长度无效")
    lib = _openssl()
    cipher = lib.EVP_CIPHER_fetch(None, b"AES-256-CBC-CTS" if filename else b"AES-256-XTS", None)
    ctx = lib.EVP_CIPHER_CTX_new()
    try:
        # Linux cts(cbc(aes)) uses CS3, including for full final blocks.
        mode = ct.create_string_buffer(b"CS3")
        params = (_Param * 2)(_Param(b"cts_mode", 4, ct.addressof(mode), 3, -1), _Param())
        buf = ct.create_string_buffer(len(raw) + 64)
        used, final = ct.c_int(), ct.c_int()
        if (not cipher or not ctx or len(key) != (32 if filename else 64) or len(iv) != 16
                or lib.EVP_DecryptInit_ex2(ctx, cipher, key, iv, params if filename else None) != 1
                or lib.EVP_DecryptUpdate(ctx, buf, ct.byref(used), raw, len(raw)) != 1
                or not 0 <= used.value <= len(raw)
                or lib.EVP_DecryptFinal_ex(ctx, ct.byref(buf, used.value), ct.byref(final)) != 1
                or used.value + final.value != len(raw)):
            raise RootfsError("OpenSSL 无法解密此 UBIFS 节点")
        return buf[:len(raw)]
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)
        lib.EVP_CIPHER_free(cipher)


class Policy:
    def __init__(self, master, context):
        if (len(context) != 40 or context[:3] != b"\x02\x01\x04" or context[3] & ~3
                or context[4:8] != bytes(4)):
            raise UnsupportedRootfs("仅支持 fscrypt v2 默认 AES-256-XTS/CTS 策略")
        if not isinstance(master, bytes) or len(master) != 64:
            raise RootfsError("需要 64 字节 fscrypt 主密钥")
        # RFC 5869 SHA-512. Both fscrypt v2 outputs fit one expansion block.
        prk = hmac.digest(bytes(64), master, "sha512")
        identifier = hmac.digest(prk, b"fscrypt\0\x01\x01", "sha512")[:16]
        if not hmac.compare_digest(identifier, context[8:24]):
            raise RootfsError("fscrypt 密钥标识不匹配")
        self.key = hmac.digest(prk, b"fscrypt\0\x02" + context[24:] + b"\x01", "sha512")

    def name(self, raw):
        return _decrypt(self.key[:32], bytes(16), raw, True).rstrip(b"\0")

    def block(self, raw, offset, compressed):
        if not 0 < compressed <= len(raw) or len(raw) % 16:
            raise RootfsError("加密 UBIFS 块长度无效")
        return _decrypt(self.key, (offset // 4096).to_bytes(16, "little"), raw, False)[:compressed]


def main():
    import argparse
    import sys
    from .firmware import extract_firmware, purge_firmware_outputs

    for _stream in (sys.stdout, sys.stderr):
        if _stream is not None:
            try:
                _stream.reconfigure(encoding="utf-8", errors="replace")
            except (AttributeError, OSError, ValueError):
                pass

    cli = argparse.ArgumentParser(description="本地只读提取 fscrypt v2 UBIFS；明文默认在命令结束时清理")
    cli.add_argument("image", type=Path, help="裸 UBIFS 镜像")
    cli.add_argument("--key-file", type=Path, required=True, help="已有的 64 字节二进制主密钥文件")
    cli.add_argument("--keep", action="store_true",
                     help="明确保留解包明文；默认命令结束时删除加密解包目录")
    args = cli.parse_args()
    if not args.key_file.is_file() or args.key_file.stat().st_size != 64:
        cli.error("密钥必须为 64 字节本地文件")
    with args.key_file.open("rb") as f:
        key = f.read(65)
    result = None
    try:
        result = extract_firmware(str(args.image), 0, "ubifs", fscrypt_key=key)
        suffix = "" if args.keep else "（命令结束后已清理，需保留请使用 --keep）"
        print(result["path"], result["note"], suffix)
    except (RuntimeError, OSError) as exc:
        cli.error(str(exc))
    finally:
        if result is not None:
            # Only remove the tree allocated by this invocation.  A GUI or a
            # second CLI may be using another sibling under data/fw.
            output_path = result.get("path") if isinstance(result, dict) else None
            if output_path:
                purge_firmware_outputs(keep=args.keep, target_path=output_path)


if __name__ == "__main__":
    main()
