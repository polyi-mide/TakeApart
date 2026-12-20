"""本机密钥保护：Windows 下用 DPAPI（CryptProtectData）按当前用户加密。

密文以 ``dpapi:`` 前缀的 base64 存在 data/config.json 中，只有同一 Windows
账户能解密；非 Windows 或不支持的旧值原样返回，保持向后兼容。
换了 Windows 用户/电脑后密文无法解密，``unprotect`` 抛 ``DecryptError``，
由上层明确提示用户重新填写，而不是静默当成“未填写”。
"""

import base64
import os

PREFIX = "dpapi:"

if os.name == "nt":
    import ctypes
    from ctypes import wintypes

    class _DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p
    _ARG_TYPES = [
        ctypes.POINTER(_DATA_BLOB), ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DATA_BLOB),
    ]
    # 只在导入时绑定一次：DPAPI 每 900ms 会被状态轮询调用，重复创建 DLL/结构体对象会持续占内存
    _CRYPT_PROTECT = _crypt32.CryptProtectData
    _CRYPT_PROTECT.argtypes = _ARG_TYPES
    _CRYPT_PROTECT.restype = wintypes.BOOL
    _CRYPT_UNPROTECT = _crypt32.CryptUnprotectData
    _CRYPT_UNPROTECT.argtypes = _ARG_TYPES
    _CRYPT_UNPROTECT.restype = wintypes.BOOL


class DecryptError(RuntimeError):
    """DPAPI 密文无法用当前 Windows 用户解开（换了用户/电脑或密文损坏）。"""


def protect(text):
    text = str(text or "")
    if not text or text.startswith(PREFIX) or os.name != "nt":
        return text
    try:
        return PREFIX + base64.b64encode(_crypt(text, True)).decode("ascii")
    except Exception as e:
        # 绝不退回到明文落盘
        raise RuntimeError(f"API Key 加密失败（DPAPI）: {e}") from e


def unprotect(text):
    text = str(text or "")
    if not text.startswith(PREFIX) or os.name != "nt":
        return text
    try:
        return _crypt(text[len(PREFIX):], False)
    except Exception as e:
        raise DecryptError("密钥无法解密（可能更换了 Windows 用户或电脑，或密文损坏），请重新填写 API Key") from e


def _crypt(value, encrypt):
    if os.name != "nt":
        raise RuntimeError("DPAPI 仅在 Windows 上可用")
    raw = value.encode("utf-8") if encrypt else base64.b64decode(value)
    buf = ctypes.create_string_buffer(raw, len(raw)) if raw else ctypes.create_string_buffer(0)
    blob_in = _DATA_BLOB(len(raw), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = _DATA_BLOB()
    func = _CRYPT_PROTECT if encrypt else _CRYPT_UNPROTECT
    # CRYPTPROTECT_UI_FORBIDDEN = 0x1：后台服务里禁止弹窗
    ok = func(ctypes.byref(blob_in), None, None, None, None, 0x1, ctypes.byref(blob_out))
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        out = ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        _kernel32.LocalFree(blob_out.pbData)
    return out.decode("utf-8") if not encrypt else out
