# 启动排错

[返回首页](../README.md) · [English](#english)

以下命令均在项目根目录的 PowerShell 中执行。

### 下载中断或初始化失败

双击 [init.bat](../init.bat) 重试，已就绪的组件会跳过。若同一组件反复失败，记录第一条错误和下载地址，检查网络、代理和镜像配置。若提示校验值不匹配，请停止安装并核对来源。

### 桌面窗口打不开

在 Windows 的“已安装的应用”中查找 Microsoft Edge WebView2 Runtime。若缺失，安装后重试 [start.bat](../start.bat)。若依赖已装好，可运行 `.\vendor\python\python.exe run.py` 尝试[浏览器模式](../run.py)。若浏览器能打开，优先排查 WebView2 和桌面窗口。关闭浏览器后，在终端按 `Ctrl+C` 停止服务。

### 找不到解包结果或分析数据库

源码检出默认把运行数据放在 `%LOCALAPPDATA%\TakeApart\data`。便携包使用包内 `data\`。设置 `TAKEAPART_DATA_DIR` 后，固件解包、Ghidra 工程、报告和助手会话都会使用该绝对路径。旧项目目录下的 `data\` 不会自动搬移，升级前请自行备份或显式设置该变量继续使用旧目录。

### 能启动，但静态分析不可用

精简便携包可能省略 Ghidra 和 JDK。运行以下命令检查[初始化脚本](../init.ps1)使用的三个路径。

```powershell
Test-Path .\vendor\ghidra\support\analyzeHeadless.bat
Test-Path .\vendor\jdk\bin\java.exe
Test-Path .\vendor\python\Lib\site-packages\pyghidra
```

任一结果为 `False` 时，联网运行 `.\init.bat` 补齐，完成后重启程序。全部为 `True` 只说明这些路径存在。如果仍失败，请记录打开目标时的错误和文件格式。

### 找不到可用端口

[桌面启动器](../takeapart/desktop.py)会依次尝试本机 8721–8750 端口。先关闭自己重复打开的实例。运行 `Get-NetTCPConnection -State Listen -LocalPort (8721..8750) -ErrorAction SilentlyContinue` 查看监听端口及进程号。若没有监听记录，检查系统端口保留和本机安全策略。可用 `.\vendor\python\python.exe run.py --port 8900` 从另一个端口开始尝试浏览器模式。无需对外开放端口。

### UBIFS 提示密钥标识不匹配或没有提取文件

先确认输入为裸 UBIFS 卷。对于 UBI 镜像，先提取对应卷。若 `files=0`，请查看 `note`，区分加密目录被跳过、空目录和镜像不完整。标识不匹配时，请向固件提供方核对对应卷的 64 字节二进制主密钥及策略，参见[离线提取说明](security.md#固件解密与明文留存)。

### 反馈问题

仍有问题时，请在 [Issues](https://github.com/polyi-mide/TakeApart/issues) 附上版本或提交号、Windows 版本、启动方式和脱敏后的首条错误。请勿附上带令牌的地址、密钥、私有固件或完整配置。

## English

[Back to the README](../README.en.md)

Run the commands below in PowerShell from the project root.

### Download or setup failed

Retry [init.bat](../init.bat). It skips ready components. If the same download keeps failing, note the first error and URL. Check connectivity, proxy and mirror settings. Stop and verify the source on a checksum mismatch.

### The desktop window fails to open

Look for Microsoft Edge WebView2 Runtime in Windows Installed Apps. Install it if missing and retry [start.bat](../start.bat). Once dependencies are ready, try [browser mode](../run.py) with `.\vendor\python\python.exe run.py`. If that works, check WebView2 and the desktop window first. Close the browser and press `Ctrl+C` in the terminal to stop the service.

### Extracted files or analysis databases are missing

A source checkout stores runtime data in `%LOCALAPPDATA%\TakeApart\data` by default. Portable bundles use their bundled `data\` directory. Set `TAKEAPART_DATA_DIR` to an absolute path to make firmware extraction, Ghidra projects, reports and assistant sessions use a managed location. The old project-local `data\` directory is not migrated automatically. Back it up or set the variable explicitly before upgrading.

### The app opens but static analysis is unavailable

A smaller portable package may omit Ghidra and the JDK. Check the three paths used by the [setup script](../init.ps1).

```powershell
Test-Path .\vendor\ghidra\support\analyzeHeadless.bat
Test-Path .\vendor\jdk\bin\java.exe
Test-Path .\vendor\python\Lib\site-packages\pyghidra
```

If any result is `False`, run `.\init.bat` online and restart the app. Three `True` results only confirm the paths exist. If analysis still fails, record the error and target file format.

### No port available

The [desktop launcher](../takeapart/desktop.py) tries local ports 8721–8750. Close duplicate instances. Run `Get-NetTCPConnection -State Listen -LocalPort (8721..8750) -ErrorAction SilentlyContinue` to see listening ports and process IDs. If none appear, check reserved ports and local security policies. Try browser mode starting at another port with `.\vendor\python\python.exe run.py --port 8900`. Keep the service on loopback.

### UBIFS key identifier mismatch or no files

Use a raw UBIFS volume. Extract the volume first if the input is UBI. For `files=0`, check `note` for skipped encrypted directories or incomplete data. An empty tree can also yield zero files. For a key mismatch, confirm the volume, policy and 64-byte binary master key with the firmware provider. See [offline extraction](security.md#firmware-decryption-and-plaintext).

### Reporting an issue

When [filing an issue](https://github.com/polyi-mide/TakeApart/issues), include the release or commit, Windows version, launch method and first redacted error. Remove token-bearing URLs, keys, private firmware and full configuration files.
