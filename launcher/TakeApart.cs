// TakeApart 双击启动器（C#）：拉起 vendor\python\pythonw.exe takeapart\desktop.py。
// 只依赖 Windows 10/11 自带的 .NET Framework 4.x 编译器，无需安装 gcc / Visual Studio。
// 重新编译（项目根目录，PowerShell）：
//   & "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /target:winexe /optimize+ /codepage:65001 /r:System.dll /out:TakeApart.exe launcher\TakeApart.cs
// 或执行 build.ps1（init.ps1 也会自动编译）。
// 行为：首次运行若缺少 vendor\python 等运行环境，会在控制台窗口中自动执行 init.ps1，
//       初始化完成后启动桌面程序；已初始化时直接启动。
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;

static class Program
{
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);

    private static void Fail(string msg)
    {
        MessageBoxW(IntPtr.Zero, msg, "TakeApart", 0x10);
    }

    private static string Quote(string s)
    {
        return "\"" + s + "\"";
    }

    private static bool Ready(string root)
    {
        return File.Exists(Path.Combine(root, "vendor\\python\\pythonw.exe"))
            && Directory.Exists(Path.Combine(root, "vendor\\python\\Lib\\site-packages\\fastapi"))
            && File.Exists(Path.Combine(root, "vendor\\python\\Lib\\site-packages\\pypdf\\__init__.py"))
            && File.Exists(Path.Combine(root, "vendor\\python\\Lib\\site-packages\\pypdf-7.2.0.dist-info\\METADATA"))
            && File.Exists(Path.Combine(root, "takeapart\\desktop.py"));
    }

    [STAThread]
    private static int Main()
    {
        string root = AppDomain.CurrentDomain.BaseDirectory;
        if (string.IsNullOrEmpty(root))
        {
            Fail("无法定位程序目录。");
            return 1;
        }
        root = Path.GetFullPath(root).TrimEnd('\\');

        string script = Path.Combine(root, "takeapart\\desktop.py");
        if (!File.Exists(script))
        {
            Fail("TakeApart 目录不完整：缺少 takeapart\\desktop.py。\n请确认整个 TakeApart 目录被完整复制。");
            return 1;
        }

        if (!Ready(root))
        {
            string initPs1 = Path.Combine(root, "init.ps1");
            if (!File.Exists(initPs1))
            {
                Fail("TakeApart 运行环境尚未初始化，且缺少 init.ps1。\n请确认整个 TakeApart 目录被完整复制。");
                return 1;
            }
            try
            {
                ProcessStartInfo initInfo = new ProcessStartInfo();
                initInfo.FileName = "powershell.exe";
                initInfo.Arguments = "-NoProfile -ExecutionPolicy Bypass -File " + Quote(initPs1);
                initInfo.WorkingDirectory = root;
                initInfo.UseShellExecute = true;
                initInfo.WindowStyle = ProcessWindowStyle.Normal;
                Process initProc = Process.Start(initInfo);
                if (initProc == null)
                {
                    Fail("无法启动初始化脚本 init.ps1。");
                    return 1;
                }
                initProc.WaitForExit();
                if (initProc.ExitCode != 0 || !Ready(root))
                {
                    Fail("初始化未完成（退出码 " + initProc.ExitCode + "）。\n"
                        + "请查看初始化窗口中的错误信息，或双击 init.bat 重试。");
                    return 1;
                }
            }
            catch (Exception ex)
            {
                Fail("初始化启动失败：" + ex.Message + "\n可双击 init.bat 手动初始化。");
                return 1;
            }
        }

        string pythonw = Path.Combine(root, "vendor\\python\\pythonw.exe");
        try
        {
            ProcessStartInfo runInfo = new ProcessStartInfo();
            runInfo.FileName = pythonw;
            runInfo.Arguments = Quote(script);
            runInfo.WorkingDirectory = root;
            runInfo.UseShellExecute = false;
            runInfo.CreateNoWindow = true;
            Process.Start(runInfo);
        }
        catch (Exception ex)
        {
            Fail("启动失败：" + ex.Message + "\n可双击 start.bat 查看错误信息。");
            return 1;
        }
        return 0;
    }
}
