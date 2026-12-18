/* TakeApart 双击启动器：拉起 vendor\python\pythonw.exe takeapart\desktop.py。
 * 重新编译（项目根目录执行，gcc 需在 PATH 中，或执行 build.ps1）：
 *   gcc -O2 -s -mwindows launcher\TakeApart.c -o TakeApart.exe -luser32
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <strsafe.h>

static void fail(const wchar_t *msg) {
    MessageBoxW(NULL, msg, L"TakeApart", MB_ICONERROR | MB_OK);
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR cmdLine, int nShow) {
    (void)hInst; (void)hPrev; (void)cmdLine; (void)nShow;

    wchar_t root[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, root, MAX_PATH);
    wchar_t *slash = (n > 0 && n < MAX_PATH) ? wcsrchr(root, L'\\') : NULL;
    if (!slash) {
        fail(L"无法定位程序目录。");
        return 1;
    }
    *slash = 0;

    wchar_t pythonw[MAX_PATH * 2], script[MAX_PATH * 2];
    if (FAILED(StringCchPrintfW(pythonw, MAX_PATH * 2,
                                L"%s\\vendor\\python\\pythonw.exe", root)) ||
        FAILED(StringCchPrintfW(script, MAX_PATH * 2,
                                L"%s\\takeapart\\desktop.py", root))) {
        fail(L"程序路径过长。");
        return 1;
    }
    if (GetFileAttributesW(pythonw) == INVALID_FILE_ATTRIBUTES ||
        GetFileAttributesW(script) == INVALID_FILE_ATTRIBUTES) {
        fail(L"TakeApart 目录不完整：缺少 vendor\\python\\pythonw.exe 或 takeapart\\desktop.py。\n"
             L"请确认整个 TakeApart 目录被完整复制。");
        return 1;
    }

    wchar_t cmd[MAX_PATH * 4 + 16];
    if (FAILED(StringCchPrintfW(cmd, MAX_PATH * 4 + 16,
                                L"\"%s\" \"%s\"", pythonw, script))) {
        fail(L"程序路径过长。");
        return 1;
    }

    STARTUPINFOW si = {0};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {0};
    if (!CreateProcessW(pythonw, cmd, NULL, NULL, FALSE,
                        CREATE_NO_WINDOW, NULL, root, &si, &pi)) {
        wchar_t msg[512];
        StringCchPrintfW(msg, 512,
                 L"启动失败（错误码 %lu）。\n可尝试双击 start.bat 查看错误信息。",
                 GetLastError());
        fail(msg);
        return 1;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
