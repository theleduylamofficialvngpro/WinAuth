/* Launcher.exe - the entry that appears in Windows Settings > Apps > Startup.
   Starts WinAuth.exe hidden in the tray when called with --startup, otherwise opens it normally. */
#include <windows.h>
#include <shellapi.h>
#include <wchar.h>

int WINAPI WinMain(HINSTANCE h, HINSTANCE p, LPSTR cmd, int show) {
    wchar_t self[MAX_PATH * 2], dir[MAX_PATH * 2], exe[MAX_PATH * 2], line[MAX_PATH * 4];
    int argc = 0, i, startup = 0; wchar_t **argv; wchar_t *slash;
    STARTUPINFOW si; PROCESS_INFORMATION pi;
    (void)h; (void)p; (void)cmd; (void)show;

    GetModuleFileNameW(NULL, self, MAX_PATH * 2);
    wcscpy(dir, self);
    slash = wcsrchr(dir, L'\\'); if (slash) *slash = 0;
    swprintf(exe, MAX_PATH * 2, L"%ls\\WinAuth.exe", dir);

    if (GetFileAttributesW(exe) == INVALID_FILE_ATTRIBUTES) {
        MessageBoxW(NULL, L"WinAuth.exe was not found next to Launcher.exe.\nPlease reinstall WinAuth.",
                    L"WinAuth Launcher", MB_ICONERROR | MB_OK);
        return 1;
    }
    argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    swprintf(line, MAX_PATH * 4, L"\"%ls\"", exe);
    for (i = 1; argv && i < argc; i++) {
        if (!wcscmp(argv[i], L"--startup")) { startup = 1; continue; }
        if (wcslen(line) + wcslen(argv[i]) + 4 < MAX_PATH * 4) { wcscat(line, L" \""); wcscat(line, argv[i]); wcscat(line, L"\""); }
    }
    if (startup) wcscat(line, L" --tray");
    if (argv) LocalFree(argv);

    ZeroMemory(&si, sizeof si); si.cb = sizeof si; ZeroMemory(&pi, sizeof pi);
    if (!CreateProcessW(exe, line, NULL, NULL, FALSE, 0, NULL, dir, &si, &pi)) {
        MessageBoxW(NULL, L"WinAuth could not be started.", L"WinAuth Launcher", MB_ICONERROR | MB_OK);
        return 2;
    }
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return 0;
}
