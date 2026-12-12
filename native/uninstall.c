/* uninstall.exe - removes WinAuth (files, shortcuts, registry, startup entry, .authwin association).
   /S = silent (keeps your accounts and backups). */
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <wchar.h>

#define UNINST_KEY  L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\WinAuth"
#define RUN_KEY     L"Software\\Microsoft\\Windows\\CurrentVersion\\Run"

static int g_silent = 0;

static void del_key(HKEY root, const wchar_t *path) { RegDeleteTreeW(root, path); }
static void del_key64(HKEY root, const wchar_t *path) {
    HKEY p;   /* sub keys first (RegDeleteTreeW), then the key itself in the 64-bit registry view */
    if (RegOpenKeyExW(root, path, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &p) == ERROR_SUCCESS) {
        RegDeleteTreeW(p, NULL); RegCloseKey(p);
        RegDeleteKeyExW(root, path, KEY_WOW64_64KEY, 0);
    }
}
static void del_value(HKEY root, const wchar_t *path, const wchar_t *name) {
    HKEY k;
    if (RegOpenKeyExW(root, path, 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) { RegDeleteValueW(k, name); RegCloseKey(k); }
}

static void run_hidden(wchar_t *cmdline, int wait) {
    STARTUPINFOW si; PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESHOWWINDOW; si.wShowWindow = SW_HIDE;
    if (CreateProcessW(NULL, cmdline, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        if (wait) WaitForSingleObject(pi.hProcess, 8000);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
}

/* Recursively deletes a directory. Top-level entries listed in `keep` (NULL-terminated) are skipped. */
static void rm_tree(const wchar_t *dir, const wchar_t **keep, const wchar_t *skip_file) {
    wchar_t pat[MAX_PATH * 2], full[MAX_PATH * 2]; WIN32_FIND_DATAW fd; HANDLE h;
    swprintf(pat, MAX_PATH * 2, L"%ls\\*", dir);
    h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        int skip = 0, i;
        if (!wcscmp(fd.cFileName, L".") || !wcscmp(fd.cFileName, L"..")) continue;
        for (i = 0; keep && keep[i]; i++) if (!_wcsicmp(fd.cFileName, keep[i])) skip = 1;
        if (skip) continue;
        swprintf(full, MAX_PATH * 2, L"%ls\\%ls", dir, fd.cFileName);
        if (skip_file && !_wcsicmp(full, skip_file)) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) { /* never follow links */
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) RemoveDirectoryW(full); else DeleteFileW(full);
        } else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { rm_tree(full, NULL, NULL); RemoveDirectoryW(full); }
        else { SetFileAttributesW(full, FILE_ATTRIBUTE_NORMAL); DeleteFileW(full); }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static void rm_shortcut_dirs(void) {
    wchar_t p[MAX_PATH * 2]; int ids[] = { CSIDL_COMMON_DESKTOPDIRECTORY, CSIDL_DESKTOPDIRECTORY }, i;
    for (i = 0; i < 2; i++) {
        if (SHGetFolderPathW(NULL, ids[i], NULL, 0, p) == S_OK) { wcscat(p, L"\\WinAuth.lnk"); DeleteFileW(p); }
    }
    {
        int sm[] = { CSIDL_COMMON_PROGRAMS, CSIDL_PROGRAMS };
        for (i = 0; i < 2; i++) {
            if (SHGetFolderPathW(NULL, sm[i], NULL, 0, p) == S_OK) {
                wcscat(p, L"\\WinAuth"); rm_tree(p, NULL, NULL); RemoveDirectoryW(p);
            }
        }
    }
}

int WINAPI WinMain(HINSTANCE h, HINSTANCE pv, LPSTR cmd, int show) {
    wchar_t self[MAX_PATH * 2], dir[MAX_PATH * 2], appdata[MAX_PATH * 2], tmp[MAX_PATH * 4], *slash;
    int argc = 0, i, wipe = 0; wchar_t **argv; const wchar_t *keep[] = { L"backup", L"bypass", NULL };
    (void)h; (void)pv; (void)cmd; (void)show;

    argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    for (i = 1; argv && i < argc; i++) if (!_wcsicmp(argv[i], L"/S") || !_wcsicmp(argv[i], L"-S")) g_silent = 1;
    if (argv) LocalFree(argv);

    GetModuleFileNameW(NULL, self, MAX_PATH * 2);
    wcscpy(dir, self); slash = wcsrchr(dir, L'\\'); if (slash) *slash = 0;
    /* safety: only ever delete a folder that really is a WinAuth install */
    swprintf(tmp, MAX_PATH * 4, L"%ls\\WinAuth.exe", dir);
    if (GetFileAttributesW(tmp) == INVALID_FILE_ATTRIBUTES) {
        if (!g_silent) MessageBoxW(NULL, L"WinAuth.exe was not found here. Nothing was removed.", L"WinAuth Uninstall", MB_ICONERROR);
        return 1;
    }

    if (!g_silent) {
        if (MessageBoxW(NULL, L"Do you want to uninstall WinAuth?", L"WinAuth Uninstall", MB_YESNO | MB_ICONQUESTION) != IDYES) return 0;
        wipe = MessageBoxW(NULL,
            L"Also delete your saved accounts, backups and imported files?\n\n"
            L"Choose No to keep them (you can reinstall WinAuth later and continue).\n"
            L"Choose Yes to remove everything. This cannot be undone.",
            L"WinAuth Uninstall", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES;
    }

    wcscpy(tmp, L"taskkill /F /T /IM WinAuth.exe"); run_hidden(tmp, 1);
    wcscpy(tmp, L"taskkill /F /T /IM Launcher.exe"); run_hidden(tmp, 1);
    Sleep(400);

    /* registry */
    del_key64(HKEY_LOCAL_MACHINE, UNINST_KEY);
    del_value(HKEY_CURRENT_USER, RUN_KEY, L"WinAuth");
    del_value(HKEY_LOCAL_MACHINE, RUN_KEY, L"WinAuth");
    del_key64(HKEY_LOCAL_MACHINE, L"Software\\Classes\\.authwin");
    del_key64(HKEY_LOCAL_MACHINE, L"Software\\Classes\\WinAuth.File");
    del_key(HKEY_CURRENT_USER, L"Software\\Classes\\.authwin");
    del_key(HKEY_CURRENT_USER, L"Software\\Classes\\WinAuth.File");
    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, NULL, NULL);
    rm_shortcut_dirs();

    if (wipe) {
        if (GetEnvironmentVariableW(L"APPDATA", appdata, MAX_PATH * 2)) {
            swprintf(tmp, MAX_PATH * 4, L"%ls\\WinAuth", appdata); rm_tree(tmp, NULL, NULL); RemoveDirectoryW(tmp);
        }
        rm_tree(dir, NULL, self);
    } else {
        rm_tree(dir, keep, self);
    }

    /* delete ourselves and the (now empty) folder once this process has exited */
    swprintf(tmp, MAX_PATH * 4,
             L"cmd.exe /c ping 127.0.0.1 -n 3 >nul & del /f /q \"%ls\" & rmdir \"%ls\"", self, dir);
    run_hidden(tmp, 0);

    if (!g_silent) MessageBoxW(NULL, wipe ? L"WinAuth was removed completely." :
        L"WinAuth was removed. Your accounts and backups were kept.", L"WinAuth Uninstall", MB_ICONINFORMATION);
    return 0;
}
