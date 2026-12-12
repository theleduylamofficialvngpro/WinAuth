# CLAUDE.md

Guidance for Claude Code when working in this repository.

## Project

**WinAuth** is a Windows desktop authenticator (TOTP, RFC 6238) that works without a phone. Python + Qt UI, native C DLLs, encrypted vault, shipped as per-architecture installers (`winauth_installer_x64.exe`, `_x86.exe`, `_AMD64.exe`, `_ARM64.exe`).

## Layout

```
authenticator.py     main app: UI, tray, single-instance, backup, bypass folder watcher
authcore.py          TOTP, Vault (AES-256-GCM + scrypt), otpauth / Google migration import, QR decode, NTP
importer.py          reads and validates .json / .conf / .authwin (all-or-nothing)
native.py            ctypes loader for the DLLs, with Python fallbacks
qtcompat.py          PyQt6 / PyQt5 shim (x86 build uses Qt5)
server_example.py    example 2FA verification server
native/              C sources: Authenticator, Security, bypass, realtime DLLs, Launcher.exe, uninstall.exe
installer/           PyQt installer wizard, LICENSE.txt, Structure.txt template, bypass examples
tools/               build_native.py, make_payload.py, make_icons.py, build_one.bat
build.py             orchestrates native -> WinAuth.exe -> payload -> installer
prebuilt/            prebuilt native binaries (fallback if Zig fails)
docs/                README images
```

## Commands

- Run from source: `run.bat` (or `python authenticator.py`)
- Build installers (Windows, same-arch Python): `build_x64.bat`, `build_x86.bat`, `build_AMD64.bat`, `build_ARM64.bat`, `build_all.bat`
- Native modules only: `python tools/build_native.py` (cross-compiles with Zig: `pip install ziglang`)
- Force Qt5 for testing: set `WINAUTH_QT=5`
- CI: `.github/workflows/build-exe.yml` (matrix x64, amd64, x86, arm64)

## Rules that must not break

- Never store the master password or secrets in plaintext. Vault file is `%APPDATA%\WinAuth\vault.bin` (magic `WAV1`); backups use magic `WAB1`.
- `.authwin` exports contain **unencrypted** secrets. Keep the export warning in the UI.
- Importer is **all-or-nothing**: if any problem is found in a file, import nothing from it and report every problem (also to `bypass\errors.txt`).
- Required bypass fields: Issuer and Secret. Defaults: SHA1, 6 digits, 30 s. Allowed: SHA1/SHA256/SHA512, digits 6-8, period 5-60 s.
- Auto-backup happens only when a new account is added; the newest 30 are kept.
- `Security.dll` verifies `bin\integrity.sha256`; a modified DLL must not be loaded. Missing DLL -> use the Python fallback.
- Keep PyQt6 and PyQt5 both working (go through `qtcompat.py`, no direct `PyQt6` imports in app code).
- Native C: keep RFC 6238 vectors (SHA1/256/512) passing; no third-party crypto libraries.
- Installer files and folder names follow `installer/Structure.txt.tpl`; update it if the install layout changes.

## Testing notes

- Verify TOTP against RFC 6238 test vectors and against Python `hmac` for random keys.
- Test the app headless with `QT_QPA_PLATFORM=offscreen` on both Qt6 and Qt5.
- Not covered by automated tests: real Windows registry, shortcuts, `icacls`, `Launcher.exe` and `uninstall.exe` behaviour. Test these on a real Windows machine after changes.

## Style

- Python 3.10+, type hints where cheap, no new dependencies without a reason.
- UI text is English. Keep the README and docs in English.
- Do not commit build outputs (`build/`, `dist/`, `payload/`, `__pycache__/`).
