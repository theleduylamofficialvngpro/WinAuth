r"""Builds winauth_installer_<arch>.exe for the architecture of the Python that runs this script.

    py -3-64  build.py x64        ->  dist\winauth_installer_x64.exe
    py -3-32  build.py x86        ->  dist\winauth_installer_x86.exe     (32-bit Python, uses PyQt5)
    py -3-arm64 build.py arm64    ->  dist\winauth_installer_ARM64.exe   (ARM64 Python)
    py -3-64  build.py amd64      ->  dist\winauth_installer_AMD64.exe   (same as x64, different file name)
or just run build_all.bat, which tries all three."""
import os
import platform
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
ARCHES = {  # arch -> (sysconfig platform, requirements, installer name)
    "x86": ("win32", "requirements-qt5.txt", "winauth_installer_x86.exe"),
    "x64": ("win-amd64", "requirements-qt6.txt", "winauth_installer_x64.exe"),
    "arm64": ("win-arm64", "requirements-qt6.txt", "winauth_installer_ARM64.exe"),
    "amd64": ("win-amd64", "requirements-qt6.txt", "winauth_installer_AMD64.exe"),   # same CPU as x64, own file name
}
NATIVE_ARCH = {"amd64": "x64"}          # AMD64 uses the x64 native modules


def run(cmd, **kw):
    print("\n>", " ".join(str(c) for c in cmd))
    subprocess.run([str(c) for c in cmd], check=True, **kw)


def pyinstaller(name, script, icon, work, dist, extra=()):
    run([sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile", "--windowed",
         "--name", name, "--icon", ROOT / "assets" / icon, "--paths", ROOT,
         "--workpath", work, "--distpath", dist, "--specpath", work, *extra, script])


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ARCHES:
        sys.exit(__doc__)
    arch = sys.argv[1]
    plat, req, out_name = ARCHES[arch]
    if sys.platform != "win32":
        sys.exit("Build on Windows (the app and installer are Windows programs).")
    if sysconfig.get_platform() != plat:
        sys.exit(f"This Python is '{sysconfig.get_platform()}' but the {arch} build needs a '{plat}' Python "
                 f"(machine: {platform.machine()}). Install that Python from python.org and run it with the py launcher.")
    work, dist = ROOT / "build" / arch, ROOT / "dist"
    native_dir, payload = work / "native", work / "payload"
    work.mkdir(parents=True, exist_ok=True)
    dist.mkdir(exist_ok=True)

    run([sys.executable, "-m", "pip", "install", "--upgrade", "pip"])
    run([sys.executable, "-m", "pip", "install", "-r", ROOT / req, "pyinstaller", "ziglang"])

    print("\n== 1/4 native modules (4 DLL + Launcher.exe + uninstall.exe)")
    try:
        from build_native import build
        build(NATIVE_ARCH.get(arch, arch), native_dir)
    except BaseException as ex:                      # Zig unavailable -> use the pre-built binaries shipped with the project
        prebuilt = ROOT / "prebuilt" / NATIVE_ARCH.get(arch, arch)
        if not prebuilt.is_dir():
            raise
        print(f"   Zig build failed ({ex}); using {prebuilt}")
        shutil.rmtree(native_dir, ignore_errors=True)
        shutil.copytree(prebuilt, native_dir)

    other_qt = "PyQt5" if "qt6" in req else "PyQt6"       # keep the unused Qt out of the exe
    print("\n== 2/4 WinAuth.exe")
    pyinstaller("WinAuth", ROOT / "authenticator.py", "winauth.ico", work / "pyi_app", work / "app",
                extra=["--collect-all", "zxingcpp", "--exclude-module", other_qt])

    print("\n== 3/4 payload")
    from make_payload import assemble
    assemble(arch, native_dir, work / "app" / "WinAuth.exe", payload)

    print("\n== 4/4 installer")
    pyinstaller(out_name[:-4], ROOT / "installer" / "setup_app.py", "installer.ico", work / "pyi_setup", dist,
                extra=["--uac-admin", "--add-data", f"{payload}{os.pathsep}payload", "--exclude-module", other_qt])
    print(f"\nDONE  ->  {dist / out_name}")


if __name__ == "__main__":
    main()
