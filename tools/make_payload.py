"""Assembles the installer payload folder:
payload/ WinAuth.exe Launcher.exe uninstall.exe  bin/(4 DLLs, assets/)  + templates for the installer."""
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def assemble(arch: str, native_dir: Path, winauth_exe: Path, out: Path):
    if out.exists():
        shutil.rmtree(out)
    (out / "bin" / "assets").mkdir(parents=True)
    shutil.copy2(winauth_exe, out / "WinAuth.exe")
    for n in ("Launcher.exe", "uninstall.exe"):
        shutil.copy2(native_dir / n, out / n)
    for n in ("Authenticator.dll", "Security.dll", "bypass.dll", "realtime.dll"):
        shutil.copy2(native_dir / n, out / "bin" / n)
    for f in (ROOT / "assets").iterdir():
        if f.suffix in (".ico", ".png"):
            shutil.copy2(f, out / "bin" / "assets" / f.name)
    for f in ("LICENSE.txt", "Structure.txt.tpl", "bypass_README.txt", "_example.json", "_example.conf"):
        shutil.copy2(ROOT / "installer" / f, out / f)
    (out / "arch.txt").write_text({"x86": "x86", "x64": "x64", "arm64": "ARM64", "amd64": "AMD64"}[arch])
    return out


if __name__ == "__main__":
    print(assemble(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]), Path(sys.argv[4])))
