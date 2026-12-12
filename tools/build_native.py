"""Cross-compiles the native parts with Zig (pip install ziglang): 4 DLLs + Launcher.exe + uninstall.exe.
Usage: python tools/build_native.py <x86|x64|arm64> <outdir>"""
import subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NATIVE = ROOT / "native"
TARGETS = {"x86": "x86-windows-gnu", "x64": "x86_64-windows-gnu", "arm64": "aarch64-windows-gnu"}
COMMON = ["wa_crypto.c"]
DLLS = {  # output name -> (sources, extra libs)
    "Authenticator.dll": (["authenticator.c"], ["-lm"]),
    "Security.dll": (["security.c"], ["-lbcrypt"]),
    "bypass.dll": (["bypass.c"], []),
    "realtime.dll": (["realtime.c"], ["-lws2_32"]),
}
EXES = {  # output name -> (sources, libs)
    "Launcher.exe": (["launcher.c", "launcher.rc"], ["-lshell32", "-luser32"]),
    "uninstall.exe": (["uninstall.c", "uninstall.rc"], ["-lshell32", "-luser32", "-ladvapi32", "-lole32"]),
}


def zig(args):
    cmd = [sys.executable, "-m", "ziglang", "cc"] + args
    r = subprocess.run(cmd, cwd=NATIVE, capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(f"Zig failed:\n{' '.join(cmd)}\n{r.stdout}{r.stderr}")
    return r.stderr


def build(arch, outdir):
    t, out = TARGETS[arch], Path(outdir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    base = ["-target", t, "-O2", "-s", "-Wall"]
    for name, (src, libs) in DLLS.items():
        zig(base + ["-shared", "-o", str(out / name)] + src + COMMON + libs)
    for name, (src, libs) in EXES.items():
        zig(base + ["-Wl,--subsystem,windows", "-o", str(out / name)] + src + libs)
    for lib in out.glob("*.lib"):      # import libraries are not needed at run time
        lib.unlink()
    return sorted(p.name for p in out.iterdir())


if __name__ == "__main__":
    print(build(sys.argv[1], sys.argv[2]))
