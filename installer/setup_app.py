"""WinAuth installer  (winauth_installer_x86.exe / _x64.exe / _ARM64.exe)

Installs to  C:\\Program Files\\WinAuth  :
    uninstall.exe  WinAuth.exe  Launcher.exe  Structure.txt
    bin\\ (Authenticator.dll Security.dll bypass.dll realtime.dll integrity.sha256 assets\\)
    backup\\   bypass\\

Command line:  --silent (or /S)   --dir <folder>   [--no-desktop --no-startmenu --startup --no-assoc]
"""
import hashlib
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from qtcompat import QtCore, QtGui, QtWidgets, Qt, make_app  # noqa: E402

VERSION = "3.0.0"
IS_WIN = sys.platform == "win32"
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\WinAuth"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
NO_WINDOW = 0x08000000 if IS_WIN else 0


def payload_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent)) / "payload"
    return Path(os.environ.get("WINAUTH_PAYLOAD") or Path(__file__).resolve().parent.parent / "payload")


def default_dir() -> str:
    pf = os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles") or r"C:\Program Files"
    return str(Path(pf) / "WinAuth") if IS_WIN else str(Path.home() / "WinAuth-test")


def is_admin() -> bool:
    if not IS_WIN:
        return True
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


class Options:
    def __init__(self, target=None, desktop=True, startmenu=True, startup=False, assoc=True):
        self.target, self.desktop, self.startmenu, self.startup, self.assoc = \
            target or default_dir(), desktop, startmenu, startup, assoc


def payload_files(payload: Path):
    skip = {"Structure.txt.tpl", "bypass_README.txt", "_example.json", "_example.conf", "LICENSE.txt", "arch.txt"}
    for p in sorted(payload.rglob("*")):
        if p.is_file() and p.relative_to(payload).as_posix() not in skip and p.parent != payload / "bypass_defaults":
            yield p


def payload_size(payload: Path) -> int:
    return sum(p.stat().st_size for p in payload_files(payload))


def arch_label(payload: Path) -> str:
    f = payload / "arch.txt"
    return f.read_text().strip() if f.exists() else "x64"


def ps_quote(s) -> str:
    return "'" + str(s).replace("'", "''") + "'"


def make_shortcut(lnk: Path, target: Path, workdir: Path, icon: Path, args=""):
    lnk.parent.mkdir(parents=True, exist_ok=True)
    script = ("$s=(New-Object -ComObject WScript.Shell).CreateShortcut(%s);$s.TargetPath=%s;"
              "$s.WorkingDirectory=%s;$s.IconLocation=%s;$s.Arguments=%s;$s.Save()"
              % (ps_quote(lnk), ps_quote(target), ps_quote(workdir), ps_quote(icon), ps_quote(args)))
    subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                   check=True, creationflags=NO_WINDOW, capture_output=True)


def special_dir(name: str) -> Path:
    """Public Desktop / common Start Menu\\Programs."""
    if name == "desktop":
        return Path(os.environ.get("PUBLIC", r"C:\Users\Public")) / "Desktop"
    return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Microsoft" / "Windows" / "Start Menu" / "Programs"


def write_integrity(bin_dir: Path):
    lines = []
    for p in sorted(bin_dir.glob("*.dll")):
        lines.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}")
    (bin_dir / "integrity.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


def perform_install(opts: Options, payload: Path, progress=lambda pct, msg: None):
    """Does the whole installation. Raises on failure. Registry / shortcuts / ACLs only on Windows."""
    target = Path(opts.target)
    files = list(payload_files(payload))
    total = max(sum(p.stat().st_size for p in files), 1)
    progress(1, "Preparing…")
    if IS_WIN:   # an old copy may be running and would lock its files
        for exe in ("WinAuth.exe", "Launcher.exe"):
            subprocess.run(["taskkill", "/F", "/T", "/IM", exe], creationflags=NO_WINDOW, capture_output=True)
        time.sleep(0.4)
    for d in ("", "bin", "bin/assets", "backup", "bypass"):
        (target / d).mkdir(parents=True, exist_ok=True)

    done = 0
    for src in files:
        rel = src.relative_to(payload)
        dest = target / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        progress(2 + int(60 * done / total), f"Copying {rel.as_posix()}")
        shutil.copy2(src, dest)
        done += src.stat().st_size

    progress(66, "Writing integrity checksums…")
    write_integrity(target / "bin")

    progress(70, "Writing Structure.txt…")
    tpl = (payload / "Structure.txt.tpl").read_text(encoding="utf-8")
    (target / "Structure.txt").write_text(
        tpl.format(version=VERSION, arch=arch_label(payload), date=time.strftime("%Y-%m-%d"), dir=str(target)),
        encoding="utf-8")

    progress(74, "Creating the bypass folder…")
    for name, out in (("bypass_README.txt", "README.txt"), ("_example.json", "_example.json"), ("_example.conf", "_example.conf")):
        if (payload / name).exists() and not (target / "bypass" / out).exists():
            shutil.copy2(payload / name, target / "bypass" / out)

    if IS_WIN:
        progress(78, "Setting folder permissions…")
        for d in ("backup", "bypass"):   # Program Files is read-only for normal users; these two must be writable
            subprocess.run(["icacls", str(target / d), "/grant", "*S-1-5-32-545:(OI)(CI)M", "/T", "/C", "/Q"],
                           creationflags=NO_WINDOW, capture_output=True)
        import winreg
        wow = winreg.KEY_WOW64_64KEY
        exe, launcher, icon = target / "WinAuth.exe", target / "Launcher.exe", target / "bin" / "assets" / "winauth.ico"

        progress(84, "Registering with Windows (Apps & features)…")
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, UNINSTALL_KEY, 0, winreg.KEY_WRITE | wow) as k:
            for name, val in (("DisplayName", "WinAuth"), ("DisplayVersion", VERSION), ("Publisher", "WinAuth"),
                              ("InstallLocation", str(target)), ("DisplayIcon", str(exe)),
                              ("UninstallString", f'"{target / "uninstall.exe"}"'),
                              ("QuietUninstallString", f'"{target / "uninstall.exe"}" /S'),
                              ("InstallDate", time.strftime("%Y%m%d"))):
                winreg.SetValueEx(k, name, 0, winreg.REG_SZ, val)
            winreg.SetValueEx(k, "NoModify", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(k, "NoRepair", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(k, "EstimatedSize", 0, winreg.REG_DWORD, int(total / 1024))

        if opts.assoc:
            progress(88, "Associating .authwin files…")
            for sub, val in ((r"Software\Classes\.authwin", "WinAuth.File"),
                             (r"Software\Classes\WinAuth.File", "WinAuth account file"),
                             (r"Software\Classes\WinAuth.File\DefaultIcon", str(icon)),
                             (r"Software\Classes\WinAuth.File\shell\open\command", f'"{exe}" "%1"')):
                with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, sub, 0, winreg.KEY_WRITE | wow) as k:
                    winreg.SetValueEx(k, "", 0, winreg.REG_SZ, val)
            try:
                import ctypes
                ctypes.windll.shell32.SHChangeNotify(0x08000000, 0, None, None)
            except Exception:
                pass

        progress(92, "Creating shortcuts…")
        if opts.desktop:
            make_shortcut(special_dir("desktop") / "WinAuth.lnk", exe, target, icon)
        if opts.startmenu:
            sm = special_dir("start") / "WinAuth"
            make_shortcut(sm / "WinAuth.lnk", exe, target, icon)
            make_shortcut(sm / "Uninstall WinAuth.lnk", target / "uninstall.exe", target,
                          target / "bin" / "assets" / "uninstall.ico")

        progress(96, "Startup entry (Launcher.exe)…")
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            if opts.startup:
                winreg.SetValueEx(k, "WinAuth", 0, winreg.REG_SZ, f'"{launcher}" --startup')
            else:
                try:
                    winreg.DeleteValue(k, "WinAuth")
                except FileNotFoundError:
                    pass
    progress(100, "Done")


# ============================================================ GUI
QSS = """
QWidget { color: #e8ebf7; font-family: "Segoe UI"; font-size: 14px; }
QLabel { background: transparent; }
QLabel#h1 { font-size: 26px; font-weight: 700; }
QLabel#h2 { font-size: 18px; font-weight: 700; }
QLabel#muted { color: #8b95b8; }
QLabel#warn { color: #ffb86b; }
QLabel#ok { color: #34d399; font-size: 15px; font-weight: 600; }
QLabel#err { color: #ff6b7a; }
QLabel#step { color: #6f7aa0; padding: 6px 10px; border-radius: 9px; }
QLabel#stepOn { color: white; background: rgba(255,255,255,24); padding: 6px 10px; border-radius: 9px; font-weight: 700; }
QLineEdit, QPlainTextEdit { background: rgba(255,255,255,12); border: 1px solid rgba(255,255,255,28);
    border-radius: 10px; padding: 9px 12px; selection-background-color: #4f8cff; }
QPlainTextEdit { font-family: Consolas, monospace; font-size: 12px; }
QLineEdit:focus { border: 1px solid #4f8cff; }
QPushButton { background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 #4f8cff, stop:1 #8b5cf6);
    border: none; border-radius: 11px; padding: 10px 24px; font-weight: 700; color: white; min-width: 84px; }
QPushButton:hover { background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 #6a9dff, stop:1 #9d75f8); }
QPushButton:disabled { background: rgba(255,255,255,16); color: #6f7aa0; }
QPushButton#ghost { background: rgba(255,255,255,16); color: #d5dbf2; font-weight: 600; }
QPushButton#ghost:hover { background: rgba(255,255,255,28); }
QCheckBox { spacing: 10px; padding: 3px 0; }
QCheckBox::indicator { width: 20px; height: 20px; border-radius: 6px; border: 1px solid #3a4468; background: rgba(255,255,255,10); }
QCheckBox::indicator:checked { background: #4f8cff; border: 1px solid #4f8cff; }
QProgressBar { background: rgba(255,255,255,18); border: none; border-radius: 7px; height: 14px; text-align: center; color: transparent; }
QProgressBar::chunk { border-radius: 7px; background: qlineargradient(x1:0,y1:0,x2:1,y2:0, stop:0 #4f8cff, stop:1 #8b5cf6); }
QScrollBar:vertical { background: transparent; width: 8px; }
QScrollBar::handle:vertical { background: rgba(255,255,255,40); border-radius: 4px; min-height: 30px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
"""
STEPS = ["Welcome", "License", "Options", "Install", "Finish"]


class Signals(QtCore.QObject):
    progress = QtCore.pyqtSignal(int, str)
    done = QtCore.pyqtSignal(bool, str)


class Setup(QtWidgets.QWidget):
    def __init__(self, payload: Path):
        super().__init__()
        self.payload, self.result_dir, self.installed = payload, None, False
        self.setWindowTitle(f"WinAuth {VERSION} Setup")
        self.setFixedSize(760, 520)
        self.sig = Signals()
        self.sig.progress.connect(self._on_progress)
        self.sig.done.connect(self._on_done)
        arch = arch_label(payload)

        root = QtWidgets.QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        side = QtWidgets.QWidget()
        side.setFixedWidth(210)
        sl = QtWidgets.QVBoxLayout(side)
        sl.setContentsMargins(22, 28, 16, 22)
        sl.setSpacing(4)
        logo = QtWidgets.QLabel()
        png = payload / "bin" / "assets" / "winauth.png"
        if png.exists():
            logo.setPixmap(QtGui.QPixmap(str(png)).scaled(64, 64, Qt.AspectRatioMode.KeepAspectRatio,
                                                          Qt.TransformationMode.SmoothTransformation))
        name = QtWidgets.QLabel("WinAuth")
        name.setObjectName("h2")
        ver = QtWidgets.QLabel(f"Version {VERSION} · {arch}")
        ver.setObjectName("muted")
        sl.addWidget(logo)
        sl.addSpacing(6)
        sl.addWidget(name)
        sl.addWidget(ver)
        sl.addSpacing(26)
        self.stepLabels = []
        for s in STEPS:
            l = QtWidgets.QLabel(s)
            l.setObjectName("step")
            self.stepLabels.append(l)
            sl.addWidget(l)
        sl.addStretch()
        root.addWidget(side)

        main = QtWidgets.QVBoxLayout()
        main.setContentsMargins(34, 30, 34, 22)
        self.stack = QtWidgets.QStackedWidget()
        self.stack.addWidget(self._page_welcome(arch))
        self.stack.addWidget(self._page_license())
        self.stack.addWidget(self._page_options())
        self.stack.addWidget(self._page_install())
        self.stack.addWidget(self._page_finish())
        main.addWidget(self.stack, 1)
        row = QtWidgets.QHBoxLayout()
        self.btnBack = QtWidgets.QPushButton("Back")
        self.btnBack.setObjectName("ghost")
        self.btnNext = QtWidgets.QPushButton("Next")
        self.btnCancel = QtWidgets.QPushButton("Cancel")
        self.btnCancel.setObjectName("ghost")
        row.addWidget(self.btnCancel)
        row.addStretch()
        row.addWidget(self.btnBack)
        row.addWidget(self.btnNext)
        main.addLayout(row)
        root.addLayout(main, 1)
        self.btnBack.clicked.connect(lambda: self.go(self.stack.currentIndex() - 1))
        self.btnNext.clicked.connect(self.next)
        self.btnCancel.clicked.connect(self.close)
        self.go(0)

    # ---- pages
    def _page_welcome(self, arch):
        w = QtWidgets.QWidget()
        l = QtWidgets.QVBoxLayout(w)
        h = QtWidgets.QLabel("Install WinAuth")
        h.setObjectName("h1")
        t = QtWidgets.QLabel(
            "A two-factor authenticator for Windows. No phone needed.\n\n"
            "•  Codes from your own PC (TOTP, 5–60 s lifetime, SHA1 / SHA256 / SHA512)\n"
            "•  Encrypted vault protected by your master password\n"
            "•  System-tray icon, auto-lock, automatic backups\n"
            "•  Drop .json / .conf / .authwin files into the bypass folder to add accounts\n"
            "•  Keeps correct time using network time (NTP)")
        t.setWordWrap(True)
        n = QtWidgets.QLabel(f"This installer is for {arch} Windows. It will ask for administrator permission "
                             "to write to Program Files.")
        n.setObjectName("muted")
        n.setWordWrap(True)
        l.addWidget(h)
        l.addSpacing(8)
        l.addWidget(t)
        l.addStretch()
        l.addWidget(n)
        return w

    def _page_license(self):
        w = QtWidgets.QWidget()
        l = QtWidgets.QVBoxLayout(w)
        h = QtWidgets.QLabel("License agreement")
        h.setObjectName("h1")
        sub = QtWidgets.QLabel("Please read the license below.")
        sub.setObjectName("muted")
        self.license = QtWidgets.QPlainTextEdit()
        self.license.setReadOnly(True)
        lic = self.payload / "LICENSE.txt"
        self.license.setPlainText(lic.read_text(encoding="utf-8") if lic.exists() else "License file missing.")
        self.accept = QtWidgets.QCheckBox("I accept the terms of the license agreement")
        self.accept.toggled.connect(lambda _=False: self._update_buttons())
        l.addWidget(h)
        l.addWidget(sub)
        l.addWidget(self.license, 1)
        l.addWidget(self.accept)
        return w

    def _page_options(self):
        w = QtWidgets.QWidget()
        l = QtWidgets.QVBoxLayout(w)
        h = QtWidgets.QLabel("Options")
        h.setObjectName("h1")
        self.path = QtWidgets.QLineEdit(default_dir())
        browse = QtWidgets.QPushButton("Browse…")
        browse.setObjectName("ghost")
        browse.clicked.connect(self._browse)
        pr = QtWidgets.QHBoxLayout()
        pr.addWidget(self.path, 1)
        pr.addWidget(browse)
        self.cDesktop = QtWidgets.QCheckBox("Create a desktop shortcut")
        self.cStart = QtWidgets.QCheckBox("Create Start Menu shortcuts")
        self.cStartup = QtWidgets.QCheckBox("Start WinAuth with Windows (Launcher.exe, hidden in the tray)")
        self.cAssoc = QtWidgets.QCheckBox("Open .authwin files with WinAuth")
        for c, on in ((self.cDesktop, True), (self.cStart, True), (self.cStartup, False), (self.cAssoc, True)):
            c.setChecked(on)
        size = payload_size(self.payload) / 1048576
        info = QtWidgets.QLabel(f"Needs about {size:.0f} MB. WinAuth keeps your accounts in %APPDATA%\\WinAuth and "
                                "creates the backup and bypass folders inside the install folder.")
        info.setObjectName("muted")
        info.setWordWrap(True)
        self.adminWarn = QtWidgets.QLabel("Not running as administrator — installing into Program Files will fail. "
                                          "Start the installer again with “Run as administrator”.")
        self.adminWarn.setObjectName("warn")
        self.adminWarn.setWordWrap(True)
        self.adminWarn.setVisible(not is_admin())
        l.addWidget(h)
        l.addSpacing(6)
        l.addWidget(QtWidgets.QLabel("Install folder"))
        l.addLayout(pr)
        l.addSpacing(8)
        for c in (self.cDesktop, self.cStart, self.cStartup, self.cAssoc):
            l.addWidget(c)
        l.addStretch()
        l.addWidget(info)
        l.addWidget(self.adminWarn)
        return w

    def _page_install(self):
        w = QtWidgets.QWidget()
        l = QtWidgets.QVBoxLayout(w)
        h = QtWidgets.QLabel("Installing…")
        h.setObjectName("h1")
        self.bar = QtWidgets.QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setTextVisible(False)
        self.status = QtWidgets.QLabel("")
        self.status.setObjectName("muted")
        l.addWidget(h)
        l.addStretch()
        l.addWidget(self.status)
        l.addWidget(self.bar)
        l.addStretch()
        return w

    def _page_finish(self):
        w = QtWidgets.QWidget()
        l = QtWidgets.QVBoxLayout(w)
        self.finishTitle = QtWidgets.QLabel("")
        self.finishTitle.setObjectName("h1")
        self.finishText = QtWidgets.QLabel("")
        self.finishText.setWordWrap(True)
        self.cLaunch = QtWidgets.QCheckBox("Launch WinAuth now")
        self.cLaunch.setChecked(True)
        l.addWidget(self.finishTitle)
        l.addSpacing(8)
        l.addWidget(self.finishText)
        l.addStretch()
        l.addWidget(self.cLaunch)
        return w

    # ---- navigation
    def paintEvent(self, _):
        p = QtGui.QPainter(self)
        g = QtGui.QLinearGradient(0, 0, 0, self.height())
        g.setColorAt(0, QtGui.QColor("#111530"))
        g.setColorAt(1, QtGui.QColor("#080b16"))
        p.fillRect(self.rect(), g)
        for cx, cy, rad, col, a in ((self.width() * .95, -20, 520, "#4f8cff", 70), (0, self.height() * 1.05, 420, "#8b5cf6", 55)):
            rg = QtGui.QRadialGradient(cx, cy, rad)
            c = QtGui.QColor(col)
            c.setAlpha(a)
            rg.setColorAt(0, c)
            c0 = QtGui.QColor(col)
            c0.setAlpha(0)
            rg.setColorAt(1, c0)
            p.fillRect(self.rect(), rg)
        p.fillRect(QtCore.QRect(0, 0, 210, self.height()), QtGui.QColor(0, 0, 0, 60))

    def _browse(self):
        d = QtWidgets.QFileDialog.getExistingDirectory(self, "Choose install folder", self.path.text())
        if d:
            self.path.setText(str(Path(d) / "WinAuth") if Path(d).name.lower() != "winauth" else d)

    def go(self, i):
        i = max(0, min(i, 4))
        self.stack.setCurrentIndex(i)
        for k, l in enumerate(self.stepLabels):
            l.setObjectName("stepOn" if k == i else "step")
            l.style().unpolish(l)
            l.style().polish(l)
        self._update_buttons()

    def _update_buttons(self):
        i = self.stack.currentIndex()
        self.btnBack.setVisible(i in (1, 2))
        self.btnCancel.setVisible(i < 3)
        self.btnNext.setEnabled(not (i == 1 and not self.accept.isChecked()) and i != 3)
        self.btnNext.setText({0: "Next", 1: "I Agree", 2: "Install", 3: "Installing…", 4: "Finish"}[i])
        if i == 3:
            self.btnBack.hide()
            self.btnCancel.hide()

    def options(self) -> Options:
        return Options(self.path.text().strip(), self.cDesktop.isChecked(), self.cStart.isChecked(),
                       self.cStartup.isChecked(), self.cAssoc.isChecked())

    def next(self):
        i = self.stack.currentIndex()
        if i == 2:
            target = Path(self.path.text().strip())
            if not str(target).strip() or target.name == "":
                return QtWidgets.QMessageBox.warning(self, "Install folder", "Please choose an install folder.")
            self.go(3)
            self.run_install()
        elif i == 4:
            self.close()
        else:
            self.go(i + 1)

    def run_install(self):
        opts = self.options()
        self.result_dir = Path(opts.target)

        def work():
            try:
                perform_install(opts, self.payload, lambda p, m: self.sig.progress.emit(p, m))
                self.sig.done.emit(True, "")
            except Exception as ex:   # shown on the last page
                self.sig.done.emit(False, f"{type(ex).__name__}: {ex}")
        threading.Thread(target=work, daemon=True).start()

    def _on_progress(self, pct, msg):
        self.bar.setValue(pct)
        self.status.setText(msg)

    def _on_done(self, ok, err):
        self.installed = ok
        if ok:
            self.finishTitle.setText("WinAuth is installed")
            self.finishText.setText(f"Installed to:\n{self.result_dir}\n\nOpen WinAuth from the tray icon "
                                    "(Show hidden icons) or the Start Menu. The first time, you create a master password.")
            self.finishText.setObjectName("")
        else:
            self.finishTitle.setText("Installation failed")
            self.finishText.setText(err + ("\n\nTip: run the installer as administrator." if not is_admin() else ""))
            self.finishText.setObjectName("err")
            self.cLaunch.setChecked(False)
            self.cLaunch.hide()
        self.finishText.style().unpolish(self.finishText)
        self.finishText.style().polish(self.finishText)
        self.go(4)

    def closeEvent(self, e):
        if self.installed and self.cLaunch.isChecked() and self.result_dir:
            exe = self.result_dir / "WinAuth.exe"
            try:   # explorer.exe starts it with the normal (non-elevated) user rights
                if IS_WIN and exe.exists():
                    subprocess.Popen(["explorer.exe", str(exe)])
            except OSError:
                pass
        super().closeEvent(e)


def cli_options(argv):
    o = Options()
    it = iter(argv)
    for a in it:
        if a == "--dir":
            o.target = next(it)
        elif a.startswith("/D="):
            o.target = a[3:]
        elif a == "--no-desktop":
            o.desktop = False
        elif a == "--no-startmenu":
            o.startmenu = False
        elif a == "--startup":
            o.startup = True
        elif a == "--no-assoc":
            o.assoc = False
    return o


def main():
    argv = sys.argv[1:]
    payload = payload_dir()
    if any(a.lower() in ("--silent", "/s") for a in argv):
        opts = cli_options(argv)
        perform_install(opts, payload, lambda p, m: print(f"[{p:3d}%] {m}"))
        return 0
    app = make_app(sys.argv)
    app.setStyleSheet(QSS)
    ico = payload / "bin" / "assets" / "installer.png"
    if ico.exists():
        app.setWindowIcon(QtGui.QIcon(str(ico)))
    w = Setup(payload)
    w.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
