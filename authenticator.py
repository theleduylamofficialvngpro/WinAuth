"""WinAuth - a desktop Authenticator (TOTP) for Windows. No phone required."""
import hashlib
import math
import os
import sys
import threading
import time
from pathlib import Path

import numpy as np
from qtcompat import QtCore, QtGui, QtWidgets, Qt, event_pos, make_app
QRectF = QtCore.QRectF

import authcore as core
import importer
import native as native_mod

DATA_DIR = Path(os.environ.get("APPDATA", Path.home())) / "WinAuth"
FROZEN = bool(getattr(sys, "frozen", False))
BASE_DIR = Path(sys.executable).resolve().parent if FROZEN else Path(__file__).resolve().parent


def writable_dir(name):
    """<install dir>\\backup or \\bypass when installed (the installer makes them writable for Users);
    otherwise %APPDATA%\\WinAuth\\<name>."""
    for base in ((BASE_DIR, DATA_DIR) if FROZEN else (DATA_DIR,)):
        d = base / name
        try:
            d.mkdir(parents=True, exist_ok=True)
            probe = d / ".write_test"
            probe.write_text("x")
            probe.unlink()
            return d
        except OSError:
            continue
    return DATA_DIR / name


def load_native():
    bin_dir = os.environ.get("WINAUTH_NATIVE_DIR") or (BASE_DIR / "bin")
    nat = native_mod.Native(bin_dir if Path(bin_dir).is_dir() else None)
    problems = verify_integrity(nat, Path(bin_dir)) if nat.lib else []
    return nat, problems


def verify_integrity(nat, bin_dir):
    """Compares bin\\*.dll with bin\\integrity.sha256 (written by the installer) using Security.dll."""
    manifest = bin_dir / "integrity.sha256"
    if not manifest.exists() or not nat.has("Security"):
        return []
    bad = []
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if "  " not in line:
            continue
        digest, name = line.split("  ", 1)
        mod = name.rsplit(".", 1)[0]
        try:
            ok = nat.sha256_file(bin_dir / name).lower() == digest.strip().lower()
        except OSError:
            ok = False
        if not ok:
            bad.append(name)
            if mod in nat.lib:
                nat.lib.pop(mod)
                nat.problems[mod] = "file was modified or is damaged (checksum mismatch)"
    return bad

ACCENTS = {
    "Blue": ("#4f8cff", "#8b5cf6"),
    "Emerald": ("#10b981", "#06b6d4"),
    "Rose": ("#f43f5e", "#f97316"),
    "Amber": ("#f59e0b", "#ef4444"),
    "Violet": ("#a855f7", "#ec4899"),
}
AVATARS = [("#4f8cff", "#8b5cf6"), ("#10b981", "#06b6d4"), ("#f43f5e", "#f97316"),
           ("#f59e0b", "#ef4444"), ("#a855f7", "#ec4899"), ("#14b8a6", "#3b82f6"),
           ("#eab308", "#22c55e"), ("#6366f1", "#0ea5e9")]
BG0, BG1 = "#080b16", "#111530"
THEME = {"c1": ACCENTS["Blue"][0], "c2": ACCENTS["Blue"][1]}

QSS = """
QWidget { color: #e8ebf7; }
QDialog { background: #0e1226; }
QLabel { background: transparent; }
QLabel#brand { font-size: 21px; font-weight: 700; }
QLabel#title { font-size: 24px; font-weight: 700; }
QLabel#h2 { font-size: 17px; font-weight: 700; }
QLabel#muted { color: #8b95b8; }
QLabel#err { color: #ff6b7a; }
QLabel#hint { color: #7d87a8; font-size: 12px; }
QLabel#chip { color: #9aa4c7; font-size: 11px; }
QLabel#toast { background: rgba(24, 30, 56, 235); border: 1px solid rgba(255,255,255,30);
               border-radius: 14px; padding: 11px 20px; color: #f1f4ff; }
QFrame#panel { background: rgba(255,255,255,13); border: 1px solid rgba(255,255,255,26);
               border-radius: 26px; }
QWidget#listHost { background: transparent; }
QScrollArea#scroll, QScrollArea#scroll > QWidget > QWidget { background: transparent; border: none; }
QLineEdit, QPlainTextEdit, QComboBox, QSpinBox {
    background: rgba(255,255,255,12); border: 1px solid rgba(255,255,255,26); border-radius: 12px;
    padding: 10px 14px; selection-background-color: @C1@; }
QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus, QSpinBox:focus { border: 1px solid @C1@; }
QSpinBox::up-button, QSpinBox::down-button { width: 0; }
QComboBox::drop-down { border: none; width: 24px; }
QComboBox QAbstractItemView { background: #151a33; border: 1px solid #2a3350;
    selection-background-color: @C1@; outline: none; }
QPushButton { background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 @C1@, stop:1 @C2@);
              border: none; border-radius: 12px; padding: 11px 20px; font-weight: 700; color: white; }
QPushButton:hover { background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 @C1L@, stop:1 @C2L@); }
QPushButton:pressed { padding-top: 12px; }
QPushButton#ghost { background: rgba(255,255,255,15); color: #d5dbf2; font-weight: 600; }
QPushButton#ghost:hover { background: rgba(255,255,255,26); }
QPushButton#icon { background: rgba(255,255,255,15); border-radius: 12px; padding: 0; font-size: 16px;
                   min-width: 40px; max-width: 40px; min-height: 40px; max-height: 40px; }
QPushButton#icon:hover { background: rgba(255,255,255,30); }
QPushButton::menu-indicator { image: none; width: 0; }
QMenu { background: #151a33; border: 1px solid #2a3350; border-radius: 12px; padding: 7px; }
QMenu::item { padding: 9px 28px 9px 18px; border-radius: 8px; }
QMenu::item:selected { background: @C1@; }
QMenu::separator { height: 1px; background: #2a3350; margin: 6px 10px; }
QScrollBar:vertical { background: transparent; width: 8px; margin: 2px; }
QScrollBar::handle:vertical { background: rgba(255,255,255,40); border-radius: 4px; min-height: 36px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QSlider::groove:horizontal { height: 6px; background: rgba(255,255,255,24); border-radius: 3px; }
QSlider::sub-page:horizontal { background: @C1@; border-radius: 3px; }
QSlider::handle:horizontal { background: white; width: 18px; height: 18px; margin: -6px 0; border-radius: 9px; }
QCheckBox::indicator { width: 20px; height: 20px; border-radius: 6px; border: 1px solid #3a4468;
                       background: rgba(255,255,255,10); }
QCheckBox::indicator:checked { background: @C1@; border: 1px solid @C1@; }
QMessageBox, QInputDialog { background: #0e1226; }
"""


def build_qss():
    c1, c2 = QtGui.QColor(THEME["c1"]), QtGui.QColor(THEME["c2"])
    return (QSS.replace("@C1L@", c1.lighter(115).name()).replace("@C2L@", c2.lighter(115).name())
            .replace("@C1@", THEME["c1"]).replace("@C2@", THEME["c2"]))


def mix(a, b, t):
    a, b = QtGui.QColor(a), QtGui.QColor(b)
    return QtGui.QColor(int(a.red() + (b.red() - a.red()) * t), int(a.green() + (b.green() - a.green()) * t),
                        int(a.blue() + (b.blue() - a.blue()) * t))


def make_logo(size, c1=None, c2=None):
    c1, c2 = c1 or THEME["c1"], c2 or THEME["c2"]
    pm = QtGui.QPixmap(size, size)
    pm.fill(Qt.GlobalColor.transparent)
    p = QtGui.QPainter(pm)
    p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
    s = float(size)
    g = QtGui.QLinearGradient(0, 0, s, s)
    g.setColorAt(0, QtGui.QColor(c1))
    g.setColorAt(1, QtGui.QColor(c2))
    p.setPen(Qt.PenStyle.NoPen)
    p.setBrush(g)
    p.drawRoundedRect(QRectF(0, 0, s, s), s * .27, s * .27)
    sh = QtGui.QPainterPath()
    sh.moveTo(s * .5, s * .17)
    sh.lineTo(s * .78, s * .28)
    sh.cubicTo(s * .78, s * .58, s * .68, s * .74, s * .5, s * .84)
    sh.cubicTo(s * .32, s * .74, s * .22, s * .58, s * .22, s * .28)
    sh.closeSubpath()
    p.setBrush(QtGui.QColor(255, 255, 255, 240))
    p.drawPath(sh)
    pen = QtGui.QPen(QtGui.QColor(c1), s * .075, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap,
                     Qt.PenJoinStyle.RoundJoin)
    p.setPen(pen)
    p.setBrush(Qt.BrushStyle.NoBrush)
    ck = QtGui.QPainterPath()
    ck.moveTo(s * .38, s * .5)
    ck.lineTo(s * .47, s * .6)
    ck.lineTo(s * .64, s * .39)
    p.drawPath(ck)
    p.end()
    return pm


def qimage_to_array(img: QtGui.QImage):
    img = img.convertToFormat(QtGui.QImage.Format.Format_RGB888)
    w, h, bpl = img.width(), img.height(), img.bytesPerLine()
    buf = img.constBits().asstring(img.sizeInBytes())
    arr = np.frombuffer(buf, np.uint8).reshape(h, bpl)[:, :w * 3].reshape(h, w, 3)
    return np.ascontiguousarray(arr)


def fmt_code(code: str) -> str:
    h = len(code) // 2 if len(code) % 2 == 0 else 3
    return code[:h] + " " + code[h:]


def style_window(win):
    """Windows 11: dark, colour-matched title bar and rounded corners."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        from ctypes import byref, c_int, wintypes
        hwnd = wintypes.HWND(int(win.winId()))
        dwm = ctypes.windll.dwmapi

        def put(attr, val):
            v = c_int(val)
            dwm.DwmSetWindowAttribute(hwnd, attr, byref(v), 4)
        put(20, 1)           # immersive dark mode
        put(35, 0x00301A0E)  # caption colour (BGR) ~ #0e1a30
        put(36, 0x00F7EBE8)  # caption text colour
        put(34, 0x00301A0E)  # border colour
        put(33, 2)           # rounded corners
    except Exception:
        pass


def set_startup(enabled: bool):
    """Add/remove WinAuth from the current user's Windows startup (no admin needed)."""
    if sys.platform != "win32":
        return
    import winreg
    launcher = BASE_DIR / "Launcher.exe"
    if FROZEN and launcher.exists():
        cmd = f'"{launcher}" --startup'
    elif FROZEN:
        cmd = f'"{sys.executable}" --tray'
    else:
        pyw = Path(sys.executable).with_name("pythonw.exe")
        cmd = f'"{pyw if pyw.exists() else sys.executable}" "{Path(__file__).resolve()}" --tray'
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run",
                        0, winreg.KEY_SET_VALUE) as k:
        if enabled:
            winreg.SetValueEx(k, "WinAuth", 0, winreg.REG_SZ, cmd)
        else:
            try:
                winreg.DeleteValue(k, "WinAuth")
            except FileNotFoundError:
                pass


# ------------------------------------------------------------------ widgets
class Backdrop(QtWidgets.QWidget):
    def paintEvent(self, _):
        p = QtGui.QPainter(self)
        w, h = self.width(), self.height()
        g = QtGui.QLinearGradient(0, 0, 0, h)
        g.setColorAt(0, QtGui.QColor(BG1))
        g.setColorAt(1, QtGui.QColor(BG0))
        p.fillRect(self.rect(), g)
        for cx, cy, rad, col, alpha in ((w * .92, -h * .04, w * .95, THEME["c1"], 78),
                                        (w * .02, h * 1.02, w * .85, THEME["c2"], 60)):
            rg = QtGui.QRadialGradient(cx, cy, rad)
            c = QtGui.QColor(col)
            c.setAlpha(alpha)
            rg.setColorAt(0, c)
            c0 = QtGui.QColor(col)
            c0.setAlpha(0)
            rg.setColorAt(1, c0)
            p.fillRect(self.rect(), rg)


class Ring(QtWidgets.QWidget):
    def __init__(self):
        super().__init__()
        self.setFixedSize(56, 56)
        self.frac, self.text, self.warn = 1.0, "", False

    def set(self, frac, text, warn):
        self.frac, self.text, self.warn = frac, text, warn
        self.update()

    def paintEvent(self, _):
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        r = QRectF(7, 7, 42, 42)
        p.setPen(QtGui.QPen(QtGui.QColor(255, 255, 255, 28), 4.5))
        p.drawEllipse(r)
        if self.warn:
            pulse = 0.55 + 0.45 * math.sin(time.time() * 9)
            col = QtGui.QColor("#ff5d73")
        else:
            pulse, col = 1.0, QtGui.QColor(THEME["c1"])
        span = int(-360 * 16 * self.frac)
        glow = QtGui.QColor(col)
        glow.setAlpha(int(60 * pulse))
        p.setPen(QtGui.QPen(glow, 9, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawArc(r, 90 * 16, span)
        p.setPen(QtGui.QPen(col, 4.5, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawArc(r, 90 * 16, span)
        f = p.font()
        f.setPixelSize(14)
        f.setBold(True)
        p.setFont(f)
        p.setPen(col.lighter(125) if not self.warn else col)
        p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, self.text)


class Avatar(QtWidgets.QWidget):
    def __init__(self, label):
        super().__init__()
        self.setFixedSize(48, 48)
        self.letter = (label.strip()[:1] or "?").upper()
        idx = int(hashlib.md5(label.lower().encode()).hexdigest(), 16) % len(AVATARS)
        self.c1, self.c2 = AVATARS[idx]

    def paintEvent(self, _):
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        g = QtGui.QLinearGradient(0, 0, 48, 48)
        g.setColorAt(0, QtGui.QColor(self.c1))
        g.setColorAt(1, QtGui.QColor(self.c2))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(g)
        p.drawRoundedRect(QRectF(1, 1, 46, 46), 15, 15)
        f = p.font()
        f.setPixelSize(21)
        f.setBold(True)
        p.setFont(f)
        p.setPen(QtGui.QColor("white"))
        p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, self.letter)


class Card(QtWidgets.QWidget):
    clicked = QtCore.pyqtSignal(object)
    menu = QtCore.pyqtSignal(object, QtCore.QPoint)

    def __init__(self, entry, hide_codes):
        super().__init__()
        self.entry, self.hide_codes = entry, hide_codes
        self.code = self.next_code = ""
        self.counter, self.frac, self.warn = None, 1.0, False
        self.hover_v, self.flash_until, self._state = 0.0, 0.0, None
        self.setFixedHeight(88)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(lambda pos: self.menu.emit(self, self.mapToGlobal(pos)))
        self.anim = QtCore.QVariantAnimation(self)
        self.anim.setDuration(170)
        self.anim.valueChanged.connect(self._set_hover)

        title = entry["issuer"] or entry["name"]
        sub = entry["name"] if entry["issuer"] else ""
        text = QtWidgets.QVBoxLayout()
        text.setSpacing(1)
        text.addStretch()
        self.l_title = QtWidgets.QLabel(title)
        f = self.l_title.font()
        f.setPixelSize(16)
        f.setBold(True)
        self.l_title.setFont(f)
        self.l_sub = QtWidgets.QLabel(sub)
        self.l_sub.setObjectName("muted")
        text.addWidget(self.l_title)
        text.addWidget(self.l_sub)
        text.addStretch()

        self.l_code = QtWidgets.QLabel("")
        self.l_code.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        cf = QtGui.QFont("Cascadia Mono")
        cf.setStyleHint(QtGui.QFont.StyleHint.Monospace)
        cf.setPixelSize(30)
        cf.setBold(True)
        cf.setLetterSpacing(QtGui.QFont.SpacingType.AbsoluteSpacing, 1.2)
        self.l_code.setFont(cf)
        self.l_next = QtWidgets.QLabel("")
        self.l_next.setObjectName("chip")
        self.l_next.setAlignment(Qt.AlignmentFlag.AlignRight)
        code_col = QtWidgets.QVBoxLayout()
        code_col.setSpacing(0)
        code_col.addStretch()
        code_col.addWidget(self.l_code)
        code_col.addWidget(self.l_next)
        code_col.addStretch()

        self.ring = Ring()
        row = QtWidgets.QHBoxLayout(self)
        row.setContentsMargins(16, 10, 14, 12)
        row.setSpacing(14)
        row.addWidget(Avatar(title))
        row.addLayout(text, 1)
        row.addLayout(code_col)
        row.addWidget(self.ring)

    # animation / events
    def _set_hover(self, v):
        self.hover_v = float(v)
        self.update()

    def _hover_to(self, to):
        self.anim.stop()
        self.anim.setStartValue(self.hover_v)
        self.anim.setEndValue(to)
        self.anim.start()

    def enterEvent(self, e):
        self._hover_to(1.0)

    def leaveEvent(self, e):
        self._hover_to(0.0)

    def mouseReleaseEvent(self, ev):
        if ev.button() == Qt.MouseButton.LeftButton and self.rect().contains(event_pos(ev)):
            self.clicked.emit(self)

    def flash(self):
        self.flash_until = time.time() + 1.3

    # data
    def refresh(self, now):
        e, per = self.entry, self.entry["period"]
        counter = int(now // per)
        remain = per - (now % per)
        if counter != self.counter:
            self.counter = counter
            self.code = core.totp(e["secret"], per, e["digits"], e["algo"], now)
            self.next_code = core.totp(e["secret"], per, e["digits"], e["algo"], now + per)
        self.frac = remain / per
        self.warn = remain <= min(5.0, per * 0.25)
        self.ring.set(self.frac, str(int(math.ceil(remain))), self.warn)
        flashing = time.time() < self.flash_until
        concealed = self.hide_codes and self.hover_v < 0.5 and not flashing
        if flashing:
            state = ("copied", "#34d399")
        elif concealed:
            state = ("hidden", "#6b7597")
        else:
            state = ("code", "#ff7a8c" if self.warn else mix("#dfe8ff", THEME["c1"], 0.45).name())
        text = {"copied": "Copied ✓", "hidden": "••• •••", "code": fmt_code(self.code)}[state[0]]
        key = (state, text)
        if key != self._state:
            self._state = key
            self.l_code.setText(text)
            self.l_code.setStyleSheet(f"color: {state[1]};")
        nxt = "Next  " + fmt_code(self.next_code) if self.warn and state[0] == "code" else ""
        if self.l_next.text() != nxt:
            self.l_next.setText(nxt)
        self.update()

    def paintEvent(self, _):
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        r = QRectF(self.rect()).adjusted(1, 1, -1, -1)
        path = QtGui.QPainterPath()
        path.addRoundedRect(r, 18, 18)
        t = self.hover_v
        flash = time.time() < self.flash_until
        g = QtGui.QLinearGradient(0, 0, 0, r.height())
        g.setColorAt(0, mix("#181e3a", "#212a4d", t))
        g.setColorAt(1, mix("#12172d", "#182041", t))
        p.fillPath(path, g)
        border = QtGui.QColor("#34d399") if flash else mix("#262f52", THEME["c1"], t * 0.85)
        p.setPen(QtGui.QPen(border, 1.3))
        p.drawPath(path)
        p.save()
        p.setClipPath(path)
        bar = QRectF(r.left(), r.bottom() - 3.5, r.width() * self.frac, 3.5)
        gg = QtGui.QLinearGradient(r.left(), 0, r.right(), 0)
        if self.warn:
            gg.setColorAt(0, QtGui.QColor("#ff5d73"))
            gg.setColorAt(1, QtGui.QColor("#ff9f6b"))
        else:
            gg.setColorAt(0, QtGui.QColor(THEME["c1"]))
            gg.setColorAt(1, QtGui.QColor(THEME["c2"]))
        p.fillRect(bar, gg)
        p.restore()


class Swatch(QtWidgets.QAbstractButton):
    def __init__(self, name):
        super().__init__()
        self.name = name
        self.setCheckable(True)
        self.setFixedSize(36, 36)
        self.setToolTip(name)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def paintEvent(self, _):
        p = QtGui.QPainter(self)
        p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
        c1, c2 = ACCENTS[self.name]
        g = QtGui.QLinearGradient(0, 0, 36, 36)
        g.setColorAt(0, QtGui.QColor(c1))
        g.setColorAt(1, QtGui.QColor(c2))
        p.setPen(Qt.PenStyle.NoPen)
        p.setBrush(g)
        p.drawEllipse(QRectF(6, 6, 24, 24))
        if self.isChecked():
            p.setPen(QtGui.QPen(QtGui.QColor("white"), 2))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawEllipse(QRectF(2, 2, 32, 32))


class Toast(QtWidgets.QLabel):
    def __init__(self, parent):
        super().__init__(parent)
        self.setObjectName("toast")
        self.eff = QtWidgets.QGraphicsOpacityEffect(self)
        self.setGraphicsEffect(self.eff)
        self.anim = QtCore.QPropertyAnimation(self.eff, b"opacity", self)
        self.anim.setDuration(220)
        self.timer = QtCore.QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(lambda: self._fade(1, 0, self.hide))
        self.hide()

    def _fade(self, a, b, done=None):
        self.anim.stop()
        try:
            self.anim.finished.disconnect()
        except TypeError:
            pass
        self.anim.setStartValue(a)
        self.anim.setEndValue(b)
        if done:
            self.anim.finished.connect(done)
        self.anim.start()

    def show_msg(self, msg, ms=3200):
        self.setText(msg)
        self.adjustSize()
        par = self.parentWidget()
        self.move((par.width() - self.width()) // 2, par.height() - self.height() - 26)
        self.show()
        self.raise_()
        self._fade(self.eff.opacity(), 1)
        self.timer.start(ms)


class LockScreen(Backdrop):
    submitted = QtCore.pyqtSignal(str)

    def __init__(self):
        super().__init__()
        self.first = False
        self.panel = QtWidgets.QFrame(self)
        self.panel.setObjectName("panel")
        self.panel.setFixedWidth(370)
        lay = QtWidgets.QVBoxLayout(self.panel)
        lay.setContentsMargins(32, 34, 32, 30)
        lay.setSpacing(11)
        self.logo = QtWidgets.QLabel()
        self.logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.title = QtWidgets.QLabel("WinAuth")
        self.title.setObjectName("title")
        self.title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.sub = QtWidgets.QLabel()
        self.sub.setObjectName("muted")
        self.sub.setWordWrap(True)
        self.sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.pw = QtWidgets.QLineEdit()
        self.pw.setEchoMode(QtWidgets.QLineEdit.EchoMode.Password)
        self.pw2 = QtWidgets.QLineEdit()
        self.pw2.setEchoMode(QtWidgets.QLineEdit.EchoMode.Password)
        self.pw2.setPlaceholderText("Confirm master password")
        self.err = QtWidgets.QLabel()
        self.err.setObjectName("err")
        self.err.setWordWrap(True)
        self.err.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.btn = QtWidgets.QPushButton()
        self.btn.setCursor(Qt.CursorShape.PointingHandCursor)
        lay.addWidget(self.logo)
        lay.addWidget(self.title)
        lay.addWidget(self.sub)
        lay.addSpacing(8)
        for w in (self.pw, self.pw2, self.err, self.btn):
            lay.addWidget(w)
        self.btn.clicked.connect(self._go)
        self.pw.returnPressed.connect(self._go)
        self.pw2.returnPressed.connect(self._go)
        self._shake = None
        self.refresh_theme()

    def refresh_theme(self):
        self.logo.setPixmap(make_logo(84))
        self.update()

    def _center(self):
        self.panel.adjustSize()
        self.panel.move((self.width() - self.panel.width()) // 2,
                        max(10, (self.height() - self.panel.height()) // 2))

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self._center()

    def setup(self, first, msg=""):
        self.first = first
        self.pw.clear()
        self.pw2.clear()
        self.pw2.setVisible(first)
        self.pw.setPlaceholderText("Choose a master password" if first else "Master password")
        self.sub.setText("Create a master password. It encrypts everything and cannot be recovered "
                         "if you forget it." if first else "Enter your master password to unlock.")
        self.btn.setText("Create vault" if first else "Unlock")
        self.err.setText(msg)
        QtCore.QTimer.singleShot(0, self._center)
        self.pw.setFocus()

    def error(self, msg):
        self.err.setText(msg)
        self.pw.selectAll()
        self.pw.setFocus()
        base = self.panel.pos()
        a = QtCore.QPropertyAnimation(self.panel, b"pos", self)
        a.setDuration(380)
        a.setKeyValueAt(0, base)
        for t, dx in ((.15, -14), (.35, 12), (.55, -9), (.75, 5)):
            a.setKeyValueAt(t, base + QtCore.QPoint(dx, 0))
        a.setKeyValueAt(1, base)
        self._shake = a
        a.start()

    def _go(self):
        pw = self.pw.text()
        if self.first:
            if len(pw) < 8:
                return self.error("Use at least 8 characters.")
            if pw != self.pw2.text():
                return self.error("Passwords do not match.")
        elif not pw:
            return
        self.submitted.emit(pw)


class EmptyState(QtWidgets.QWidget):
    scan = QtCore.pyqtSignal()
    manual = QtCore.pyqtSignal()

    def __init__(self):
        super().__init__()
        lay = QtWidgets.QVBoxLayout(self)
        lay.setAlignment(Qt.AlignmentFlag.AlignCenter)
        lay.setSpacing(10)
        self.logo = QtWidgets.QLabel()
        self.logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        t = QtWidgets.QLabel("No accounts yet")
        t.setObjectName("h2")
        t.setAlignment(Qt.AlignmentFlag.AlignCenter)
        s = QtWidgets.QLabel("Open a site's “set up 2FA” page, then scan its QR code\nright from your screen — no phone needed.")
        s.setObjectName("muted")
        s.setAlignment(Qt.AlignmentFlag.AlignCenter)
        b1 = QtWidgets.QPushButton("Scan QR on screen")
        b2 = QtWidgets.QPushButton("Enter key manually")
        b2.setObjectName("ghost")
        b1.clicked.connect(self.scan)
        b2.clicked.connect(self.manual)
        row = QtWidgets.QHBoxLayout()
        row.addStretch()
        row.addWidget(b1)
        row.addWidget(b2)
        row.addStretch()
        for w in (self.logo, t, s):
            lay.addWidget(w)
        lay.addSpacing(8)
        lay.addLayout(row)
        self.refresh_theme()

    def refresh_theme(self):
        self.logo.setPixmap(make_logo(96))


class EntryDialog(QtWidgets.QDialog):
    def __init__(self, parent, entry=None, default_period=30):
        super().__init__(parent)
        self.setWindowTitle("Edit account" if entry else "Add account")
        self.setMinimumWidth(420)
        self.entry, self.result_entry = entry, None
        e = entry or {}
        self.issuer = QtWidgets.QLineEdit(e.get("issuer", ""))
        self.issuer.setPlaceholderText("e.g. GitHub")
        self.name = QtWidgets.QLineEdit(e.get("name", ""))
        self.name.setPlaceholderText("e.g. you@example.com")
        self.secret = QtWidgets.QLineEdit(e.get("secret", ""))
        self.secret.setPlaceholderText("Setup key (Base32)")
        self.algo = QtWidgets.QComboBox()
        self.algo.addItems(list(core.ALGOS))
        self.algo.setCurrentText(e.get("algo", "SHA1"))
        self.digits = QtWidgets.QComboBox()
        self.digits.addItems(["6", "7", "8"])
        self.digits.setCurrentText(str(e.get("digits", 6)))
        self.period = QtWidgets.QSlider(Qt.Orientation.Horizontal)
        self.period.setRange(5, core.MAX_PERIOD)
        self.period.setValue(e.get("period", default_period))
        self.pval = QtWidgets.QLabel()
        self.pval.setMinimumWidth(48)
        self.pval.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        prow = QtWidgets.QHBoxLayout()
        prow.addWidget(self.period, 1)
        prow.addWidget(self.pval)
        self.hint = QtWidgets.QLabel("Most websites use 30 s. Use another value only for your own "
                                     "server or app that uses the same lifetime.")
        self.hint.setObjectName("hint")
        self.hint.setWordWrap(True)
        self.preview = QtWidgets.QLabel("")
        self.preview.setObjectName("h2")
        self.err = QtWidgets.QLabel()
        self.err.setObjectName("err")
        form = QtWidgets.QFormLayout()
        form.setSpacing(11)
        form.addRow("Issuer", self.issuer)
        form.addRow("Account", self.name)
        form.addRow("Secret key", self.secret)
        form.addRow("Algorithm", self.algo)
        form.addRow("Digits", self.digits)
        form.addRow("Code lifetime", prow)
        ok, cancel = QtWidgets.QPushButton("Save"), QtWidgets.QPushButton("Cancel")
        cancel.setObjectName("ghost")
        ok.clicked.connect(self.accept)
        cancel.clicked.connect(self.reject)
        btns = QtWidgets.QHBoxLayout()
        btns.addWidget(self.preview)
        btns.addStretch()
        btns.addWidget(cancel)
        btns.addWidget(ok)
        lay = QtWidgets.QVBoxLayout(self)
        lay.setContentsMargins(24, 22, 24, 20)
        lay.setSpacing(12)
        lay.addLayout(form)
        lay.addWidget(self.hint)
        lay.addWidget(self.err)
        lay.addLayout(btns)
        for w in (self.secret, ):
            w.textChanged.connect(self._preview)
        self.period.valueChanged.connect(self._preview)
        self.algo.currentTextChanged.connect(self._preview)
        self.digits.currentTextChanged.connect(self._preview)
        self._preview()

    def _preview(self):
        self.pval.setText(f"{self.period.value()} s")
        try:
            c = core.totp(self.secret.text(), self.period.value(), int(self.digits.currentText()),
                          self.algo.currentText())
            self.preview.setText(fmt_code(c))
        except Exception:
            self.preview.setText("")

    def accept(self):
        try:
            self.result_entry = core.make_entry(
                self.issuer.text(), self.name.text(), self.secret.text(), self.algo.currentText(),
                self.digits.currentText(), self.period.value(),
                id=self.entry["id"] if self.entry else None)
        except ValueError as ex:
            self.err.setText(str(ex))
            return
        super().accept()


class PasteDialog(QtWidgets.QDialog):
    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("Paste otpauth link")
        self.setMinimumSize(460, 280)
        self.text = QtWidgets.QPlainTextEdit()
        self.text.setPlaceholderText("Paste one or more links:\notpauth://totp/...\n"
                                     "otpauth-migration://offline?data=...  (Google Authenticator export)")
        ok, cancel = QtWidgets.QPushButton("Import"), QtWidgets.QPushButton("Cancel")
        cancel.setObjectName("ghost")
        ok.clicked.connect(self.accept)
        cancel.clicked.connect(self.reject)
        btns = QtWidgets.QHBoxLayout()
        btns.addStretch()
        btns.addWidget(cancel)
        btns.addWidget(ok)
        lay = QtWidgets.QVBoxLayout(self)
        lay.setContentsMargins(24, 22, 24, 20)
        lay.addWidget(self.text)
        lay.addLayout(btns)


class SettingsDialog(QtWidgets.QDialog):
    sync_requested = QtCore.pyqtSignal()

    def __init__(self, parent, settings, clock_text, modules_text=""):
        super().__init__(parent)
        self.setWindowTitle("Settings")
        self.setMinimumWidth(560)
        self.accent = settings.get("accent", "Blue")
        self.period = QtWidgets.QSlider(Qt.Orientation.Horizontal)
        self.period.setRange(5, core.MAX_PERIOD)
        self.period.setValue(settings.get("default_period", 30))
        self.pval = QtWidgets.QLabel()
        self.pval.setMinimumWidth(48)
        self.pval.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self.period.valueChanged.connect(lambda v: self.pval.setText(f"{v} s"))
        self.pval.setText(f"{self.period.value()} s")
        prow = QtWidgets.QHBoxLayout()
        prow.addWidget(self.period, 1)
        prow.addWidget(self.pval)
        self.autolock = QtWidgets.QSpinBox()
        self.autolock.setRange(0, 240)
        self.autolock.setSuffix(" min  (0 = never)")
        self.autolock.setValue(settings.get("autolock_min", 5))
        self.clip = QtWidgets.QSpinBox()
        self.clip.setRange(5, 300)
        self.clip.setSuffix(" s")
        self.clip.setValue(settings.get("clip_sec", 30))
        self.hide_codes = QtWidgets.QCheckBox("Hide codes until the mouse is over the card")
        self.hide_codes.setChecked(settings.get("hide_codes", False))
        self.lock_hide = QtWidgets.QCheckBox("Lock the vault when WinAuth is hidden to the tray")
        self.lock_hide.setChecked(settings.get("lock_on_hide", True))
        self.startup = QtWidgets.QCheckBox("Start with Windows (hidden in the tray)")
        self.startup.setChecked(settings.get("startup", False))
        self.startup.setEnabled(sys.platform == "win32")
        self.bp_delete = QtWidgets.QCheckBox("Delete files from the bypass folder after a successful import")
        self.bp_delete.setChecked(settings.get("bypass_delete", True))
        self.modules = QtWidgets.QLabel(modules_text)
        self.modules.setObjectName("muted")
        self.modules.setWordWrap(True)
        grp = QtWidgets.QButtonGroup(self)
        grp.setExclusive(True)
        swrow = QtWidgets.QHBoxLayout()
        for name in ACCENTS:
            sw = Swatch(name)
            sw.setChecked(name == self.accent)
            sw.clicked.connect(lambda _=False, n=name: setattr(self, "accent", n))
            grp.addButton(sw)
            swrow.addWidget(sw)
        swrow.addStretch()
        self.clock = QtWidgets.QLabel(clock_text)
        self.clock.setObjectName("muted")
        self.clock.setWordWrap(True)
        sync = QtWidgets.QPushButton("Sync now")
        sync.setObjectName("ghost")
        sync.clicked.connect(lambda: (self.clock.setText("Syncing…"), self.sync_requested.emit()))
        crow = QtWidgets.QHBoxLayout()
        crow.addWidget(self.clock, 1)
        crow.addWidget(sync)
        form = QtWidgets.QFormLayout()
        form.setSpacing(14)
        form.addRow("Default code lifetime", prow)
        form.addRow("Auto-lock after", self.autolock)
        form.addRow("Clear clipboard after", self.clip)
        form.addRow("Accent colour", swrow)
        form.addRow("Clock", crow)
        form.addRow("Native modules", self.modules)
        for cb in (self.hide_codes, self.lock_hide, self.startup, self.bp_delete):
            form.addRow(cb)            # a single widget spans the whole row, so long labels are never cut
        note = QtWidgets.QLabel("The default lifetime applies to new accounts. You can also change it "
                                "per account (5–60 s) from the card menu → Edit.")
        note.setObjectName("hint")
        note.setWordWrap(True)
        ok, cancel = QtWidgets.QPushButton("Save"), QtWidgets.QPushButton("Cancel")
        cancel.setObjectName("ghost")
        ok.clicked.connect(self.accept)
        cancel.clicked.connect(self.reject)
        btns = QtWidgets.QHBoxLayout()
        btns.addStretch()
        btns.addWidget(cancel)
        btns.addWidget(ok)
        lay = QtWidgets.QVBoxLayout(self)
        lay.setContentsMargins(26, 24, 26, 20)
        lay.setSpacing(14)
        h = QtWidgets.QLabel("Settings")
        h.setObjectName("h2")
        lay.addWidget(h)
        lay.addLayout(form)
        lay.addWidget(note)
        lay.addLayout(btns)

    def set_clock(self, text):
        self.clock.setText(text)

    def values(self):
        return {"default_period": self.period.value(), "autolock_min": self.autolock.value(),
                "clip_sec": self.clip.value(), "hide_codes": self.hide_codes.isChecked(),
                "lock_on_hide": self.lock_hide.isChecked(), "bypass_delete": self.bp_delete.isChecked(), "startup": self.startup.isChecked(),
                "accent": self.accent}


class SyncSignals(QtCore.QObject):
    done = QtCore.pyqtSignal(object, str)


def sync_job(signals):
    """Runs in a daemon thread so closing the app never waits for the network."""
    try:
        for server in ("time.cloudflare.com", "time.windows.com", "pool.ntp.org"):
            try:
                off = (core.NATIVE.ntp_offset(server, 2500) if core.NATIVE and core.NATIVE.has("realtime")
                       else core.ntp_offset(server, 2.5))
            except Exception:
                continue
            signals.done.emit(off, server)
            return
        signals.done.emit(None, "")
    except RuntimeError:  # app already closed
        pass


class MainPage(Backdrop):
    pass


# -------------------------------------------------------------- main window
class Main(QtWidgets.QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("WinAuth")
        self.resize(500, 760)
        self.setMinimumSize(420, 540)
        self.vault = core.Vault(DATA_DIR / "vault.bin")
        self.native, self.integrity_bad = load_native()
        core.NATIVE = self.native
        self.backup_dir, self.bypass_dir = writable_dir("backup"), writable_dir("bypass")
        self.pending_files, self._bypass_reported, self._bypass_busy = [], {}, False
        self.setAcceptDrops(True)
        self.cards, self.syncing, self.settings_dlg = [], False, None
        self.sync_sig = SyncSignals()
        self.sync_sig.done.connect(self._synced)
        self.synced = None  # (offset, server) or None
        self.last_activity = time.monotonic()
        self._clip_text = None

        self.stack = QtWidgets.QStackedWidget()
        self.setCentralWidget(self.stack)
        self.lockScreen = LockScreen()
        self.lockScreen.submitted.connect(self.on_submit)
        self.stack.addWidget(self.lockScreen)
        self.page = self._build_main()
        self.stack.addWidget(self.page)
        self.toast = Toast(self.page)

        self.tick = QtCore.QTimer(self)
        self.tick.timeout.connect(self.on_tick)
        self.tick.start(50)
        self.sync_timer = QtCore.QTimer(self)
        self.sync_timer.timeout.connect(self.sync_time)
        self.sync_timer.start(30 * 60 * 1000)
        self.clip_timer = QtCore.QTimer(self)
        self.clip_timer.setSingleShot(True)
        self.clip_timer.timeout.connect(self._clear_clipboard)
        QtWidgets.QApplication.instance().installEventFilter(self)
        for key, fn in (("Ctrl+L", self.show_lock), ("Ctrl+F", lambda: self.search.setFocus()),
                        ("Ctrl+N", self.add_manual)):
            QtGui.QShortcut(QtGui.QKeySequence(key), self, activated=fn)
        self.bypass_timer = QtCore.QTimer(self)
        self.bypass_timer.timeout.connect(self.check_bypass)
        self.bypass_timer.start(2000)
        if self.integrity_bad:
            QtCore.QTimer.singleShot(600, lambda: self.report_problems(
                "Modified files detected",
                [f"bin\\{n} does not match the checksum recorded by the installer. It was not loaded; "
                 "WinAuth uses its built-in fallback instead. Reinstall WinAuth if you did not change it." for n in self.integrity_bad]))
        self.quitting, self._tip_shown = False, False
        QtWidgets.QApplication.instance().setQuitOnLastWindowClosed(False)
        self._setup_tray()
        self.show_lock()

    def showEvent(self, e):
        super().showEvent(e)
        style_window(self)

    # ---- system tray ("Show hidden icons")
    def _setup_tray(self):
        self.tray = QtWidgets.QSystemTrayIcon(QtGui.QIcon(make_logo(128)), self)
        self.tray.setToolTip("WinAuth — click to open")
        m = QtWidgets.QMenu()
        m.addAction("Open WinAuth", self.show_flyout)
        m.addAction("Lock now", self.show_lock)
        m.addSeparator()
        m.addAction("Quit WinAuth", self.quit_app)
        self.tray_menu = m
        self.tray.setContextMenu(m)
        self.tray.activated.connect(self._tray_activated)
        self.tray.show()

    def _tray_activated(self, reason):
        if reason in (QtWidgets.QSystemTrayIcon.ActivationReason.Trigger,
                      QtWidgets.QSystemTrayIcon.ActivationReason.DoubleClick):
            if self.isVisible() and not self.isMinimized() and self.isActiveWindow():
                self.hide_to_tray()
            else:
                self.show_flyout()

    def show_flyout(self):
        """Show the window like a flyout: bottom-right corner, just above the taskbar."""
        scr = QtGui.QGuiApplication.screenAt(QtGui.QCursor.pos()) or QtGui.QGuiApplication.primaryScreen()
        area = scr.availableGeometry()
        w = min(self.width(), area.width() - 24)
        h = min(max(self.height(), 640), area.height() - 24)
        self.setWindowState(self.windowState() & ~Qt.WindowState.WindowMinimized)
        self.resize(w, h)
        self.move(area.right() - w - 12, area.bottom() - h - 12)
        self.show()
        self.raise_()
        self.activateWindow()
        if self.stack.currentIndex() == 0:
            self.lockScreen.pw.setFocus()

    def hide_to_tray(self):
        self.hide()
        if self.vault.unlocked and self.vault.settings.get("lock_on_hide", True):
            self.show_lock()

    def closeEvent(self, e):
        if self.quitting:
            return super().closeEvent(e)
        e.ignore()          # the X button only hides WinAuth to the tray
        self.hide_to_tray()
        if not self._tip_shown:
            self._tip_shown = True
            self.tray.showMessage("WinAuth is still running",
                                  "Click the WinAuth icon in the tray (Show hidden icons) to open it. "
                                  "Right-click → Quit to exit.",
                                  QtWidgets.QSystemTrayIcon.MessageIcon.Information, 4000)

    def quit_app(self):
        self.quitting = True
        self.tray.hide()
        QtWidgets.QApplication.instance().quit()

    # ---- construction
    def _build_main(self):
        page = MainPage()
        lay = QtWidgets.QVBoxLayout(page)
        lay.setContentsMargins(22, 20, 22, 18)
        lay.setSpacing(14)

        head = QtWidgets.QHBoxLayout()
        head.setSpacing(12)
        self.logo = QtWidgets.QLabel()
        self.logo.setPixmap(make_logo(44))
        titles = QtWidgets.QVBoxLayout()
        titles.setSpacing(0)
        brand = QtWidgets.QLabel("WinAuth")
        brand.setObjectName("brand")
        self.chip = QtWidgets.QLabel("")
        self.chip.setObjectName("chip")
        titles.addWidget(brand)
        titles.addWidget(self.chip)
        head.addWidget(self.logo)
        head.addLayout(titles)
        head.addStretch()
        b_lock = QtWidgets.QPushButton("🔒")
        b_set = QtWidgets.QPushButton("⚙")
        b_more = QtWidgets.QPushButton("⋮")
        for b, tip in ((b_lock, "Lock now (Ctrl+L)"), (b_set, "Settings"), (b_more, "More")):
            b.setObjectName("icon")
            b.setToolTip(tip)
            b.setCursor(Qt.CursorShape.PointingHandCursor)
            head.addWidget(b)
        b_lock.clicked.connect(self.show_lock)
        b_set.clicked.connect(self.open_settings)
        more = QtWidgets.QMenu(self)
        more.addAction("Import file…  (.authwin / .json / .conf)", self.import_file_dialog)
        more.addAction("Export editable file (.authwin)…", self.export_authwin)
        more.addSeparator()
        more.addAction("Restore from automatic backup…", self.restore_backup)
        more.addAction("Open backup folder", lambda: self.open_folder(self.backup_dir))
        more.addAction("Open bypass folder", lambda: self.open_folder(self.bypass_dir))
        more.addSeparator()
        more.addAction("Export encrypted backup (.wab)…", self.export_backup)
        more.addAction("Import encrypted backup (.wab)…", self.import_backup)
        more.addSeparator()
        more.addAction("Change master password…", self.change_password)
        b_more.setMenu(more)
        lay.addLayout(head)

        row = QtWidgets.QHBoxLayout()
        row.setSpacing(10)
        self.search = QtWidgets.QLineEdit()
        self.search.setPlaceholderText("🔍  Search accounts  (Ctrl+F)")
        self.search.textChanged.connect(lambda: self.rebuild())
        add = QtWidgets.QPushButton("＋  Add account")
        add.setCursor(Qt.CursorShape.PointingHandCursor)
        add.setMinimumHeight(42)
        am = QtWidgets.QMenu(self)
        am.addAction("Scan QR code on screen", self.scan_screen)
        am.addAction("Open QR image file…", self.import_qr_file)
        am.addAction("Paste otpauth link…", self.paste_links)
        am.addSeparator()
        am.addAction("Enter setup key manually…  (Ctrl+N)", self.add_manual)
        add.setMenu(am)
        row.addWidget(self.search, 1)
        row.addWidget(add)
        lay.addLayout(row)

        self.listHost = QtWidgets.QWidget()
        self.listHost.setObjectName("listHost")
        self.listLay = QtWidgets.QVBoxLayout(self.listHost)
        self.listLay.setContentsMargins(0, 4, 6, 8)
        self.listLay.setSpacing(12)
        self.listLay.addStretch()
        self.scroll = QtWidgets.QScrollArea()
        self.scroll.setObjectName("scroll")
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QtWidgets.QFrame.Shape.NoFrame)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.scroll.setWidget(self.listHost)
        self.scroll.viewport().setAutoFillBackground(False)
        lay.addWidget(self.scroll, 1)
        self.emptyState = EmptyState()
        self.emptyState.scan.connect(self.scan_screen)
        self.emptyState.manual.connect(self.add_manual)
        lay.addWidget(self.emptyState, 1)
        return page

    # ---- theme
    def apply_theme(self):
        name = self.vault.settings.get("accent", "Blue")
        THEME["c1"], THEME["c2"] = ACCENTS.get(name, ACCENTS["Blue"])
        QtWidgets.QApplication.instance().setStyleSheet(build_qss())
        pm = make_logo(256)
        QtWidgets.QApplication.instance().setWindowIcon(QtGui.QIcon(pm))
        self.logo.setPixmap(make_logo(44))
        self.lockScreen.refresh_theme()
        self.emptyState.refresh_theme()
        self.page.update()
        for c in self.cards:
            c.update()

    # ---- lock / unlock
    def show_lock(self):
        self.vault.lock()
        self._bypass_reported = {}          # unresolved file errors are reported again after the next unlock
        self.clear_cards()
        self.search.clear()
        self.lockScreen.setup(not self.vault.exists())
        self.stack.setCurrentIndex(0)

    def on_submit(self, pw):
        try:
            if not self.vault.exists():
                self.vault.create(pw)
            else:
                self.vault.unlock(pw)
        except core.WrongPassword:
            return self.lockScreen.error("Wrong password.")
        except Exception as ex:
            return self.lockScreen.error(f"Cannot open vault: {ex}")
        self.last_activity = time.monotonic()
        self.apply_theme()
        self.stack.setCurrentIndex(1)
        self.rebuild(animate=True)
        self.update_chip()
        self.sync_time()
        for p in self.pending_files:
            self.import_path(p)
        self.pending_files = []
        QtCore.QTimer.singleShot(400, lambda: self.check_bypass(force=True))

    def eventFilter(self, obj, ev):
        if ev.type() in (QtCore.QEvent.Type.MouseButtonPress, QtCore.QEvent.Type.MouseMove,
                         QtCore.QEvent.Type.KeyPress, QtCore.QEvent.Type.Wheel):
            self.last_activity = time.monotonic()
        return False

    def on_tick(self):
        if not self.vault.unlocked:
            return
        mins = self.vault.settings.get("autolock_min", 5)
        if mins and time.monotonic() - self.last_activity > mins * 60:
            return self.show_lock()
        now = core.time_now()
        for c in self.cards:
            c.refresh(now)

    # ---- clock sync
    def clock_text(self):
        if self.synced:
            off, srv = self.synced
            return f"Synced with {srv}  ({off:+.2f}\u00a0s)"
        return "Not synced — using this PC's clock"

    def update_chip(self):
        if self.synced:
            self.chip.setText(f"●  Time synced  {self.synced[0]:+.2f}s")
            self.chip.setStyleSheet("color: #34d399;")
        else:
            self.chip.setText("●  Local clock")
            self.chip.setStyleSheet("color: #9aa4c7;")

    def sync_time(self):
        if not self.vault.unlocked or self.syncing:
            return
        self.syncing = True
        threading.Thread(target=sync_job, args=(self.sync_sig,), daemon=True).start()

    def _synced(self, off, server):
        self.syncing = False
        if off is not None:
            core.TIME_OFFSET = off
            self.synced = (off, server)
        else:
            core.TIME_OFFSET = 0.0
            self.synced = None
        self.update_chip()
        if self.settings_dlg:
            self.settings_dlg.set_clock(self.clock_text())

    # ---- list
    def clear_cards(self):
        for c in self.cards:
            c.setParent(None)
            c.deleteLater()
        self.cards = []

    def rebuild(self, animate=False):
        self.clear_cards()
        q = self.search.text().strip().lower()
        hide = self.vault.settings.get("hide_codes", False)
        shown = [e for e in self.vault.entries if q in (e["issuer"] + " " + e["name"]).lower()]
        shown.sort(key=lambda e: (e["issuer"] or e["name"]).lower())
        now = core.time_now()
        for i, e in enumerate(shown):
            c = Card(e, hide)
            c.clicked.connect(self.copy_code)
            c.menu.connect(self.show_card_menu)
            self.listLay.insertWidget(self.listLay.count() - 1, c)
            self.cards.append(c)
            c.refresh(now)
            if animate:
                self._fade_in(c, i * 45)
        empty = not self.vault.entries
        self.emptyState.setVisible(empty)
        self.scroll.setVisible(not empty)
        self.search.setEnabled(not empty)

    def _fade_in(self, card, delay):
        eff = QtWidgets.QGraphicsOpacityEffect(card)
        eff.setOpacity(0)
        card.setGraphicsEffect(eff)
        a = QtCore.QPropertyAnimation(eff, b"opacity", card)
        a.setDuration(320)
        a.setStartValue(0.0)
        a.setEndValue(1.0)
        a.setEasingCurve(QtCore.QEasingCurve.Type.OutCubic)

        def finish():
            try:
                card.setGraphicsEffect(None)
            except RuntimeError:
                pass

        def start():
            try:
                a.start()
            except RuntimeError:
                pass
        a.finished.connect(finish)
        QtCore.QTimer.singleShot(delay, start)

    def copy_code(self, card):
        e, code = card.entry, card.code
        mime = QtCore.QMimeData()
        mime.setText(code)
        # keep the code out of Windows clipboard history / cloud clipboard
        mime.setData("ExcludeClipboardContentFromMonitorProcessing", b"\x01")
        mime.setData("CanIncludeInClipboardHistory", b"\x00\x00\x00\x00")
        mime.setData("CanUploadToCloudClipboard", b"\x00\x00\x00\x00")
        QtWidgets.QApplication.clipboard().setMimeData(mime)
        self._clip_text = code
        secs = self.vault.settings.get("clip_sec", 30)
        self.clip_timer.start(secs * 1000)
        card.flash()
        self.toast.show_msg(f"Copied {e['issuer'] or e['name']} — clipboard clears in {secs}s")

    def _clear_clipboard(self):
        cb = QtWidgets.QApplication.clipboard()
        if cb.text() == self._clip_text:
            cb.clear()
        self._clip_text = None

    def show_card_menu(self, card, pos):
        m = QtWidgets.QMenu(self)
        m.addAction("Copy code", lambda: self.copy_code(card))
        m.addAction("Edit…  (name, lifetime 5–60 s)", lambda: self.edit_entry(card.entry))
        m.addSeparator()
        m.addAction("Delete…", lambda: self.delete_entry(card.entry))
        m.exec(pos)

    def edit_entry(self, entry):
        d = EntryDialog(self, entry)
        if d.exec():
            self.vault.update(d.result_entry)
            self.rebuild()

    def delete_entry(self, entry):
        name = entry["issuer"] or entry["name"]
        r = QtWidgets.QMessageBox.question(
            self, "Delete account",
            f"Delete “{name}”?\n\nMake sure you can still sign in to that service without this "
            "code (backup codes or another device), otherwise you may lock yourself out.")
        if r == QtWidgets.QMessageBox.StandardButton.Yes:
            self.vault.delete(entry["id"])
            self.rebuild()

    # ---- adding
    def add_entries(self, entries, errors=()):
        added = self.vault.add(entries)
        self.rebuild(animate=True)
        msg = f"Added {added} account(s)" + (f" · {len(entries) - added} duplicate(s) skipped"
                                              if len(entries) > added else "")
        if added and self.make_backup():
            msg += " · backup saved"
        if errors:
            msg += f" · {errors[0]}"
        if not entries and not errors:
            msg = "Nothing found."
        self.toast.show_msg(msg)

    def add_manual(self):
        if not self.vault.unlocked:
            return
        d = EntryDialog(self, None, self.vault.settings.get("default_period", 30))
        if d.exec():
            self.add_entries([d.result_entry])

    def paste_links(self):
        d = PasteDialog(self)
        if d.exec():
            self.add_entries(*core.parse_any(d.text.toPlainText()))

    def import_texts(self, texts):
        if not texts:
            return QtWidgets.QMessageBox.information(
                self, "No QR code found",
                "No QR code was detected. Make sure the whole QR code is visible on screen "
                "and not too small, then try again.")
        self.add_entries(*core.parse_any("\n".join(texts)))

    def scan_screen(self):
        self.hide()
        QtCore.QTimer.singleShot(450, self._do_scan)

    def _do_scan(self):
        texts = []
        try:
            for s in QtGui.QGuiApplication.screens():
                texts += core.decode_qr(qimage_to_array(s.grabWindow(0).toImage()))
        except Exception as ex:
            self.toast.show_msg(f"Scan failed: {ex}")
        finally:
            self.show()
            self.activateWindow()
        self.import_texts(list(dict.fromkeys(texts)))

    def import_qr_file(self):
        path, _ = QtWidgets.QFileDialog.getOpenFileName(
            self, "Choose QR image", "", "Images (*.png *.jpg *.jpeg *.bmp *.webp *.gif)")
        if not path:
            return
        img = QtGui.QImage(path)
        if img.isNull():
            return self.toast.show_msg("Could not read that image.")
        self.import_texts(core.decode_qr(qimage_to_array(img)))

    # ---- automatic backup / bypass folder / .authwin files
    def make_backup(self):
        """Called whenever a new account appears: stores an (encrypted) copy of the vault in backup\\."""
        try:
            self.vault.backup_to(self.backup_dir, self.vault.settings.get("backup_keep", 30))
            return True
        except Exception as ex:
            self.toast.show_msg(f"Backup failed: {ex}")
            return False

    def modules_text(self):
        parts = [("✓ " if ok else "✗ ") + n + ("" if ok else f" ({why})") for n, ok, why in self.native.status()]
        tail = "" if all(ok for _, ok, _ in self.native.status()) else "  — missing modules use a built-in fallback."
        return "   ".join(parts) + tail

    def open_folder(self, path):
        QtGui.QDesktopServices.openUrl(QtCore.QUrl.fromLocalFile(str(path)))

    def report_problems(self, title, problems):
        """Shows file/field errors. If WinAuth is hidden in the tray, a tray message is used instead."""
        text = "\n".join("• " + p for p in problems)
        if self.isVisible() and not self.isMinimized():
            box = QtWidgets.QMessageBox(self)
            box.setIcon(QtWidgets.QMessageBox.Icon.Warning)
            box.setWindowTitle(title)
            box.setText(title)
            box.setInformativeText(text[:1500])
            box.exec()
        else:
            self.tray.showMessage(title, text[:240], QtWidgets.QSystemTrayIcon.MessageIcon.Warning, 6000)

    def import_path(self, path):
        """Imports a .authwin / .json / .conf file (all or nothing) and reports every problem."""
        if not self.vault.unlocked:
            self.pending_files.append(str(path))
            return
        entries, problems = importer.read_file(path, self.native)
        if problems:
            return self.report_problems(f"Cannot import {Path(path).name}", problems)
        self.add_entries(entries)

    def import_file_dialog(self):
        path, _ = QtWidgets.QFileDialog.getOpenFileName(
            self, "Import accounts", "", "WinAuth files (*.authwin *.json *.conf *.ini);;All files (*)")
        if path:
            self.import_path(path)

    def export_authwin(self):
        if not self.vault.entries:
            return self.toast.show_msg("There are no accounts to export.")
        r = QtWidgets.QMessageBox.warning(
            self, "Export .authwin",
            "A .authwin file is plain, editable text and contains your secret keys UNENCRYPTED.\n\n"
            "Anyone who gets this file can generate your codes. Store it somewhere safe and delete it when "
            "you are done. For a protected copy use “Export encrypted backup”.\n\nContinue?",
            QtWidgets.QMessageBox.StandardButton.Yes | QtWidgets.QMessageBox.StandardButton.No,
            QtWidgets.QMessageBox.StandardButton.No)
        if r != QtWidgets.QMessageBox.StandardButton.Yes:
            return
        path, _ = QtWidgets.QFileDialog.getSaveFileName(self, "Export .authwin", "accounts.authwin", "WinAuth file (*.authwin)")
        if path:
            Path(path).write_text(importer.to_authwin(self.vault.entries), encoding="utf-8")
            self.toast.show_msg(f"Exported {len(self.vault.entries)} account(s) — keep this file safe")

    def restore_backup(self):
        path, _ = QtWidgets.QFileDialog.getOpenFileName(
            self, "Restore from backup", str(self.backup_dir), "WinAuth automatic backup (*.winbak)")
        if not path:
            return
        pw, ok = QtWidgets.QInputDialog.getText(
            self, "Backup password", "Master password this backup was made with:", QtWidgets.QLineEdit.EchoMode.Password)
        if not ok:
            return
        try:
            self.add_entries(core.Vault.read_vault_file(path, pw))
        except core.WrongPassword:
            QtWidgets.QMessageBox.warning(self, "Restore", "Wrong password for this backup.")
        except Exception as ex:
            QtWidgets.QMessageBox.warning(self, "Restore", str(ex))

    def check_bypass(self, force=False):
        """Imports files dropped into the bypass folder. Files with errors are left in place and reported."""
        if not self.vault.unlocked or self._bypass_busy:
            return
        self._bypass_busy = True
        try:
            try:
                files = sorted(p for p in self.bypass_dir.iterdir() if importer.is_candidate(p))
            except OSError:
                return
            now, all_entries, problems, ready = time.time(), [], [], []
            for p in files:
                st = p.stat()
                if now - st.st_mtime < 1.5:          # still being copied
                    continue
                key = (st.st_mtime_ns, st.st_size)
                if self._bypass_reported.get(p.name) == key:
                    continue
                entries, errs = importer.read_file(p, self.native)
                if errs:
                    problems += errs
                    self._bypass_reported[p.name] = key
                else:
                    all_entries += entries
                    ready.append(p)
            if ready:
                added = self.vault.add(all_entries)
                if added:
                    self.make_backup()
                for p in ready:
                    try:
                        if self.vault.settings.get("bypass_delete", True):
                            p.unlink()
                        else:
                            p.rename(p.with_name(p.name + ".imported"))
                    except OSError:
                        pass
                self.rebuild(animate=True)
                msg = f"Bypass folder: imported {added} account(s) from {len(ready)} file(s)"
                self.toast.show_msg(msg)
                if not self.isVisible():
                    self.tray.showMessage("WinAuth", msg, QtWidgets.QSystemTrayIcon.MessageIcon.Information, 3000)
            for name in [n for n in self._bypass_reported if not (self.bypass_dir / n).exists()]:
                self._bypass_reported.pop(name)      # file was fixed, imported or removed
            for p in ready:
                self._bypass_reported.pop(p.name, None)
            err_file = self.bypass_dir / "errors.txt"
            if problems:
                try:
                    err_file.write_text(time.strftime("%Y-%m-%d %H:%M:%S") + "\n" + "\n".join(problems) + "\n", encoding="utf-8")
                except OSError:
                    pass
                self.report_problems("Some files in the bypass folder have problems", problems)
            elif not self._bypass_reported and err_file.exists():
                try:
                    err_file.unlink()
                except OSError:
                    pass
        finally:
            self._bypass_busy = False

    # drag & drop of .authwin / .json / .conf files onto the window
    def dragEnterEvent(self, e):
        if e.mimeData().hasUrls():
            e.acceptProposedAction()

    def dropEvent(self, e):
        for u in e.mimeData().urls():
            if u.isLocalFile():
                self.import_path(u.toLocalFile())

    def handle_ipc(self, paths):
        self.show_flyout()
        for p in paths:
            self.import_path(p)

    # ---- settings / backup
    def open_settings(self):
        d = SettingsDialog(self, self.vault.settings, self.clock_text(), self.modules_text())
        d.sync_requested.connect(self.sync_time)
        self.settings_dlg = d
        ok = d.exec()
        self.settings_dlg = None
        if ok:
            self.vault.settings.update(d.values())
            self.vault.save()
            try:
                set_startup(self.vault.settings.get("startup", False))
            except Exception as ex:
                self.toast.show_msg(f"Could not change startup: {ex}")
            self.apply_theme()
            self.rebuild()
            self.toast.show_msg("Settings saved")

    def _ask_new_password(self, title):
        pw, ok = QtWidgets.QInputDialog.getText(self, title, "New password (min. 8 characters):",
                                                QtWidgets.QLineEdit.EchoMode.Password)
        if not ok:
            return None
        if len(pw) < 8:
            QtWidgets.QMessageBox.warning(self, title, "Use at least 8 characters.")
            return None
        pw2, ok = QtWidgets.QInputDialog.getText(self, title, "Repeat the password:",
                                                 QtWidgets.QLineEdit.EchoMode.Password)
        if not ok:
            return None
        if pw != pw2:
            QtWidgets.QMessageBox.warning(self, title, "Passwords do not match.")
            return None
        return pw

    def change_password(self):
        pw = self._ask_new_password("Change master password")
        if pw:
            self.vault.change_password(pw)
            self.toast.show_msg("Master password changed")

    def export_backup(self):
        path, _ = QtWidgets.QFileDialog.getSaveFileName(
            self, "Export backup", "winauth-backup.wab", "WinAuth backup (*.wab)")
        if not path:
            return
        pw = self._ask_new_password("Backup password")
        if pw:
            self.vault.export_backup(path, pw)
            self.toast.show_msg("Encrypted backup saved")

    def import_backup(self):
        path, _ = QtWidgets.QFileDialog.getOpenFileName(
            self, "Import backup", "", "WinAuth backup (*.wab)")
        if not path:
            return
        pw, ok = QtWidgets.QInputDialog.getText(self, "Backup password", "Password of this backup:",
                                                QtWidgets.QLineEdit.EchoMode.Password)
        if not ok:
            return
        try:
            self.add_entries(core.Vault.read_backup(path, pw))
        except core.WrongPassword:
            QtWidgets.QMessageBox.warning(self, "Import", "Wrong backup password.")
        except Exception as ex:
            QtWidgets.QMessageBox.warning(self, "Import", str(ex))

    def resizeEvent(self, e):
        super().resizeEvent(e)
        if self.toast.isVisible():
            self.toast.move((self.page.width() - self.toast.width()) // 2,
                            self.page.height() - self.toast.height() - 26)


def main():
    if sys.platform == "win32":
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("WinAuth.Desktop")
    app = make_app(sys.argv)
    app.setFont(QtGui.QFont("Segoe UI", 10))
    app.setStyleSheet(build_qss())
    app.setWindowIcon(QtGui.QIcon(make_logo(256)))
    # single instance: a second launch just opens the running one
    from qtcompat import QtNetwork
    QLocalServer, QLocalSocket = QtNetwork.QLocalServer, QtNetwork.QLocalSocket
    name = "WinAuth.Desktop.SingleInstance"
    sock = QLocalSocket()
    sock.connectToServer(name)
    files = [a for a in sys.argv[1:] if not a.startswith("--") and Path(a).is_file()]
    if sock.waitForConnected(300):
        sock.write(("open\n" + "\n".join(str(Path(f).resolve()) for f in files)).encode("utf-8") if files else b"show")
        sock.waitForBytesWritten(500)
        return
    QLocalServer.removeServer(name)
    server = QLocalServer()
    server.listen(name)
    w = Main()
    def on_ipc():
        c = server.nextPendingConnection()
        c.waitForReadyRead(300)
        data = bytes(c.readAll()).decode("utf-8", "replace").split("\n")
        w.handle_ipc([x for x in data[1:] if x] if data and data[0] == "open" else [])
    server.newConnection.connect(on_ipc)
    w.pending_files = [str(Path(f).resolve()) for f in files]
    if "--tray" in sys.argv:
        w.tray.showMessage("WinAuth", "Running in the tray. Click the icon to open.",
                           QtWidgets.QSystemTrayIcon.MessageIcon.Information, 2500)
    else:
        w.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
