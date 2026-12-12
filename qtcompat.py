"""Qt compatibility layer: PyQt6 where it exists (x64, ARM64), PyQt5 otherwise (32-bit x86 Windows).
PyQt6 has no 32-bit Windows build, so the x86 installer is built with PyQt5."""
import os

try:
    if os.environ.get("WINAUTH_QT") == "5":
        raise ImportError("Qt5 forced")
    from PyQt6 import QtCore, QtGui, QtWidgets, QtNetwork
    QT6 = True
except ImportError:  # pragma: no cover - exercised on x86 builds
    from PyQt5 import QtCore, QtGui, QtWidgets, QtNetwork
    QT6 = False
    if not hasattr(QtGui, "QShortcut"):
        QtGui.QShortcut = QtWidgets.QShortcut
    if not hasattr(QtGui, "QAction"):
        QtGui.QAction = QtWidgets.QAction

Qt = QtCore.Qt


def event_pos(ev):
    """Position of a mouse event as QPoint on both Qt versions."""
    return ev.position().toPoint() if QT6 else ev.pos()


def make_app(argv):
    if not QT6:
        QtWidgets.QApplication.setAttribute(Qt.ApplicationAttribute.AA_EnableHighDpiScaling, True)
        QtWidgets.QApplication.setAttribute(Qt.ApplicationAttribute.AA_UseHighDpiPixmaps, True)
    return QtWidgets.QApplication(argv)
