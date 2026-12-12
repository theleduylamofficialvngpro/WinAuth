"""Generates assets/*.ico and assets/*.png (run once; the .ico files are shipped)."""
import os, sys
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from qtcompat import QtGui, QtCore, QtWidgets
from PIL import Image
Qt = QtCore.Qt
app = QtWidgets.QApplication([])
OUT = os.path.join(os.path.dirname(__file__), "..", "assets")
S = 256

def canvas():
    img = QtGui.QImage(S, S, QtGui.QImage.Format.Format_ARGB32)
    img.fill(0)
    p = QtGui.QPainter(img)
    p.setRenderHint(QtGui.QPainter.RenderHint.Antialiasing)
    return img, p

def tile(p, c1, c2):
    g = QtGui.QLinearGradient(0, 0, S, S)
    g.setColorAt(0, QtGui.QColor(c1)); g.setColorAt(1, QtGui.QColor(c2))
    p.setPen(Qt.PenStyle.NoPen); p.setBrush(g)
    p.drawRoundedRect(QtCore.QRectF(0, 0, S, S), S * .22, S * .22)

def shield(p, color="#4f8cff", scale=1.0, dx=0, dy=0):
    s = S * scale
    ox, oy = dx + (S - s) / 2, dy + (S - s) / 2
    pt = lambda x, y: QtCore.QPointF(ox + s * x, oy + s * y)
    sh = QtGui.QPainterPath()
    sh.moveTo(pt(.5, .17)); sh.lineTo(pt(.78, .28))
    sh.cubicTo(pt(.78, .58), pt(.68, .74), pt(.5, .84))
    sh.cubicTo(pt(.32, .74), pt(.22, .58), pt(.22, .28)); sh.closeSubpath()
    p.setPen(Qt.PenStyle.NoPen); p.setBrush(QtGui.QColor(255, 255, 255, 240)); p.drawPath(sh)
    p.setPen(QtGui.QPen(QtGui.QColor(color), s * .075, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
    p.setBrush(Qt.BrushStyle.NoBrush)
    ck = QtGui.QPainterPath(); ck.moveTo(pt(.38, .5)); ck.lineTo(pt(.47, .6)); ck.lineTo(pt(.64, .39)); p.drawPath(ck)

def save(name, img):
    img.save(os.path.join(OUT, name + ".png"))
    Image.open(os.path.join(OUT, name + ".png")).save(os.path.join(OUT, name + ".ico"),
        sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])

# WinAuth: shield
img, p = canvas(); tile(p, "#4f8cff", "#8b5cf6"); shield(p); p.end(); save("winauth", img)

# Launcher: shield + green play badge
img, p = canvas(); tile(p, "#4f8cff", "#8b5cf6"); shield(p, scale=.86, dx=-12, dy=-8)
p.setPen(Qt.PenStyle.NoPen); p.setBrush(QtGui.QColor("#22c55e")); p.drawEllipse(QtCore.QRectF(140, 140, 104, 104))
tri = QtGui.QPainterPath(); tri.moveTo(174, 166); tri.lineTo(174, 218); tri.lineTo(218, 192); tri.closeSubpath()
p.setBrush(QtGui.QColor("white")); p.drawPath(tri); p.end(); save("launcher", img)

# uninstall: "delete file" = page with folded corner + red trash can
img, p = canvas(); tile(p, "#ef4444", "#b91c1c")
p.setPen(Qt.PenStyle.NoPen); p.setBrush(QtGui.QColor(255, 255, 255, 235))
page = QtGui.QPainterPath(); page.moveTo(70, 36); page.lineTo(150, 36); page.lineTo(200, 86); page.lineTo(200, 220)
page.quadTo(200, 232, 188, 232); page.lineTo(82, 232); page.quadTo(70, 232, 70, 220); page.closeSubpath(); p.drawPath(page)
p.setBrush(QtGui.QColor(0, 0, 0, 40)); fold = QtGui.QPainterPath(); fold.moveTo(150, 36); fold.lineTo(150, 78); fold.quadTo(150, 86, 158, 86); fold.lineTo(200, 86); fold.closeSubpath(); p.drawPath(fold)
p.setBrush(QtGui.QColor("#b91c1c"))                       # trash can
p.drawRoundedRect(QtCore.QRectF(96, 112, 80, 14), 5, 5); p.drawRoundedRect(QtCore.QRectF(124, 102, 24, 14), 4, 4)
body = QtGui.QPainterPath(); body.moveTo(103, 132); body.lineTo(169, 132); body.lineTo(163, 205); body.quadTo(162, 214, 153, 214)
body.lineTo(119, 214); body.quadTo(110, 214, 109, 205); body.closeSubpath(); p.drawPath(body)
p.setPen(QtGui.QPen(QtGui.QColor(255, 255, 255, 230), 6, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
for x in (121, 136, 151): p.drawLine(x, 147, x + (0 if x == 136 else (1 if x > 136 else -1)), 198)
p.end(); save("uninstall", img)

# installer: box with down arrow
img, p = canvas(); tile(p, "#10b981", "#06b6d4")
p.setPen(Qt.PenStyle.NoPen); p.setBrush(QtGui.QColor(255, 255, 255, 235))
p.drawRoundedRect(QtCore.QRectF(52, 150, 152, 70), 14, 14)
p.setBrush(QtGui.QColor("#0e9f8a")); p.drawRoundedRect(QtCore.QRectF(84, 176, 88, 12), 6, 6)
p.setPen(QtGui.QPen(QtGui.QColor("white"), 22, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
p.drawLine(128, 40, 128, 118); ar = QtGui.QPainterPath(); ar.moveTo(92, 88); ar.lineTo(128, 124); ar.lineTo(164, 88); p.setBrush(Qt.BrushStyle.NoBrush); p.drawPath(ar)
p.end(); save("installer", img)
print("icons:", sorted(f for f in os.listdir(OUT) if f.endswith(".ico")))
