#include "ui/icons.hpp"
#include <cmath>

#include <QPainter>
#include <QPainterPath>
#include <QPixmap>


namespace psm::ui {

namespace {

void draw(QPainter& p, const QString& n) {
    // 24x24 design grid.
    if (n == "dashboard") {
        p.drawRoundedRect(QRectF(3.5, 3.5, 7, 9), 1.8, 1.8);
        p.drawRoundedRect(QRectF(13.5, 3.5, 7, 5), 1.8, 1.8);
        p.drawRoundedRect(QRectF(13.5, 11.5, 7, 9), 1.8, 1.8);
        p.drawRoundedRect(QRectF(3.5, 15.5, 7, 5), 1.8, 1.8);
    } else if (n == "processes") {
        for (int i = 0; i < 3; ++i) {
            const double y = 6.5 + i * 5.5;
            p.drawPoint(QPointF(4.5, y));
            p.drawLine(QPointF(9, y), QPointF(20, y));
        }
        p.drawLine(QPointF(9, 6.5), QPointF(16, 6.5));
    } else if (n == "details") {
        p.drawEllipse(QPointF(10.5, 10.5), 6, 6);
        p.drawLine(QPointF(15, 15), QPointF(20, 20));
        p.drawLine(QPointF(8, 10.5), QPointF(13, 10.5));
    } else if (n == "network") {
        p.drawLine(QPointF(8, 19), QPointF(8, 5));
        p.drawLine(QPointF(8, 5), QPointF(4.5, 8.5));
        p.drawLine(QPointF(8, 5), QPointF(11.5, 8.5));
        p.drawLine(QPointF(16, 5), QPointF(16, 19));
        p.drawLine(QPointF(16, 19), QPointF(12.5, 15.5));
        p.drawLine(QPointF(16, 19), QPointF(19.5, 15.5));
    } else if (n == "connections") {
        p.drawEllipse(QPointF(5.5, 12), 2.6, 2.6);
        p.drawEllipse(QPointF(18.5, 6), 2.6, 2.6);
        p.drawEllipse(QPointF(18.5, 18), 2.6, 2.6);
        p.drawLine(QPointF(8, 10.8), QPointF(16, 7.2));
        p.drawLine(QPointF(8, 13.2), QPointF(16, 16.8));
    } else if (n == "ports") {
        p.drawRoundedRect(QRectF(4, 8, 16, 11), 2, 2);
        for (int i = 0; i < 4; ++i) p.drawLine(QPointF(7.5 + i * 3, 8), QPointF(7.5 + i * 3, 4.5));
        p.drawLine(QPointF(9, 13.5), QPointF(15, 13.5));
    } else if (n == "dns") {
        p.drawEllipse(QPointF(12, 12), 8.5, 8.5);
        p.drawEllipse(QPointF(12, 12), 3.6, 8.5);
        p.drawLine(QPointF(3.5, 12), QPointF(20.5, 12));
        p.drawLine(QPointF(5, 7.5), QPointF(19, 7.5));
        p.drawLine(QPointF(5, 16.5), QPointF(19, 16.5));
    } else if (n == "packets") {
        p.drawRoundedRect(QRectF(3.5, 6, 17, 12), 2, 2);
        p.drawLine(QPointF(4, 7), QPointF(12, 13));
        p.drawLine(QPointF(20, 7), QPointF(12, 13));
    } else if (n == "memory") {
        p.drawRoundedRect(QRectF(6, 6, 12, 12), 2, 2);
        for (int i = 0; i < 3; ++i) {
            const double v = 9.5 + i * 2.5;
            p.drawLine(QPointF(v, 6), QPointF(v, 3.5));
            p.drawLine(QPointF(v, 18), QPointF(v, 20.5));
            p.drawLine(QPointF(6, v), QPointF(3.5, v));
            p.drawLine(QPointF(18, v), QPointF(20.5, v));
        }
        p.drawRect(QRectF(10, 10, 4, 4));
    } else if (n == "disk") {
        p.drawEllipse(QPointF(12, 6.5), 7.5, 2.8);
        p.drawLine(QPointF(4.5, 6.5), QPointF(4.5, 17.5));
        p.drawLine(QPointF(19.5, 6.5), QPointF(19.5, 17.5));
        QPainterPath a;
        a.moveTo(4.5, 17.5);
        a.arcTo(QRectF(4.5, 14.7, 15, 5.6), 180, 180);
        p.drawPath(a);
        QPainterPath b;
        b.moveTo(4.5, 12);
        b.arcTo(QRectF(4.5, 9.2, 15, 5.6), 180, 180);
        p.drawPath(b);
    } else if (n == "settings") {
        const double ys[] = {7, 12, 17}, xs[] = {15, 8, 13};
        for (int i = 0; i < 3; ++i) {
            p.drawLine(QPointF(4, ys[i]), QPointF(20, ys[i]));
            p.save();
            p.setBrush(p.pen().color());
            p.drawEllipse(QPointF(xs[i], ys[i]), 2.1, 2.1);
            p.restore();
        }
    } else if (n == "services") {
        for (int i = 0; i < 3; ++i) {
            const double y = 6 + i * 6;
            p.drawRoundedRect(QRectF(3.5, y - 2.3, 17, 4.6), 2.3, 2.3);
            p.save();
            p.setBrush(p.pen().color());
            p.drawEllipse(QPointF(i == 1 ? 8 : 16, y), 1.5, 1.5);
            p.restore();
        }
    } else if (n == "timers") {
        p.drawEllipse(QPointF(12, 13), 7.5, 7.5);
        p.drawLine(QPointF(12, 13), QPointF(12, 8.5));
        p.drawLine(QPointF(12, 13), QPointF(15.2, 14.8));
        p.drawLine(QPointF(9.5, 3.8), QPointF(14.5, 3.8));
    } else if (n == "security") {
        QPainterPath sh;
        sh.moveTo(12, 3.5);
        sh.lineTo(19.5, 6.5);
        sh.lineTo(19.5, 12);
        sh.cubicTo(19.5, 16.5, 16, 19.5, 12, 21);
        sh.cubicTo(8, 19.5, 4.5, 16.5, 4.5, 12);
        sh.lineTo(4.5, 6.5);
        sh.closeSubpath();
        p.drawPath(sh);
        p.drawLine(QPointF(8.8, 12), QPointF(11, 14.3));
        p.drawLine(QPointF(11, 14.3), QPointF(15.4, 9.6));
    } else if (n == "timeline") {
        p.drawLine(QPointF(5, 4), QPointF(5, 20));
        for (int i = 0; i < 3; ++i) {
            const double y = 6 + i * 6;
            p.drawEllipse(QPointF(5, y), 1.6, 1.6);
            p.drawLine(QPointF(9, y), QPointF(i == 1 ? 15 : 20, y));
        }
    } else {
        p.drawEllipse(QPointF(12, 12), 6, 6);
    }
}

QPixmap render(const QString& name, const QColor& c, int px) {
    const qreal dpr = 2.0;
    QPixmap pm(int(px * dpr), int(px * dpr));
    pm.setDevicePixelRatio(dpr);
    pm.fill(Qt::transparent);
    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing);
    p.scale(px / 24.0, px / 24.0);
    QPen pen(c, 1.7, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin);
    p.setPen(pen);
    p.setBrush(Qt::NoBrush);
    draw(p, name);
    return pm;
}

}  // namespace

QIcon navIcon(const QString& name, const QColor& normal, const QColor& selected) {
    QIcon ic;
    ic.addPixmap(render(name, normal, 20), QIcon::Normal, QIcon::Off);
    ic.addPixmap(render(name, selected, 20), QIcon::Selected, QIcon::Off);
    ic.addPixmap(render(name, selected, 20), QIcon::Active, QIcon::Off);
    return ic;
}

QPixmap appPixmap(int px) {
    QPixmap pm(px, px);
    pm.fill(Qt::transparent);
    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing);
    p.scale(px / 34.0, px / 34.0);
    const QColor accent("#35d67f"), tile("#060707");
    p.setPen(QPen(accent, 1.4));
    p.setBrush(tile);
    p.drawRoundedRect(QRectF(0.7, 0.7, 32.6, 32.6), 7, 7);
    QPainterPath star;
    for (int i = 0; i < 8; ++i) {
        const double ang = M_PI / 4 * i - M_PI / 2, r = (i % 2 == 0) ? 12.5 : 4.2;
        const QPointF pt(17 + r * std::cos(ang), 17 + r * std::sin(ang));
        if (i == 0) star.moveTo(pt);
        else star.lineTo(pt);
    }
    star.closeSubpath();
    p.setPen(Qt::NoPen);
    p.setBrush(accent);
    p.drawPath(star);
    p.setBrush(tile);
    p.drawEllipse(QPointF(17, 17), 2.2, 2.2);
    return pm;
}

}  // namespace psm::ui
