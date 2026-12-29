#include "ui/graph_widget.hpp"

#include <QLinearGradient>
#include <QPainter>
#include <QPainterPath>
#include <algorithm>
#include <cmath>

#include "ui/theme.hpp"

namespace psm::ui {

GraphWidget::GraphWidget(QWidget* parent) : QWidget(parent) {
    fmt_ = [](double v) { return QString::number(v, 'f', 1); };
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
}

void GraphWidget::setTitle(const QString& t) { title_ = t; update(); }
void GraphWidget::setCapacity(int p) { capacity_ = std::max(10, p); }
void GraphWidget::setFormatter(std::function<QString(double)> f) { fmt_ = std::move(f); }
void GraphWidget::setCompact(bool c) { compact_ = c; updateGeometry(); update(); }
void GraphWidget::setFixedRange(double lo, double hi) { fixed_ = true; lo_ = lo; hi_ = hi; }

int GraphWidget::addSeries(const QString& name, const QColor& color) {
    series_.push_back({name, color, {}});
    return series_.size() - 1;
}
void GraphWidget::setSeriesColor(int i, const QColor& c) {
    if (i >= 0 && i < series_.size()) series_[i].color = c;
}

double GraphWidget::lastValue(int i) const {
    return (i >= 0 && i < series_.size() && !series_[i].data.isEmpty()) ? series_[i].data.last() : 0.0;
}

void GraphWidget::push(int i, double v) {
    if (i < 0 || i >= series_.size()) return;
    auto& d = series_[i].data;
    d.push_back(v);
    while (d.size() > capacity_) d.removeFirst();
    update();
}

void GraphWidget::paintEvent(QPaintEvent*) {
    const Palette& pal = Theme::palette();
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);

    QRectF outer = QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5);
    QLinearGradient bg(outer.topLeft(), outer.bottomLeft());
    bg.setColorAt(0, pal.panelAlt);
    bg.setColorAt(1, pal.panel);
    p.setPen(QPen(pal.border, 1));
    p.setBrush(bg);
    p.drawRoundedRect(outer, 4, 4);
    p.setPen(QPen(pal.accent, 1.4, Qt::SolidLine, Qt::SquareCap));
    {
        const double L = compact_ ? 6 : 10;
        p.drawLine(outer.topLeft() + QPointF(1, L), outer.topLeft() + QPointF(1, 1));
        p.drawLine(outer.topLeft() + QPointF(1, 1), outer.topLeft() + QPointF(L, 1));
        p.drawLine(outer.bottomRight() - QPointF(L, 1), outer.bottomRight() - QPointF(1, 1));
        p.drawLine(outer.bottomRight() - QPointF(1, 1), outer.bottomRight() - QPointF(1, L));
    }

    const int pad = compact_ ? 6 : 10;
    QFont tf = font();
    tf.setPointSizeF(compact_ ? 8.5 : 9.5);
    p.setFont(tf);
    const int headH = QFontMetrics(tf).height() + 4;

    // Header: title on the left, legend/current values on the right.
    p.setPen(pal.muted);
    p.drawText(QRectF(pad, 4, width() - 2 * pad, headH), Qt::AlignLeft | Qt::AlignVCenter, title_);

    double x = width() - pad;
    for (int i = series_.size() - 1; i >= 0; --i) {
        const auto& s = series_[i];
        QString txt = compact_ ? fmt_(lastValue(i)) : QString("%1 %2").arg(s.name, fmt_(lastValue(i)));
        int w = QFontMetrics(tf).horizontalAdvance(txt);
        p.setPen(pal.text);
        p.drawText(QRectF(x - w, 4, w, headH), Qt::AlignRight | Qt::AlignVCenter, txt);
        x -= w;
        if (!compact_) {
            p.setBrush(s.color);
            p.setPen(Qt::NoPen);
            p.drawEllipse(QPointF(x - 8, 4 + headH / 2.0), 3.5, 3.5);
            x -= 22;
        }
        if (compact_) break;  // tiles show one value
    }

    QRectF plot(pad, 4 + headH + 2, width() - 2 * pad, height() - (4 + headH + 2) - pad);
    if (plot.width() < 10 || plot.height() < 10) return;

    // Scale.
    double lo = lo_, hi = hi_;
    if (!fixed_) {
        double mx = 0;
        for (const auto& s : series_)
            for (double v : s.data) mx = std::max(mx, v);
        if (mx <= 0) mx = 1;
        double mag = std::pow(10.0, std::floor(std::log10(mx)));
        double n = mx / mag;
        hi = (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * mag;
        lo = 0;
    }
    if (hi <= lo) hi = lo + 1;

    // Grid.
    QColor gridC = pal.grid;
    gridC.setAlpha(150);
    p.setPen(QPen(gridC, 1, Qt::DotLine));
    const int rows = compact_ ? 2 : 4;
    for (int r = 0; r <= rows; ++r) {
        double y = plot.top() + plot.height() * r / rows;
        p.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y));
    }
    if (!compact_) {
        p.setPen(pal.muted);
        QFont sf = tf;
        sf.setPointSizeF(8);
        p.setFont(sf);
        p.drawText(QRectF(plot.left() + 3, plot.top() + 1, 120, 14), Qt::AlignLeft, fmt_(hi));
        p.setFont(tf);
    }

    // Series.
    const double step = plot.width() / (capacity_ - 1);
    for (const auto& s : series_) {
        int n = s.data.size();
        if (n < 2) continue;
        QPainterPath line;
        QPointF prev, last;
        for (int i = 0; i < n; ++i) {
            double px = plot.right() - (n - 1 - i) * step;
            double v = std::clamp((s.data[i] - lo) / (hi - lo), 0.0, 1.0);
            double py = plot.bottom() - v * plot.height();
            const QPointF cur(px, py);
            if (i == 0) line.moveTo(cur);
            else {   // gentle smoothing: cubic through the midpoint, never overshooting the data
                const double mx = (prev.x() + cur.x()) / 2;
                line.cubicTo(QPointF(mx, prev.y()), QPointF(mx, cur.y()), cur);
            }
            prev = cur;
            last = cur;
        }
        QPainterPath area = line;
        area.lineTo(plot.right(), plot.bottom());
        area.lineTo(plot.right() - (n - 1) * step, plot.bottom());
        area.closeSubpath();
        QLinearGradient fillG(0, plot.top(), 0, plot.bottom());
        QColor f1 = s.color, f0 = s.color;
        f1.setAlpha(120);
        f0.setAlpha(6);
        fillG.setColorAt(0, f1);
        fillG.setColorAt(1, f0);
        p.setPen(Qt::NoPen);
        p.setBrush(fillG);
        p.drawPath(area);
        p.setPen(QPen(s.color, compact_ ? 1.3 : 1.8, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
        p.setBrush(Qt::NoBrush);
        p.drawPath(line);
        // Marker on the newest value.
        QColor halo = s.color;
        halo.setAlpha(70);
        p.setPen(Qt::NoPen);
        p.setBrush(halo);
        p.drawEllipse(last, compact_ ? 3.5 : 6.0, compact_ ? 3.5 : 6.0);
        p.setBrush(s.color);
        p.drawEllipse(last, compact_ ? 1.8 : 3.0, compact_ ? 1.8 : 3.0);
    }
}

}  // namespace psm::ui
