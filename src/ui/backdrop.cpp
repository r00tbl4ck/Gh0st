#include "ui/backdrop.hpp"

#include <QLinearGradient>
#include <QPaintEvent>
#include <QPainter>
#include <QRadialGradient>
#include <QRandomGenerator>
#include <QSettings>
#include <QShowEvent>

#include "ui/theme.hpp"

namespace psm::ui {

namespace {
constexpr int kCell = 18;      // pixels per rain column / row
bool g_rain = QSettings().value("ui/rain", true).toBool();
const QString kGlyphs = QStringLiteral("ｱｲｳｴｵｶｷｸｹｺｻｼｽｾｿﾀﾁﾂﾃﾅﾆﾇﾈﾉﾊﾋﾌﾍﾎﾏﾐﾑﾒﾓﾔﾕﾖﾗﾘﾙﾚﾛﾜﾝ0123456789ABCDEF:=*+<>");
}  // namespace

bool BackdropStack::rainEnabled() { return g_rain; }
void BackdropStack::setRainEnabled(bool on) {
    g_rain = on;
    QSettings().setValue("ui/rain", on);
}

BackdropStack::BackdropStack(QWidget* parent) : QStackedWidget(parent) {
    timer_.setInterval(110);
    connect(&timer_, &QTimer::timeout, this, &BackdropStack::tick);
}

void BackdropStack::rebuild() {
    const int n = width() / kCell + 1;
    const int rows = height() / kCell + 1;
    cols_.assign(size_t(n), Column{});
    auto* rng = QRandomGenerator::global();
    for (auto& c : cols_) {
        c.length = 6 + int(rng->bounded(14));
        c.head = double(rng->bounded(unsigned(rows + c.length))) - c.length;
        c.speed = 0.25 + rng->generateDouble() * 0.55;   // rows per tick
    }
}

void BackdropStack::resizeEvent(QResizeEvent* e) {
    QStackedWidget::resizeEvent(e);
    rebuild();
}
void BackdropStack::showEvent(QShowEvent* e) {
    QStackedWidget::showEvent(e);
    if (cols_.empty()) rebuild();
    timer_.start();
}
void BackdropStack::hideEvent(QHideEvent* e) {
    QStackedWidget::hideEvent(e);
    timer_.stop();
}

void BackdropStack::tick() {
    if (!g_rain || !window() || !window()->isActiveWindow()) return;   // no repaint churn while in the background
    const int rows = height() / kCell + 1;
    auto* rng = QRandomGenerator::global();
    for (auto& c : cols_) {
        c.head += c.speed;
        if (c.head - c.length > rows) {
            c.length = 6 + int(rng->bounded(14));
            c.head = -double(rng->bounded(20));
            c.speed = 0.25 + rng->generateDouble() * 0.55;
        }
    }
    ++frame_;
    update();
}

void BackdropStack::paintEvent(QPaintEvent* e) {
    const Palette& pal = Theme::palette();
    const bool dark = Theme::isDark();
    QPainter p(this);
    p.fillRect(e->rect(), pal.window);

    // Digital rain: dim glyph trails, brightest at the head.
    if (g_rain) {
        QFont f = font();
        f.setPixelSize(kCell - 5);
        p.setFont(f);
        for (size_t ci = 0; ci < cols_.size(); ++ci) {
            const Column& c = cols_[ci];
            const int x = int(ci) * kCell;
            for (int k = 0; k < c.length; ++k) {
                const int row = int(c.head) - k;
                if (row < 0) continue;
                const int y = row * kCell;
                if (y > height() || y + kCell < e->rect().top() || y > e->rect().bottom()) continue;
                const quint32 h = quint32(ci) * 2654435761u + quint32(row) * 40503u + (k == 0 ? frame_ : (frame_ / 9) * quint32(k & 1)) * 97u;
                const QChar g = kGlyphs.at(int(h % quint32(kGlyphs.size())));
                QColor col = pal.accent;
                const double fade = 1.0 - double(k) / c.length;
                col.setAlpha(int((k == 0 ? (dark ? 70 : 60) : (dark ? 26 : 24)) * fade + (k == 0 ? 0 : 4)));
                p.setPen(col);
                p.drawText(QRect(x, y, kCell, kCell), Qt::AlignCenter, QString(g));
            }
        }
    } else {
        QColor dot = pal.accent;
        dot.setAlpha(dark ? 38 : 40);
        p.setPen(Qt::NoPen);
        p.setBrush(dot);
        for (int y = kCell / 2; y < height(); y += kCell)
            for (int x = kCell / 2; x < width(); x += kCell) p.drawEllipse(QPointF(x, y), 1.0, 1.0);
    }

    // Scanlines + vignette come from a cached overlay.
    const qreal dpr = devicePixelRatioF();
    const QSize px = size() * dpr;
    const QRgb key = pal.window.rgba() ^ (dark ? 0x1u : 0x2u);
    if (overlay_.isNull() || overlaySize_ != px || overlayKey_ != key) {
        overlay_ = QPixmap(px);
        overlay_.setDevicePixelRatio(dpr);
        overlay_.fill(Qt::transparent);
        QPainter o(&overlay_);
        QColor sl = dark ? QColor(0, 0, 0, 40) : QColor(0, 40, 20, 8);
        o.setPen(QPen(sl, 1));
        for (int y = 0; y < height(); y += 3) o.drawLine(0, y, width(), y);
        QRadialGradient vg(QPointF(width() / 2.0, height() / 2.0), qMax(width(), height()) * 0.75);
        QColor edge = pal.window;
        edge.setAlpha(dark ? 150 : 90);
        QColor mid = pal.window;
        mid.setAlpha(0);
        vg.setColorAt(0.55, mid);
        vg.setColorAt(1, edge);
        o.fillRect(rect(), vg);
        overlaySize_ = px;
        overlayKey_ = key;
    }
    p.drawPixmap(0, 0, overlay_);
}

void BackdropSide::paintEvent(QPaintEvent*) {
    const Palette& pal = Theme::palette();
    const bool dark = Theme::isDark();
    QPainter p(this);
    QLinearGradient g(0, 0, 0, height());
    g.setColorAt(0, pal.panelAlt);
    g.setColorAt(1, pal.panel);
    p.fillRect(rect(), g);

    // Fine grid.
    QColor line = pal.accent;
    line.setAlpha(dark ? 7 : 10);
    p.setPen(QPen(line, 1));
    for (int x = 0; x < width(); x += 16) p.drawLine(x, 0, x, height());
    for (int y = 0; y < height(); y += 16) p.drawLine(0, y, width(), y);

    // Keep the menu readable: the grid only shows at the edges.
    QLinearGradient fade(0, 0, 0, height());
    QColor c = pal.panelAlt;
    c.setAlpha(225);
    fade.setColorAt(0, c);
    c = pal.panel;
    c.setAlpha(190);
    fade.setColorAt(0.5, c);
    c.setAlpha(40);
    fade.setColorAt(1, c);
    p.fillRect(rect(), fade);

    p.setPen(QPen(pal.border, 1));
    p.drawLine(width() - 1, 0, width() - 1, height());
    QColor glow = pal.accent;
    glow.setAlpha(60);
    p.setPen(QPen(glow, 1));
    p.drawLine(width() - 2, 0, width() - 2, height());
}

}  // namespace psm::ui
