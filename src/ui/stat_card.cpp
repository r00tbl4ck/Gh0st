#include "ui/stat_card.hpp"

#include <QLinearGradient>
#include <QPainter>
#include <QPainterPath>
#include <QVBoxLayout>

#include "ui/theme.hpp"

namespace psm::ui {

StatCard::StatCard(const QString& title, QWidget* parent) : QWidget(parent) {
    title_ = new QLabel(title.toUpper());
    title_->setObjectName("cardTitle");
    value_ = new QLabel("–");
    value_->setObjectName("cardValue");
    sub_ = new QLabel;
    sub_->setObjectName("muted");
    sub_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);   // long subtitles clip instead of forcing the page wider
    sub_->setMinimumWidth(0);
    title_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    value_->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    auto* l = new QVBoxLayout(this);
    l->setContentsMargins(16, 10, 10, 10);
    l->setSpacing(3);
    l->addWidget(title_);
    l->addWidget(value_);
    l->addWidget(sub_);
}

void StatCard::setValue(const QString& v) { value_->setText(v); }
void StatCard::setSubtitle(const QString& s) { sub_->setText(s); }
void StatCard::setAccent(const QColor& c) {
    accent_ = c;
    customAccent_ = true;
    update();
}

void StatCard::paintEvent(QPaintEvent*) {
    const Palette& pal = Theme::palette();
    const QColor accent = customAccent_ ? accent_ : pal.accent;
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing);
    const QRectF r = QRectF(rect()).adjusted(0.5, 0.5, -0.5, -0.5);
    QPainterPath path;
    path.addRoundedRect(r, 5, 5);
    QLinearGradient bg(r.topLeft(), r.bottomRight());
    bg.setColorAt(0, pal.panelAlt);
    bg.setColorAt(1, pal.panel);
    p.fillPath(path, bg);
    p.save();
    p.setClipPath(path);
    QLinearGradient glow(r.left(), r.top(), r.left(), r.bottom());
    QColor g = accent;
    g.setAlpha(Theme::isDark() ? 12 : 14);
    glow.setColorAt(0, g);
    g.setAlpha(0);
    glow.setColorAt(1, g);
    p.fillRect(r, glow);
    p.restore();
    p.setPen(QPen(pal.border, 1));
    p.setBrush(Qt::NoBrush);
    p.drawPath(path);
    // Terminal-style corner brackets in the card colour.
    p.setPen(QPen(accent, 1.6, Qt::SolidLine, Qt::SquareCap));
    const double L = 11, o = 1.5;
    p.drawLine(QPointF(r.left() + o, r.top() + o + L), QPointF(r.left() + o, r.top() + o));
    p.drawLine(QPointF(r.left() + o, r.top() + o), QPointF(r.left() + o + L, r.top() + o));
    p.drawLine(QPointF(r.right() - o - L, r.bottom() - o), QPointF(r.right() - o, r.bottom() - o));
    p.drawLine(QPointF(r.right() - o, r.bottom() - o), QPointF(r.right() - o, r.bottom() - o - L));
}

}  // namespace psm::ui
