#pragma once
#include <QPixmap>
#include <QStackedWidget>
#include <QTimer>
#include <QWidget>
#include <vector>

namespace psm::ui {

// Window background: base colour, faint "digital rain", scanlines and a vignette.
class BackdropStack : public QStackedWidget {
    Q_OBJECT
public:
    explicit BackdropStack(QWidget* parent = nullptr);
    static bool rainEnabled();
    static void setRainEnabled(bool on);

protected:
    void paintEvent(QPaintEvent*) override;
    void resizeEvent(QResizeEvent*) override;
    void showEvent(QShowEvent*) override;
    void hideEvent(QHideEvent*) override;

private:
    struct Column { double head; double speed; int length; };
    void rebuild();
    void tick();
    std::vector<Column> cols_;
    QTimer timer_;
    QPixmap overlay_;        // scanlines + vignette, rendered once per size/theme (repainting them every rain frame was the main cost)
    QRgb overlayKey_ = 0;
    QSize overlaySize_;
    quint32 frame_ = 0;
};

// Sidebar background: gradient with a fine diagonal grid.
class BackdropSide : public QWidget {
    Q_OBJECT
public:
    using QWidget::QWidget;

protected:
    void paintEvent(QPaintEvent*) override;
};

}  // namespace psm::ui
