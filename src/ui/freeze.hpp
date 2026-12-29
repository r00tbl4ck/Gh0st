#pragma once
#include <QObject>

namespace psm::ui {

// Holding Ctrl freezes every live table so rows stop moving while you aim at one; releasing Ctrl applies the
// newest data. Switching to another window also releases the freeze (a missed key-up would otherwise stick).
class Freeze : public QObject {
    Q_OBJECT
public:
    static Freeze& instance();
    static bool active() { return instance().on_; }
    bool eventFilter(QObject* o, QEvent* e) override;

signals:
    void changed(bool frozen);

private:
    Freeze();
    void set(bool on);
    bool on_ = false;
};

}  // namespace psm::ui
