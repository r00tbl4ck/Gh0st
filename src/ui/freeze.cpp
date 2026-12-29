#include "ui/freeze.hpp"

#include <QApplication>
#include <QEvent>
#include <QKeyEvent>

namespace psm::ui {

Freeze& Freeze::instance() {
    // Owned by the QApplication (its parent); a function-static object would be destroyed a second time at exit.
    static Freeze* f = new Freeze;
    return *f;
}

Freeze::Freeze() : QObject(qApp) {
    qApp->installEventFilter(this);
    connect(qApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState s) {
        if (s != Qt::ApplicationActive) set(false);
    });
}

void Freeze::set(bool on) {
    if (on == on_) return;
    on_ = on;
    emit changed(on);
}

bool Freeze::eventFilter(QObject*, QEvent* e) {
    if (e->type() == QEvent::KeyPress || e->type() == QEvent::KeyRelease) {
        auto* k = static_cast<QKeyEvent*>(e);
        if (k->key() == Qt::Key_Control) set(e->type() == QEvent::KeyPress);
        else if (on_ && !(k->modifiers() & Qt::ControlModifier)) set(false);   // Ctrl was released while another widget had focus
    } else if (e->type() == QEvent::WindowDeactivate) {
        set(false);
    }
    return false;
}

}  // namespace psm::ui
