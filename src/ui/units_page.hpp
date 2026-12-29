#pragma once
#include <QWidget>

#include "core/units.hpp"

class QComboBox;
class QLabel;
class QTabWidget;
class QTimer;

namespace psm::ui {

class InspectTable;
class StatCard;

// systemd timers and sockets (read-only): what runs when, and what listens where.
class UnitsPage : public QWidget {
    Q_OBJECT
public:
    explicit UnitsPage(QWidget* parent = nullptr);
    void setTab(int i);

public slots:
    void onTimers(psm::core::TimerListPtr l);
    void onSockets(psm::core::SocketListPtr l);

private:
    core::ServiceScope scope() const;
    void rebuildTimers();
    void rebuildSockets();

    StatCard *timerTotal_, *timerActive_, *timerNext_, *sockTotal_, *sockListening_, *sockAccept_;
    QComboBox* scope_;
    QTabWidget* tabs_;
    InspectTable *timers_, *sockets_;
    QLabel* banner_;
    core::TimerListPtr tl_[2];
    core::SocketListPtr sl_[2];
    QTimer* tick_;   // keeps the "in 3h" column current between polls
};

}  // namespace psm::ui
