#pragma once
#include <QObject>
#include <QString>
#include <QTimer>
#include <memory>

#include "core/exectrace.hpp"
#include "core/security.hpp"
#include "core/services.hpp"
#include "core/units.hpp"

namespace psm::ui {

// Worker-thread owner of the systemd manager: systemctl is a subprocess and can take seconds on a busy
// machine, so it must never run on the GUI thread. Both scopes are polled so the timeline sees user services too.
class ServicesMonitor : public QObject {
    Q_OBJECT
public:
    explicit ServicesMonitor(QObject* parent = nullptr);

public slots:
    void start(int intervalMs);
    void setFast(bool on);              // true while the Services page is visible
    void refreshNow();
    void setUnitsWanted(bool on);        // timers/sockets are only polled while their page is visible
    void requestDetail(int scope, QString unit);
    void runAction(int scope, QString unit, int action);

signals:
    void serviceList(psm::core::ServiceListPtr list);
    void timerList(psm::core::TimerListPtr list);
    void socketList(psm::core::SocketListPtr list);
    void serviceDetail(psm::core::ServiceDetailPtr detail);
    void actionDone(int scope, QString unit, int action, bool ok, QString message);

private:
    std::unique_ptr<core::IServiceManager> mgr_;
    std::unique_ptr<core::IUnitManager> units_;
    bool unitsWanted_ = false;
    void refreshUnits();
    QTimer* timer_;
    int slowMs_ = 6000;
    bool busy_ = false;
};

class SecurityMonitor : public QObject {
    Q_OBJECT
public:
    explicit SecurityMonitor(QObject* parent = nullptr);

public slots:
    void scan();

signals:
    void report(psm::core::SecurityReportPtr r);

private:
    std::unique_ptr<core::ISecurityScanner> scanner_;
};

using ExecEventsPtr = std::shared_ptr<const std::vector<core::ExecEvent>>;

// Polls the kernel's process-event connector every 150 ms on its own thread.
class ExecMonitor : public QObject {
    Q_OBJECT
public:
    explicit ExecMonitor(QObject* parent = nullptr);
    ~ExecMonitor() override;

public slots:
    void start();
    void stop();

signals:
    void events(psm::ui::ExecEventsPtr ev);
    void state(bool running, QString error, quint64 lost);

private:
    void poll();
    std::unique_ptr<core::IExecTracer> tracer_;
    QTimer* timer_;
    quint64 lastLost_ = 0;
};

}  // namespace psm::ui

Q_DECLARE_METATYPE(psm::ui::ExecEventsPtr)
