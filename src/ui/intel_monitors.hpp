#pragma once
#include <QObject>
#include <QString>
#include <QTimer>
#include <memory>

#include "core/security.hpp"
#include "core/services.hpp"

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
    void requestDetail(int scope, QString unit);
    void runAction(int scope, QString unit, int action);

signals:
    void serviceList(psm::core::ServiceListPtr list);
    void serviceDetail(psm::core::ServiceDetailPtr detail);
    void actionDone(int scope, QString unit, int action, bool ok, QString message);

private:
    std::unique_ptr<core::IServiceManager> mgr_;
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

}  // namespace psm::ui
