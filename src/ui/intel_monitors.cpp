#include "ui/intel_monitors.hpp"

#include <QMetaType>

namespace psm::ui {

ServicesMonitor::ServicesMonitor(QObject* parent) : QObject(parent), mgr_(core::createServiceManager()), timer_(new QTimer(this)) {
    qRegisterMetaType<psm::core::ServiceListPtr>("psm::core::ServiceListPtr");
    qRegisterMetaType<psm::core::ServiceDetailPtr>("psm::core::ServiceDetailPtr");
    timer_->setTimerType(Qt::CoarseTimer);
    connect(timer_, &QTimer::timeout, this, &ServicesMonitor::refreshNow);
}

void ServicesMonitor::start(int ms) {
    slowMs_ = std::max(ms * 5, 5000);
    refreshNow();
    timer_->start(slowMs_);
}

void ServicesMonitor::setFast(bool on) {
    timer_->start(on ? 2500 : slowMs_);
    if (on) refreshNow();
}

void ServicesMonitor::refreshNow() {
    if (busy_) return;
    busy_ = true;
    emit serviceList(mgr_->list(core::ServiceScope::System));
    emit serviceList(mgr_->list(core::ServiceScope::User));
    busy_ = false;
}

void ServicesMonitor::requestDetail(int scope, QString unit) { emit serviceDetail(mgr_->detail(core::ServiceScope(scope), unit.toStdString(), 80)); }

void ServicesMonitor::runAction(int scope, QString unit, int action) {
    const auto r = mgr_->act(core::ServiceScope(scope), unit.toStdString(), core::ServiceAction(action));
    emit actionDone(scope, unit, action, r.ok, QString::fromStdString(r.message));
    refreshNow();
    requestDetail(scope, unit);
}

SecurityMonitor::SecurityMonitor(QObject* parent) : QObject(parent), scanner_(core::createSecurityScanner()) {
    qRegisterMetaType<psm::core::SecurityReportPtr>("psm::core::SecurityReportPtr");
}

void SecurityMonitor::scan() { emit report(scanner_->scan()); }

}  // namespace psm::ui
