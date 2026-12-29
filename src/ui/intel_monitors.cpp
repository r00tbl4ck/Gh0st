#include "ui/intel_monitors.hpp"

#include <QMetaType>

namespace psm::ui {

ServicesMonitor::ServicesMonitor(QObject* parent) : QObject(parent), mgr_(core::createServiceManager()), units_(core::createUnitManager()), timer_(new QTimer(this)) {
    qRegisterMetaType<psm::core::ServiceListPtr>("psm::core::ServiceListPtr");
    qRegisterMetaType<psm::core::ServiceDetailPtr>("psm::core::ServiceDetailPtr");
    qRegisterMetaType<psm::core::TimerListPtr>("psm::core::TimerListPtr");
    qRegisterMetaType<psm::core::SocketListPtr>("psm::core::SocketListPtr");
    timer_->setTimerType(Qt::CoarseTimer);
    connect(timer_, &QTimer::timeout, this, &ServicesMonitor::refreshNow);
}

void ServicesMonitor::start(int ms) {
    slowMs_ = std::max(ms * 5, 5000);
    refreshNow();
    timer_->start(slowMs_);
}

void ServicesMonitor::setFast(bool on) {   // also used while the Timers & Sockets page is visible
    timer_->start(on ? 2500 : slowMs_);
    if (on) refreshNow();
}

void ServicesMonitor::setUnitsWanted(bool on) {
    unitsWanted_ = on;
    if (on) refreshUnits();
}

void ServicesMonitor::refreshUnits() {
    for (auto sc : {core::ServiceScope::System, core::ServiceScope::User}) {
        emit timerList(units_->timers(sc));
        emit socketList(units_->sockets(sc));
    }
}

void ServicesMonitor::refreshNow() {
    if (busy_) return;
    busy_ = true;
    emit serviceList(mgr_->list(core::ServiceScope::System));
    emit serviceList(mgr_->list(core::ServiceScope::User));
    if (unitsWanted_) refreshUnits();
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

ExecMonitor::ExecMonitor(QObject* parent) : QObject(parent), tracer_(core::createExecTracer()), timer_(new QTimer(this)) {
    qRegisterMetaType<psm::ui::ExecEventsPtr>("psm::ui::ExecEventsPtr");
    timer_->setInterval(150);
    timer_->setTimerType(Qt::CoarseTimer);
    connect(timer_, &QTimer::timeout, this, &ExecMonitor::poll);
}
ExecMonitor::~ExecMonitor() { tracer_->stop(); }

void ExecMonitor::start() {
    std::string err;
    if (!tracer_->running() && !tracer_->start(err)) {
        emit state(false, QString::fromStdString(err), 0);
        return;
    }
    timer_->start();
    emit state(true, {}, 0);
}

void ExecMonitor::stop() {
    timer_->stop();
    tracer_->stop();
    emit state(false, {}, tracer_->stats().lost);
}

void ExecMonitor::poll() {
    auto ev = tracer_->poll();
    if (!ev.empty()) emit events(std::make_shared<const std::vector<core::ExecEvent>>(std::move(ev)));
    const auto st = tracer_->stats();
    if (st.lost != lastLost_) {
        lastLost_ = st.lost;
        emit state(true, {}, st.lost);
    }
}

}  // namespace psm::ui
