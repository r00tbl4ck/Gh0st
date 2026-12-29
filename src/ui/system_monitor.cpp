#include "ui/system_monitor.hpp"

namespace psm::ui {

SystemMonitor::SystemMonitor(QObject* parent)
    : QObject(parent), sampler_(core::createSystemSampler()), inspector_(core::createProcessInspector()), timer_(new QTimer(this)) {
    qRegisterMetaType<psm::core::SnapshotPtr>("psm::core::SnapshotPtr");
    qRegisterMetaType<psm::core::InspectionPtr>("psm::core::InspectionPtr");
    timer_->setTimerType(Qt::CoarseTimer);
    connect(timer_, &QTimer::timeout, this, &SystemMonitor::sampleNow);
}

void SystemMonitor::start(int intervalMs) {
    sampleNow();  // establishes the baseline immediately
    timer_->start(intervalMs);
}

void SystemMonitor::setIntervalMs(int ms) { timer_->start(ms); }

void SystemMonitor::sampleNow() {
    emit snapshot(sampler_->sample());
    if (livePid_ > 0) emit inspection(inspector_->inspect(livePid_, liveSections_));
}

void SystemMonitor::setLiveInspect(int pid, unsigned sections) {
    livePid_ = pid;
    liveSections_ = sections;
    if (pid > 0) emit inspection(inspector_->inspect(pid, sections));
}

void SystemMonitor::inspectOnce(int pid, unsigned sections) {
    if (pid > 0) emit inspection(inspector_->inspect(pid, sections));
}

}  // namespace psm::ui
