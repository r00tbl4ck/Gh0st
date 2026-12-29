#include "ui/disk_monitor.hpp"

#include <QMetaType>

namespace psm::ui {

DiskMonitor::DiskMonitor(QObject* parent) : QObject(parent), sampler_(core::createDiskSampler()), timer_(new QTimer(this)) {
    qRegisterMetaType<psm::core::DiskSnapshotPtr>("psm::core::DiskSnapshotPtr");
    timer_->setTimerType(Qt::CoarseTimer);
    connect(timer_, &QTimer::timeout, this, &DiskMonitor::sampleNow);
}

void DiskMonitor::start(int ms) {
    sampleNow();
    timer_->start(ms);
}

void DiskMonitor::setIntervalMs(int ms) { timer_->start(ms); }

void DiskMonitor::setWantDetails(bool on) {
    const bool was = details_;
    details_ = on;
    if (on && !was) sampleNow();
}

void DiskMonitor::sampleNow() {
    unsigned parts = core::DiskDevices;
    if (details_) parts |= core::DiskFilesystems | core::DiskProcesses;
    emit snapshot(sampler_->sample(parts));
}

}  // namespace psm::ui
