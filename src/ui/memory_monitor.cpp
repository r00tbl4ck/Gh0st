#include "ui/memory_monitor.hpp"

#include <QMetaType>

namespace psm::ui {

MemoryMonitor::MemoryMonitor(QObject* parent) : QObject(parent), insp_(core::createMemoryInspector()), timer_(new QTimer(this)) {
    qRegisterMetaType<psm::core::SystemMemoryPtr>("psm::core::SystemMemoryPtr");
    qRegisterMetaType<psm::core::ProcessMemoryPtr>("psm::core::ProcessMemoryPtr");
    qRegisterMetaType<std::shared_ptr<const psm::core::MemoryBytes>>("std::shared_ptr<const psm::core::MemoryBytes>");
    timer_->setInterval(1000);
    timer_->setTimerType(Qt::CoarseTimer);
    connect(timer_, &QTimer::timeout, this, [this] { emit systemMemory(insp_->system()); });
}

void MemoryMonitor::setWantSystem(bool on) {
    if (on) {
        emit systemMemory(insp_->system());
        timer_->start();
    } else {
        timer_->stop();
    }
}

void MemoryMonitor::setIntervalMs(int ms) { timer_->setInterval(ms); }

void MemoryMonitor::inspectProcess(int pid) { emit processMemory(insp_->inspect(pid)); }

void MemoryMonitor::readBytes(int pid, quint64 address, int length) {
    emit bytesRead(pid, address, std::make_shared<const core::MemoryBytes>(insp_->readBytes(pid, address, size_t(length))));
}

}  // namespace psm::ui
