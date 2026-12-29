#pragma once
#include <QObject>
#include <QTimer>
#include <memory>

#include "core/disk.hpp"

namespace psm::ui {

// Own thread: statvfs on a hung mount must never stall process or network sampling.
// Device counters are sampled continuously (cheap, feeds the history graphs); filesystems and
// per-process I/O only while the Disk page is visible.
class DiskMonitor : public QObject {
    Q_OBJECT
public:
    explicit DiskMonitor(QObject* parent = nullptr);

public slots:
    void start(int intervalMs);
    void setIntervalMs(int ms);
    void setWantDetails(bool on);
    void sampleNow();

signals:
    void snapshot(psm::core::DiskSnapshotPtr s);

private:
    std::unique_ptr<core::IDiskSampler> sampler_;
    QTimer* timer_;
    bool details_ = false;
};

}  // namespace psm::ui
