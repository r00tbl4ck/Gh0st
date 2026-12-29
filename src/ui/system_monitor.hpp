#pragma once
#include <QObject>
#include <QTimer>
#include <memory>

#include "core/inspect.hpp"
#include "core/types.hpp"


namespace psm::ui {

// Lives in a worker thread: samples the system on a timer so /proc scanning
// never blocks the GUI. Snapshots are immutable and shared by pointer.
class SystemMonitor : public QObject {
    Q_OBJECT
public:
    explicit SystemMonitor(QObject* parent = nullptr);

public slots:
    void start(int intervalMs);
    void setIntervalMs(int ms);
    void sampleNow();
    // Live inspection of one process, refreshed on every sampling tick (pid <= 0 disables).
    void setLiveInspect(int pid, unsigned sections);
    // One-shot inspection (static data such as libraries / environment).
    void inspectOnce(int pid, unsigned sections);

signals:
    void snapshot(psm::core::SnapshotPtr s);
    void inspection(psm::core::InspectionPtr i);

private:
    std::unique_ptr<core::ISystemSampler> sampler_;
    std::unique_ptr<core::IProcessInspector> inspector_;
    int livePid_ = 0;
    unsigned liveSections_ = 0;
    QTimer* timer_;
};

}  // namespace psm::ui
