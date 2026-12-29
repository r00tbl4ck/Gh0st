#pragma once
#include <QObject>
#include <QTimer>
#include <memory>

#include "core/memory.hpp"

namespace psm::ui {

// Worker-thread access to the memory inspector. System counters refresh only while the Memory page is visible.
class MemoryMonitor : public QObject {
    Q_OBJECT
public:
    explicit MemoryMonitor(QObject* parent = nullptr);

public slots:
    void setWantSystem(bool on);
    void setIntervalMs(int ms);
    void inspectProcess(int pid);
    void readBytes(int pid, quint64 address, int length);

signals:
    void systemMemory(psm::core::SystemMemoryPtr s);
    void processMemory(psm::core::ProcessMemoryPtr p);
    void bytesRead(int pid, quint64 address, std::shared_ptr<const psm::core::MemoryBytes> bytes);

private:
    std::unique_ptr<core::IMemoryInspector> insp_;
    QTimer* timer_;
};

}  // namespace psm::ui
