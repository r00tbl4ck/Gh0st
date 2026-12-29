#pragma once
#include <QWidget>
#include <memory>

#include "core/memory.hpp"
#include "core/types.hpp"

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;
class QTabWidget;

namespace psm::ui {

class InspectTable;
class StatCard;

// System memory accounting, and a read-only look at one process's address space.
class MemoryPage : public QWidget {
    Q_OBJECT
public:
    explicit MemoryPage(QWidget* parent = nullptr);
    void showProcess(int pid);   // switches to the Process tab and loads it
    void showTab(int i);

public slots:
    void onSystem(psm::core::SystemMemoryPtr s);
    void onProcess(psm::core::ProcessMemoryPtr p);
    void onBytes(int pid, quint64 address, std::shared_ptr<const psm::core::MemoryBytes> bytes);
    void onSnapshot(psm::core::SnapshotPtr s);

signals:
    void processRequested(int pid);
    void readRequested(int pid, quint64 address, int length);

private:
    void rebuildRegions();
    void requestProcess();
    void requestBytes(qint64 delta);
    void rebuildTop();

    QTabWidget* tabs_;
    // system tab
    StatCard *total_, *avail_, *cache_, *swap_, *faults_;
    InspectTable *meminfo_, *vm_, *top_;
    core::SystemMemoryPtr prevSys_, sys_;
    core::SnapshotPtr snap_;
    // process tab
    QSpinBox* pid_;
    QPushButton *inspect_, *refresh_;
    QComboBox* kind_;
    QCheckBox* wx_;
    QLabel *summary_, *banner_;
    InspectTable* regions_;
    QLineEdit* addr_;
    QComboBox* len_;
    QPushButton *read_, *prev_, *next_;
    QPlainTextEdit* hex_;
    QLabel* viewerNote_;
    core::ProcessMemoryPtr proc_;
    int shownPid_ = 0;
    quint64 lastAddr_ = 0;
    int lastLen_ = 256;
};

}  // namespace psm::ui
