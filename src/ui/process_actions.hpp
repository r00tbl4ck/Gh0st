#pragma once
#include <QObject>
#include <memory>

#include "core/proccontrol.hpp"
#include "core/types.hpp"

class QWidget;

namespace psm::ui {

// Confirmation dialogs plus the call into the platform controller for signals, priority and CPU affinity.
// Every destructive action is confirmed; processes that are system-owned or session-critical need the name typed.
// The calls are single syscalls (microseconds), so they run on the GUI thread.
class ProcessActions : public QObject {
    Q_OBJECT
public:
    explicit ProcessActions(QWidget* dialogParent);
    ~ProcessActions() override;

    core::Protection protection(const core::ProcessInfo& p) const;
    // Why an action is unavailable ("" when it is available).
    QString unavailableReason(const core::ProcessInfo& p) const;

    void sendSignal(core::ProcessInfo p, core::SignalAction a);
    void changePriority(core::ProcessInfo p);
    void changeAffinity(core::ProcessInfo p);

signals:
    void finished(QString message, bool ok);

private:
    bool confirm(const core::ProcessInfo& p, const QString& verb, const QString& consequence, bool destructive);

    QWidget* parent_;
    std::unique_ptr<core::IProcessController> ctl_;
    unsigned ourUid_;
};

}  // namespace psm::ui
