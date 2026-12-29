#include "ui/process_actions.hpp"

#include <unistd.h>

#include <QCheckBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QGridLayout>
#include <QInputDialog>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QVBoxLayout>
#include <algorithm>

namespace psm::ui {

using core::ProtectionLevel;
using core::SignalAction;

ProcessActions::ProcessActions(QWidget* parent) : QObject(parent), parent_(parent), ctl_(core::createProcessController()), ourUid_(::geteuid()) {}
ProcessActions::~ProcessActions() = default;

core::Protection ProcessActions::protection(const core::ProcessInfo& p) const { return core::classifyProcess(p.pid, p.name, p.uid, ourUid_, p.ppid); }

QString ProcessActions::unavailableReason(const core::ProcessInfo& p) const {
    const auto pr = protection(p);
    if (pr.level == ProtectionLevel::Self || pr.level == ProtectionLevel::KernelThread) return QString::fromStdString(pr.reason);
    return {};
}

bool ProcessActions::confirm(const core::ProcessInfo& p, const QString& verb, const QString& consequence, bool destructive) {
    const auto pr = protection(p);
    const QString name = QString::fromStdString(p.name);
    const QString what = QString("%1 \"%2\" (PID %3, user %4)").arg(verb, name).arg(p.pid).arg(QString::fromStdString(p.user));
    QString info = consequence;
    if (!pr.reason.empty()) info = "<b>" + QString::fromStdString(pr.reason).toHtmlEscaped() + "</b><br><br>" + consequence;
    if (pr.level == ProtectionLevel::Critical || (pr.level == ProtectionLevel::System && destructive)) {
        bool ok = false;
        const QString typed = QInputDialog::getText(parent_, "Confirm: " + verb, what + "?\n\n" + QString::fromStdString(pr.reason) + "\n\n" + consequence + "\n\nType the process name to confirm:",
                                                    QLineEdit::Normal, QString(), &ok);
        return ok && typed.trimmed() == name;
    }
    QMessageBox box(destructive || pr.level != ProtectionLevel::Normal ? QMessageBox::Warning : QMessageBox::Question, "Confirm", what + "?", QMessageBox::Yes | QMessageBox::Cancel, parent_);
    box.setTextFormat(Qt::RichText);
    box.setInformativeText(info);
    box.setDefaultButton(QMessageBox::Cancel);
    return box.exec() == QMessageBox::Yes;
}

void ProcessActions::sendSignal(core::ProcessInfo p, SignalAction a) {
    if (const QString why = unavailableReason(p); !why.isEmpty()) {
        emit finished("Not allowed: " + why, false);
        return;
    }
    const bool destructive = a == SignalAction::Terminate || a == SignalAction::Kill;
    if (a != SignalAction::Resume) {
        QString verb, consequence;
        switch (a) {
            case SignalAction::Terminate: verb = "Terminate"; consequence = "The process is asked to exit (SIGTERM) and can save its work first. Programs may ignore it."; break;
            case SignalAction::Kill: verb = "Kill"; consequence = "The process is destroyed immediately (SIGKILL). It cannot save anything, and unsaved data is lost."; break;
            default: verb = "Suspend"; consequence = "The process is frozen (SIGSTOP) until you resume it. Programs that talk to it will appear to hang."; break;
        }
        if (!confirm(p, verb, consequence, destructive || a == SignalAction::Suspend)) return;
    }
    const auto r = ctl_->signal(p.pid, p.startEpoch, a);
    emit finished(QString::fromStdString(r.message), r.ok);
}

void ProcessActions::changePriority(core::ProcessInfo p) {
    if (const QString why = unavailableReason(p); !why.isEmpty()) {
        emit finished("Not allowed: " + why, false);
        return;
    }
    bool ok = false;
    const int v = QInputDialog::getInt(parent_, "Priority", QString("Nice value for \"%1\" (PID %2).\n-20 = highest priority, 0 = normal, 19 = lowest.\nRaising the value (lower priority) works for your own processes; lowering it needs elevated privileges.").arg(QString::fromStdString(p.name)).arg(p.pid),
                                       p.nice, -20, 19, 1, &ok);
    if (!ok || v == p.nice) return;
    if (protection(p).level != ProtectionLevel::Normal && !confirm(p, "Change priority of", QString("New nice value: %1.").arg(v), false)) return;
    const auto r = ctl_->setNice(p.pid, p.startEpoch, v);
    emit finished(QString::fromStdString(r.message), r.ok);
}

void ProcessActions::changeAffinity(core::ProcessInfo p) {
    if (const QString why = unavailableReason(p); !why.isEmpty()) {
        emit finished("Not allowed: " + why, false);
        return;
    }
    const auto cur = ctl_->getAffinity(p.pid);
    if (!cur.ok) {
        emit finished(QString::fromStdString(cur.error), false);
        return;
    }
    const int n = std::max(cur.cpuCount, cur.cpus.empty() ? 0 : cur.cpus.back() + 1);
    QDialog dlg(parent_);
    dlg.setWindowTitle("CPU affinity");
    auto* lay = new QVBoxLayout(&dlg);
    lay->addWidget(new QLabel(QString("CPUs that \"%1\" (PID %2) may run on.\nThe kernel's scheduler still balances load across the chosen CPUs.").arg(QString::fromStdString(p.name)).arg(p.pid)));
    auto* grid = new QGridLayout;
    std::vector<QCheckBox*> boxes;
    for (int i = 0; i < n; ++i) {
        auto* b = new QCheckBox(QString("CPU %1").arg(i));
        b->setChecked(std::find(cur.cpus.begin(), cur.cpus.end(), i) != cur.cpus.end());
        grid->addWidget(b, i / 4, i % 4);
        boxes.push_back(b);
    }
    lay->addLayout(grid);
    auto* bb = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    auto* all = bb->addButton("All", QDialogButtonBox::ActionRole);
    lay->addWidget(bb);
    auto update = [&] {
        const bool any = std::any_of(boxes.begin(), boxes.end(), [](QCheckBox* b) { return b->isChecked(); });
        bb->button(QDialogButtonBox::Ok)->setEnabled(any);
    };
    for (auto* b : boxes) connect(b, &QCheckBox::toggled, &dlg, update);
    connect(all, &QPushButton::clicked, &dlg, [&] { for (auto* b : boxes) b->setChecked(true); });
    connect(bb, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(bb, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    update();
    if (dlg.exec() != QDialog::Accepted) return;
    std::vector<int> sel;
    for (int i = 0; i < n; ++i)
        if (boxes[size_t(i)]->isChecked()) sel.push_back(i);
    if (sel == cur.cpus) return;
    if (protection(p).level != ProtectionLevel::Normal && !confirm(p, "Change CPU affinity of", QString("The process will be limited to %1 CPU(s).").arg(sel.size()), false)) return;
    const auto r = ctl_->setAffinity(p.pid, p.startEpoch, sel);
    emit finished(QString::fromStdString(r.message), r.ok);
}

}  // namespace psm::ui
