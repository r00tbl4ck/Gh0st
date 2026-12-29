#include "ui/services_page.hpp"

#include <QComboBox>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLabel>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSplitter>
#include <QTabWidget>
#include <QVBoxLayout>
#include <QFontDatabase>
#include <QHash>
#include <QScrollBar>
#include <QSignalBlocker>

#include "core/format.hpp"
#include "ui/inspect_table.hpp"
#include "ui/stat_card.hpp"

namespace psm::ui {

namespace {
QString qs(const std::string& s) { return QString::fromStdString(s); }
enum Col { CUnit, CDesc, CActive, CSub, CEnabled, CPid, CMem, CCpu, CLoad, ColCount };
QColor alpha(QColor c, int a) { c.setAlpha(a); return c; }
}  // namespace

ServicesPage::ServicesPage(QWidget* parent) : QWidget(parent) {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 20, 24, 16);
    root->setSpacing(8);
    auto* head = new QHBoxLayout;
    auto* title = new QLabel("Services");
    title->setObjectName("pageTitle");
    head->addWidget(title);
    head->addStretch(1);
    scope_ = new QComboBox;
    scope_->addItem("System services", int(core::ServiceScope::System));
    scope_->addItem("User services", int(core::ServiceScope::User));
    state_ = new QComboBox;
    state_->addItems({"All", "Running", "Failed", "Active (any)", "Inactive", "Enabled at boot", "Disabled", "Not loaded"});
    head->addWidget(scope_);
    head->addWidget(state_);
    root->addLayout(head);

    auto* cards = new QHBoxLayout;
    cards->setSpacing(10);
    cards->addWidget(total_ = new StatCard("Services"));
    cards->addWidget(running_ = new StatCard("Running"));
    cards->addWidget(failed_ = new StatCard("Failed"));
    cards->addWidget(enabled_ = new StatCard("Enabled at boot"));
    running_->setAccent(Theme::palette().good);
    failed_->setAccent(Theme::palette().bad);
    enabled_->setAccent(Theme::palette().mem);
    root->addLayout(cards);

    banner_ = new QLabel;
    banner_->setWordWrap(true);
    banner_->setStyleSheet(QString("color:%1;").arg(Theme::palette().warn.name()));
    banner_->hide();
    root->addWidget(banner_);

    table_ = new InspectTable({"Service", "Description", "Active", "State", "Enabled", "PID", "Memory", "CPU", "Load"}, {CPid, CMem, CCpu}, "Filter services…");
    table_->view->setSelectionMode(QAbstractItemView::SingleSelection);
    const int w[] = {240, 250, 80, 90, 90, 65, 85, 60};
    for (int i = 0; i < ColCount - 1; ++i) table_->view->setColumnWidth(i, w[i]);

    // detail area
    auto* detail = new QWidget;
    auto* dl = new QVBoxLayout(detail);
    dl->setContentsMargins(0, 6, 0, 0);
    auto* bar = new QHBoxLayout;
    start_ = new QPushButton("Start");
    stop_ = new QPushButton("Stop");
    restart_ = new QPushButton("Restart");
    enable_ = new QPushButton("Enable at boot");
    disable_ = new QPushButton("Disable");
    pidBtn_ = new QPushButton("Inspect main process");
    result_ = new QLabel;
    result_->setObjectName("muted");
    result_->setWordWrap(true);
    for (auto* b : {start_, stop_, restart_, enable_, disable_}) bar->addWidget(b);
    bar->addSpacing(12);
    bar->addWidget(pidBtn_);
    bar->addWidget(result_, 1);
    dl->addLayout(bar);
    tabs_ = new QTabWidget;
    props_ = new InspectTable({"Property", "Value"}, {}, "", false);
    props_->view->setColumnWidth(0, 150);
    props_->view->sortByColumn(-1, Qt::AscendingOrder);
    props_->view->setAlternatingRowColors(false);
    journal_ = new QPlainTextEdit;
    journal_->setReadOnly(true);
    journal_->setLineWrapMode(QPlainTextEdit::NoWrap);
    QFont mono = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    mono.setPointSizeF(9);
    journal_->setFont(mono);
    tabs_->addTab(props_, "Properties");
    tabs_->addTab(journal_, "Journal (recent)");
    dl->addWidget(tabs_, 1);

    auto* split = new QSplitter(Qt::Vertical);
    split->setChildrenCollapsible(false);
    split->addWidget(table_);
    split->addWidget(detail);
    split->setSizes({330, 260});
    root->addWidget(split, 1);

    auto* note = new QLabel("Start/stop/enable use systemctl. For system services your desktop's authentication prompt (polkit) asks for permission; Gh0st never escalates privileges itself. "
                            "Stopping or disabling a core service asks for stronger confirmation.");
    note->setObjectName("muted");
    note->setWordWrap(true);
    root->addWidget(note);

    connect(scope_, &QComboBox::currentIndexChanged, this, [this] { selected_.clear(); rebuild(); });
    connect(state_, &QComboBox::currentIndexChanged, this, [this] { rebuild(); });
    connect(table_->filter, &QLineEdit::textChanged, this, [this] { rebuild(); });
    connect(table_->view->selectionModel(), &QItemSelectionModel::currentRowChanged, this, [this] { selectionChanged(); });
    connect(start_, &QPushButton::clicked, this, [this] { confirmAndAct(core::ServiceAction::Start); });
    connect(stop_, &QPushButton::clicked, this, [this] { confirmAndAct(core::ServiceAction::Stop); });
    connect(restart_, &QPushButton::clicked, this, [this] { confirmAndAct(core::ServiceAction::Restart); });
    connect(enable_, &QPushButton::clicked, this, [this] { confirmAndAct(core::ServiceAction::Enable); });
    connect(disable_, &QPushButton::clicked, this, [this] { confirmAndAct(core::ServiceAction::Disable); });
    connect(pidBtn_, &QPushButton::clicked, this, [this] { if (selectedPid_ > 0) emit inspectRequested(selectedPid_); });
    updateButtons();
}

core::ServiceScope ServicesPage::scope() const { return core::ServiceScope(scope_->currentData().toInt()); }
QString ServicesPage::currentUnit() const { return selected_; }

void ServicesPage::onList(core::ServiceListPtr l) {
    // CPU rate from consecutive cumulative counters.
    for (const auto& u : l->units) {
        if (u.cpuNsec < 0) continue;
        const QString key = QString::number(int(l->scope)) + u.name.c_str();
        auto it = prevCpu_.find(key);
        if (it != prevCpu_.end() && l->timestamp > it->t && u.cpuNsec >= it->cpuNsec) cpuRate_[key] = double(u.cpuNsec - it->cpuNsec) / 1e9 / (l->timestamp - it->t) * 100.0;
        prevCpu_[key] = {u.cpuNsec, l->timestamp};
    }
    lists_[int(l->scope)] = l;
    if (l->scope == scope()) rebuild();
}

void ServicesPage::rebuild() {
    const auto& l = lists_[int(scope())];
    if (!l) return;
    banner_->setVisible(!l->error.empty());
    if (!l->error.empty()) {
        banner_->setText(qs(l->error));
        table_->model->setRows({});
        table_->info->clear();
        total_->setValue("–");
        return;
    }
    int loaded = 0, running = 0, failed = 0, enabled = 0;
    for (const auto& u : l->units) {
        if (u.loadState == "unloaded") continue;
        ++loaded;
        running += u.subState == "running";
        failed += u.activeState == "failed";
    }
    for (const auto& u : l->units) enabled += u.fileState == "enabled" || u.fileState == "enabled-runtime";
    total_->setValue(QString::number(loaded));
    total_->setSubtitle(QString("%1 unit files installed").arg(l->units.size()));
    running_->setValue(QString::number(running));
    failed_->setValue(QString::number(failed));
    failed_->setSubtitle(failed ? "systemd reports these as failed" : "none");
    enabled_->setValue(QString::number(enabled));

    const int f = state_->currentIndex();
    std::vector<TableModel::Row> rows;
    const QString prefix = QString::number(int(l->scope));
    for (const auto& u : l->units) {
        bool keep = true;
        switch (f) {
            case 1: keep = u.subState == "running"; break;
            case 2: keep = u.activeState == "failed"; break;
            case 3: keep = u.activeState == "active" || u.activeState == "activating" || u.activeState == "deactivating"; break;
            case 4: keep = u.activeState == "inactive" && u.loadState != "unloaded"; break;
            case 5: keep = u.fileState == "enabled" || u.fileState == "enabled-runtime"; break;
            case 6: keep = u.fileState == "disabled"; break;
            case 7: keep = u.loadState == "unloaded" || u.loadState == "not-found"; break;
            default: break;
        }
        if (!keep) continue;
        TableModel::Row r;
        r.key = qint64(qHash(qs(u.name)));
        const auto cpu = cpuRate_.find(prefix + qs(u.name));
        r.cells = {qs(u.name), qs(u.description), qs(u.activeState), qs(u.subState), u.fileState.empty() ? QString("—") : qs(u.fileState), u.mainPid > 0 ? QString::number(u.mainPid) : QString("—"),
                   u.memoryBytes >= 0 ? qs(core::formatBytes(uint64_t(u.memoryBytes))) : QString("—"), cpu != cpuRate_.end() ? QString("%1 %").arg(*cpu, 0, 'f', *cpu < 10 ? 1 : 0) : QString("—"),
                   qs(u.loadState)};
        r.sort = {qs(u.name).toLower(), {}, {}, {}, {}, u.mainPid, qlonglong(u.memoryBytes), cpu != cpuRate_.end() ? *cpu : -1.0, {}};
        if (u.activeState == "failed") {
            r.tint = alpha(Theme::palette().bad, 60);
            r.tooltip = "systemd marks this unit as failed (it exited with an error, was killed, or exceeded a limit). The Journal tab shows why.";
        } else if (u.loadState == "masked") {
            r.tint = alpha(Theme::palette().muted, 40);
            r.tooltip = "Masked: cannot be started by anyone until it is unmasked.";
        } else if (u.subState == "running") {
            r.tint = alpha(Theme::palette().good, 18);
        }
        rows.push_back(std::move(r));
    }
    table_->model->setRows(std::move(rows));
    table_->info->setText(QString("%1 shown · sampled in %2 ms").arg(table_->proxy->rowCount()).arg(l->costMs, 0, 'f', 0));
    updateButtons();
    // keep the selection on the same unit across refreshes
    if (!selected_.isEmpty()) {
        for (int i = 0; i < table_->proxy->rowCount(); ++i)
            if (table_->proxy->index(i, CUnit).data().toString() == selected_) {
                QSignalBlocker b(table_->view->selectionModel());
                table_->view->selectionModel()->setCurrentIndex(table_->proxy->index(i, 0), QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
                break;
            }
    }
}

void ServicesPage::selectUnit(const QString& name) {
    for (int i = 0; i < table_->proxy->rowCount(); ++i)
        if (table_->proxy->index(i, CUnit).data().toString() == name) {
            table_->view->selectRow(i);
            return;
        }
}

void ServicesPage::selectionChanged() {
    const QModelIndex cur = table_->view->currentIndex();
    if (!cur.isValid()) return;
    selected_ = table_->proxy->index(cur.row(), CUnit).data().toString();
    const QString pid = table_->proxy->index(cur.row(), CPid).data().toString();
    selectedPid_ = pid == "—" ? 0 : pid.toInt();
    detail_.reset();
    props_->model->setRows({});
    journal_->setPlainText("Loading…");
    result_->clear();
    updateButtons();
    emit detailRequested(int(scope()), selected_);
}

void ServicesPage::updateButtons() {
    const bool have = !selected_.isEmpty();
    const auto& l = lists_[int(scope())];
    const core::ServiceUnit* u = nullptr;
    if (have && l)
        for (const auto& x : l->units)
            if (qs(x.name) == selected_) { u = &x; break; }
    const bool active = u && (u->activeState == "active" || u->activeState == "activating");
    const bool usable = u && u->loadState != "masked" && u->loadState != "not-found";
    start_->setEnabled(!busy_ && usable && !active);
    stop_->setEnabled(!busy_ && u && active);
    restart_->setEnabled(!busy_ && usable);
    const bool canEnable = u && !u->fileState.empty() && u->fileState != "static" && u->fileState != "masked" && u->fileState != "transient" && u->fileState != "generated" && u->fileState != "indirect";
    enable_->setEnabled(!busy_ && canEnable && u->fileState != "enabled");
    disable_->setEnabled(!busy_ && canEnable && u->fileState == "enabled");
    pidBtn_->setEnabled(selectedPid_ > 0);
    start_->setToolTip(!have ? "Select a service first" : QString());
    enable_->setToolTip(u && !canEnable ? "This unit has no [Install] section (static/generated/transient), so it cannot be enabled or disabled." : QString());
}

void ServicesPage::onDetail(core::ServiceDetailPtr d) {
    if (qs(d->name) != selected_ || d->scope != scope()) return;
    detail_ = d;
    if (!d->error.empty()) {
        props_->setError(qs(d->error));
        props_->model->setRows({});
    } else {
        props_->setError({});
        std::vector<TableModel::Row> rows;
        int i = 0;
        for (const auto& p : d->props) {
            TableModel::Row r;
            r.key = i++;
            r.cells = {qs(p.first), qs(p.second)};
            rows.push_back(std::move(r));
        }
        props_->model->setRows(std::move(rows));
    }
    if (!d->journalError.empty() && d->journal.empty()) journal_->setPlainText(qs(d->journalError));
    else {
        QStringList l;
        for (const auto& s : d->journal) l << qs(s);
        journal_->setPlainText(l.join('\n'));
        journal_->verticalScrollBar()->setValue(journal_->verticalScrollBar()->maximum());
    }
    updateButtons();
}

void ServicesPage::confirmAndAct(core::ServiceAction a) {
    if (selected_.isEmpty()) return;
    const std::string unit = selected_.toStdString();
    const bool system = scope() == core::ServiceScope::System;
    const bool risky = a == core::ServiceAction::Stop || a == core::ServiceAction::Disable || a == core::ServiceAction::Restart;
    const bool critical = core::isCriticalService(unit) && risky;
    QString text = QString("%1 %2 (%3 scope)?").arg(qs(core::serviceActionName(a)), selected_, system ? "system" : "user");
    text[0] = text[0].toUpper();
    QString info;
    if (system) info = "Your desktop will ask you to authenticate. ";
    if (a == core::ServiceAction::Enable) info += "It will start automatically at boot/login from now on.";
    else if (a == core::ServiceAction::Disable) info += "It will no longer start automatically; it keeps running until stopped.";
    else if (a == core::ServiceAction::Stop) info += "Programs that depend on it may stop working.";
    else if (a == core::ServiceAction::Restart) info += "The service is stopped and started again; connections it holds are dropped.";
    if (critical) {
        info += "\n\nThis is a core service. Stopping, disabling or restarting it can end your desktop session, drop your network or lock you out of the machine.";
        bool ok = false;
        const QString typed = QInputDialog::getText(this, text, info + "\n\nType the service name to confirm:", QLineEdit::Normal, QString(), &ok);
        if (!ok || typed.trimmed() != selected_) {
            if (ok) result_->setText("Not confirmed: the name did not match.");
            return;
        }
    } else {
        QMessageBox box(QMessageBox::Question, "Confirm", text, QMessageBox::Yes | QMessageBox::Cancel, this);
        box.setInformativeText(info);
        box.setDefaultButton(QMessageBox::Cancel);
        if (box.exec() != QMessageBox::Yes) return;
    }
    busy_ = true;
    result_->setText("Working…");
    updateButtons();
    emit actionRequested(int(scope()), selected_, int(a));
}

void ServicesPage::onActionDone(int sc, QString unit, int action, bool ok, QString message) {
    busy_ = false;
    if (unit == selected_ && sc == int(scope())) {
        result_->setStyleSheet(QString("color:%1;").arg((ok ? Theme::palette().good : Theme::palette().warn).name()));
        result_->setText(QString("%1 %2: %3").arg(qs(core::serviceActionName(core::ServiceAction(action))), ok ? "succeeded" : "failed", message));
    }
    updateButtons();
}

}  // namespace psm::ui
