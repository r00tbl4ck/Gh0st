#include "ui/details_page.hpp"

#include <QDateTime>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSortFilterProxyModel>
#include <QTabWidget>
#include <QTableView>
#include <QVBoxLayout>
#include <algorithm>
#include <array>
#include <map>

#include "core/format.hpp"
#include "platform/linux/procfs.hpp"  // capabilityNames: pure bit->name table
#include "ui/inspect_table.hpp"
#include "ui/table_model.hpp"
#include "ui/theme.hpp"

namespace psm::ui {

namespace {
QString qs(const std::string& s) { return QString::fromStdString(s); }
QString bytes(uint64_t b) { return qs(core::formatBytes(b)); }
QString kb(uint64_t v) { return bytes(v * 1024); }
const QString kCheck = QString::fromUtf8("\xe2\x9c\x93");
}  // namespace

DetailsPage::DetailsPage(QWidget* parent) : QWidget(parent) {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 20, 24, 16);
    root->setSpacing(8);

    auto* head = new QHBoxLayout;
    title_ = new QLabel("Process Details");
    title_->setObjectName("pageTitle");
    head->addWidget(title_, 1);
    parentBtn_ = new QPushButton("Go to parent");
    refreshBtn_ = new QPushButton("Refresh");
    head->addWidget(parentBtn_);
    head->addWidget(refreshBtn_);
    root->addLayout(head);

    hint_ = new QLabel("No process selected.\nOn the Processes page, double-click a row or right-click → Inspect.");
    hint_->setObjectName("muted");
    hint_->setAlignment(Qt::AlignCenter);
    root->addWidget(hint_, 1);

    banner_ = new QLabel;
    banner_->setWordWrap(true);
    banner_->hide();
    root->addWidget(banner_);

    tabs_ = new QTabWidget;
    root->addWidget(tabs_, 1);

    // ---- Overview
    auto* ov = new QWidget;
    auto* ovl = new QVBoxLayout(ov);
    ovl->setContentsMargins(0, 8, 0, 0);
    overviewErr_ = new QLabel;
    overviewErr_->setWordWrap(true);
    overviewErr_->setStyleSheet(QString("color:%1;").arg(Theme::palette().warn.name()));
    overviewErr_->hide();
    ovl->addWidget(overviewErr_);
    auto* gridHost = new QWidget;
    grid_ = new QGridLayout(gridHost);
    grid_->setContentsMargins(0, 0, 0, 0);
    grid_->setHorizontalSpacing(18);
    grid_->setVerticalSpacing(5);
    grid_->setColumnStretch(1, 1);
    for (const char* k : {"Name", "PID", "Parent", "State", "User", "Executable", "Command line", "Working directory",
                          "Started", "Running for", "CPU", "Memory (resident)", "Virtual memory", "Shared memory",
                          "Swapped out", "Threads", "Open files", "Priority / nice", "Context switches", "Control group"})
        addRow(k);
    ovl->addWidget(gridHost);
    auto* ct = new QLabel("Child processes (double-click to inspect)");
    ct->setObjectName("muted");
    ovl->addWidget(ct);
    children_ = new InspectTable({"PID", "Name", "CPU %", "Memory"}, {0, 2, 3}, {}, false);
    children_->view->setMaximumHeight(200);
    ovl->addWidget(children_, 1);
    tabs_->addTab(ov, "Overview");

    // ---- Threads
    threads_ = new InspectTable({"TID", "Name", "State", "CPU %", "Priority", "Nice", "Policy", "RT prio", "Affinity",
                                 "Last CPU", "Started"},
                                {0, 3, 4, 5, 7, 9}, "Filter threads…");
    tabs_->addTab(threads_, "Threads");
    // ---- File descriptors
    fds_ = new InspectTable({"FD", "Type", "Mode", "Target", "Position"}, {0, 4}, "Filter by type, mode or path…");
    tabs_->addTab(fds_, "File descriptors");
    // ---- Libraries
    libs_ = new InspectTable({"Library", "Mapped", "Note"}, {1}, "Filter libraries…");
    tabs_->addTab(libs_, "Libraries");
    // ---- Environment
    env_ = new InspectTable({"Variable", "Value"}, {}, "Filter variables…");
    tabs_->addTab(env_, "Environment");
    // ---- Security
    auto* sec = new QWidget;
    auto* sl = new QVBoxLayout(sec);
    sl->setContentsMargins(0, 8, 0, 0);
    secInfo_ = new QLabel;
    secInfo_->setObjectName("infoBox");
    secInfo_->setWordWrap(true);
    secInfo_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    sl->addWidget(secInfo_);
    caps_ = new InspectTable({"Capability", "Effective", "Permitted", "Inheritable", "Bounding", "Ambient"}, {}, {}, false);
    sl->addWidget(caps_, 1);
    tabs_->addTab(sec, "Security");

    for (auto* t : {threads_, fds_, libs_, env_}) {
        t->view->setColumnWidth(0, 90);
    }
    threads_->view->setColumnWidth(1, 160);
    fds_->view->setColumnWidth(1, 130);
    fds_->view->setColumnWidth(2, 200);
    libs_->view->horizontalHeader()->setStretchLastSection(false);
    libs_->view->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
    libs_->view->setColumnWidth(1, 110);
    libs_->view->setColumnWidth(2, 120);
    env_->view->setColumnWidth(0, 260);
    children_->view->setColumnWidth(1, 200);
    caps_->view->setColumnWidth(0, 220);
    caps_->view->horizontalHeader()->setSortIndicator(-1, Qt::AscendingOrder);  // keep capability-number order
    fds_->view->horizontalHeader()->setStretchLastSection(false);
    fds_->view->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
    fds_->view->setColumnWidth(4, 110);

    connect(tabs_, &QTabWidget::currentChanged, this, [this] { requestForCurrentTab(); });
    connect(refreshBtn_, &QPushButton::clicked, this, [this] {
        if (pid_ > 0) emit onceRequest(pid_, core::SecLibs | core::SecEnv);
    });
    connect(parentBtn_, &QPushButton::clicked, this, [this] {
        if (auto* p = findProcess(pid_)) setPid(p->ppid);
    });
    connect(children_->view, &QTableView::doubleClicked, this, [this](const QModelIndex& i) {
        int pid = children_->proxy->index(i.row(), 0).data(Qt::DisplayRole).toInt();
        if (pid > 0) setPid(pid);
    });
    setPid(0);
}

void DetailsPage::setTab(int i) { tabs_->setCurrentIndex(i); }

QLabel* DetailsPage::addRow(const QString& key) {
    int r = int(rows_.size());
    auto* k = new QLabel(key);
    k->setObjectName("muted");
    k->setAlignment(Qt::AlignTop | Qt::AlignLeft);
    auto* v = new QLabel("–");
    v->setTextInteractionFlags(Qt::TextSelectableByMouse);
    v->setWordWrap(true);
    grid_->addWidget(k, r, 0);
    grid_->addWidget(v, r, 1);
    rows_.emplace_back(key, v);
    return v;
}

const core::ProcessInfo* DetailsPage::findProcess(int pid) const {
    if (!snap_) return nullptr;
    const auto& v = snap_->processes;
    auto it = std::lower_bound(v.begin(), v.end(), pid, [](const core::ProcessInfo& p, int id) { return p.pid < id; });
    return (it != v.end() && it->pid == pid) ? &*it : nullptr;
}

void DetailsPage::setPid(int pid) {
    pid_ = pid;
    seenAlive_ = false;
    exited_ = false;
    haveDetails_ = false;
    details_ = {};
    banner_->hide();
    for (auto* t : {children_, threads_, fds_, libs_, env_, caps_}) t->clear();
    for (auto& [k, l] : rows_) l->setText("–");
    secInfo_->clear();
    overviewErr_->hide();
    const bool on = pid > 0;
    tabs_->setVisible(on);
    hint_->setVisible(!on);
    parentBtn_->setVisible(on);
    refreshBtn_->setVisible(on);
    if (!on) {
        title_->setText("Process Details");
        emit liveRequest(0, 0);
        return;
    }
    title_->setText(QString("Process %1").arg(pid));
    updateOverview();
    requestForCurrentTab();
}

void DetailsPage::requestForCurrentTab() {
    if (pid_ <= 0) return;
    unsigned live = core::SecOverview;
    unsigned once = 0;
    switch (tabs_->currentIndex()) {
        case 1: live |= core::SecThreads; break;
        case 2: live |= core::SecFds; break;
        case 3: once = core::SecLibs; break;
        case 4: once = core::SecEnv; break;
        default: break;
    }
    refreshBtn_->setEnabled(once != 0);
    refreshBtn_->setToolTip(once ? "Re-read this tab" : "This tab refreshes automatically");
    emit liveRequest(pid_, live);
    if (once) emit onceRequest(pid_, once);
}

void DetailsPage::onSnapshot(core::SnapshotPtr s) {
    snap_ = s;
    if (pid_ <= 0) return;
    const auto* p = findProcess(pid_);
    if (p) {
        seenAlive_ = true;
        title_->setText(QString("%1  (PID %2)").arg(qs(p->name)).arg(pid_));
    } else if (!exited_ && !s->first) {
        exited_ = true;
        banner_->setText(QString("Process %1 has exited. Showing the last known information.").arg(pid_));
        banner_->setStyleSheet(QString("color:%1; font-weight:600;").arg(Theme::palette().bad.name()));
        banner_->show();
        emit liveRequest(0, 0);
    }
    if (p) {
        parentBtn_->setEnabled(findProcess(p->ppid) != nullptr);
        updateOverview();
        // children
        std::vector<TableModel::Row> rows;
        for (const auto& c : s->processes)
            if (c.ppid == pid_ && c.pid != pid_)
                rows.push_back({c.pid, {QString::number(c.pid), qs(c.name), QString::number(c.cpuPercent, 'f', 1), bytes(c.rssBytes)},
                                {c.pid, qs(c.name).toLower(), c.cpuPercent, qulonglong(c.rssBytes)}, {}, {}});
        children_->model->setRows(std::move(rows));
        children_->info->setText(QString("%1 children").arg(children_->model->rowCount()));
    } else if (!seenAlive_ && !s->first) {
        // PID given that is not in the list at all
        exited_ = true;
        banner_->setText(QString("No process with PID %1 exists.").arg(pid_));
        banner_->setStyleSheet(QString("color:%1; font-weight:600;").arg(Theme::palette().bad.name()));
        banner_->show();
    }
}

void DetailsPage::showError(QLabel* banner, const core::Inspection& i, unsigned section) {
    auto it = i.errors.find(section);
    banner->setText(it == i.errors.end() ? QString() : qs(it->second));
    banner->setVisible(it != i.errors.end());
}

void DetailsPage::onInspection(core::InspectionPtr ip) {
    if (!ip || ip->pid != pid_) return;
    const auto& i = *ip;
    if (i.exited) return;  // snapshot path reports the exit banner

    if (i.sections & core::SecOverview) {
        showError(overviewErr_, i, core::SecOverview);
        if (!i.errors.count(core::SecOverview)) {
            details_ = i.details;
            haveDetails_ = true;
            updateOverview();
            updateSecurity();
        }
    }
    if (i.sections & core::SecThreads) {
        threads_->setError(i.errors.count(core::SecThreads) ? qs(i.errors.at(core::SecThreads)) : QString());
        if (!i.errors.count(core::SecThreads)) {
            std::vector<TableModel::Row> rows;
            for (const auto& t : i.threads) {
                QString st = QDateTime::fromSecsSinceEpoch(qint64(t.startEpoch)).toString("yyyy-MM-dd HH:mm:ss");
                rows.push_back({t.tid,
                                {QString::number(t.tid), qs(t.name), QString(QChar(t.state)), QString::number(t.cpuPercent, 'f', 1),
                                 QString::number(t.priority), QString::number(t.nice), qs(t.policy), QString::number(t.rtPriority),
                                 qs(t.affinity), QString::number(t.lastCpu), st},
                                {t.tid, {}, {}, t.cpuPercent, t.priority, t.nice, {}, t.rtPriority, {}, t.lastCpu, t.startEpoch},
                                {}, {}});
            }
            threads_->model->setRows(std::move(rows));
            threads_->info->setText(QString("%1 threads").arg(i.threads.size()));
        }
    }
    if (i.sections & core::SecFds) {
        fds_->setError(i.errors.count(core::SecFds) ? qs(i.errors.at(core::SecFds)) : QString());
        if (!i.errors.count(core::SecFds)) {
            std::vector<TableModel::Row> rows;
            std::map<std::string, int> byType;
            int deleted = 0;
            for (const auto& f : i.fds) {
                ++byType[f.type];
                if (f.deleted) ++deleted;
                QColor tint = f.deleted ? QColor(Theme::palette().warn) : QColor();
                if (tint.isValid()) tint.setAlpha(60);
                rows.push_back({f.fd,
                                {QString::number(f.fd), qs(f.type), qs(f.mode), qs(f.target),
                                 f.position >= 0 ? QString::number(f.position) : QString()},
                                {f.fd, {}, {}, {}, qlonglong(f.position)},
                                tint, f.deleted ? qs(f.target) + "\nThe file was deleted but this process still holds it open." : QString()});
            }
            fds_->model->setRows(std::move(rows));
            QStringList parts;
            for (auto& [t, n] : byType) parts << QString("%1 %2").arg(n).arg(qs(t));
            fds_->info->setText(QString("%1 open  ·  %2").arg(i.fds.size()).arg(parts.join(", ")) +
                                (deleted ? QString("  ·  %1 deleted-but-open (highlighted)").arg(deleted) : QString()));
        }
    }
    if (i.sections & core::SecLibs) {
        libs_->setError(i.errors.count(core::SecLibs) ? qs(i.errors.at(core::SecLibs)) : QString());
        if (!i.errors.count(core::SecLibs)) {
            std::vector<TableModel::Row> rows;
            int idx = 0;
            for (const auto& l : i.libs)
                rows.push_back({idx++, {qs(l.path), bytes(l.mappedBytes), l.deleted ? "file deleted" : ""},
                                {{}, qulonglong(l.mappedBytes), {}}, {}, {}});
            libs_->model->setRows(std::move(rows));
            libs_->info->setText(QString("%1 shared libraries mapped (from /proc/%2/maps)").arg(i.libs.size()).arg(pid_));
        }
    }
    if (i.sections & core::SecEnv) {
        env_->setError(i.errors.count(core::SecEnv) ? qs(i.errors.at(core::SecEnv)) : QString());
        if (!i.errors.count(core::SecEnv)) {
            std::vector<TableModel::Row> rows;
            int idx = 0;
            for (const auto& e : i.env) rows.push_back({idx++, {qs(e.name), qs(e.value)}, {}, {}, qs(e.value)});
            env_->model->setRows(std::move(rows));
            env_->info->setText(QString("%1 variables (as set when the process started)").arg(i.env.size()));
        }
    }
}

void DetailsPage::updateOverview() {
    const core::ProcessInfo* p = findProcess(pid_);
    auto set = [this](int row, const QString& v) { rows_[size_t(row)].second->setText(v.isEmpty() ? "–" : v); };
    if (p) {
        set(0, qs(p->name));
        set(1, QString::number(p->pid));
        const auto* par = findProcess(p->ppid);
        set(2, par ? QString("%1 (PID %2)").arg(qs(par->name)).arg(p->ppid) : QString::number(p->ppid));
        static const std::map<char, const char*> states = {{'R', "Running"}, {'S', "Sleeping"}, {'D', "Uninterruptible disk sleep"},
                                                           {'Z', "Zombie"}, {'T', "Stopped"}, {'t', "Tracing stop"}, {'I', "Idle"}};
        auto sit = states.find(p->state);
        set(3, sit != states.end() ? QString("%1 (%2)").arg(sit->second).arg(QChar(p->state)) : QString(QChar(p->state)));
        set(4, QString("%1 (uid %2)").arg(qs(p->user)).arg(p->uid));
        set(5, p->metadataRestricted ? QString("access denied") : qs(p->exePath));
        set(6, qs(p->cmdline));
        set(8, QDateTime::fromSecsSinceEpoch(qint64(p->startEpoch)).toString("yyyy-MM-dd HH:mm:ss"));
        set(9, qs(core::formatDuration(double(QDateTime::currentSecsSinceEpoch()) - p->startEpoch)));
        set(10, QString("%1 %  (100 % = one core)").arg(p->cpuPercent, 0, 'f', 1));
        set(11, bytes(p->rssBytes));
        set(12, bytes(p->virtBytes));
        set(13, bytes(p->sharedBytes));
        set(15, QString::number(p->threads));
        set(17, QString("%1 / %2").arg(p->priority).arg(p->nice));
    }
    if (haveDetails_) {
        const auto& d = details_;
        if (!d.exe.empty()) set(5, qs(d.exe) + (d.exeDeleted ? "  (binary deleted from disk!)" : ""));
        if (!d.cmdline.empty()) set(6, qs(d.cmdline));
        set(7, d.cwd.empty() ? QString("not readable") : qs(d.cwd));
        set(11, bytes(d.vmRssKb * 1024) + QString("  (anon %1, file %2, shmem %3)").arg(kb(d.rssAnonKb), kb(d.rssFileKb), kb(d.rssShmemKb)));
        set(14, kb(d.vmSwapKb));
        QString fdText = d.fdCount < 0 ? QString("not readable") : QString::number(d.fdCount);
        if (d.fdSoftLimit > 0)
            fdText += d.fdSoftLimit == INT64_MAX ? "  (limit unlimited)" : QString("  (soft limit %1, hard %2)").arg(d.fdSoftLimit).arg(d.fdHardLimit);
        set(16, fdText);
        set(18, QString("%1 voluntary, %2 involuntary").arg(d.voluntaryCtxt).arg(d.nonvoluntaryCtxt));
        set(19, qs(d.cgroup));
    }
}

void DetailsPage::updateSecurity() {
    const auto& d = details_;
    QString ids = QString("<b>Identity</b><br>uid real/effective/saved/fs: %1 / %2 / %3 / %4<br>"
                          "gid real/effective/saved/fs: %5 / %6 / %7 / %8<br>supplementary groups: ")
                      .arg(d.ruid).arg(d.euid).arg(d.suid).arg(d.fsuid).arg(d.rgid).arg(d.egid).arg(d.sgid).arg(d.fsgid);
    QStringList g;
    for (unsigned x : d.groups) g << QString::number(x);
    ids += g.isEmpty() ? "none" : g.join(", ");
    static const char* sc[] = {"disabled", "strict", "filter"};
    ids += QString("<br><br><b>Hardening</b><br>no_new_privs: %1 · seccomp: %2 · ptrace tracer PID: %3")
               .arg(d.noNewPrivs ? "yes" : "no").arg(d.seccomp >= 0 && d.seccomp <= 2 ? sc[d.seccomp] : "unknown")
               .arg(d.tracerPid ? QString::number(d.tracerPid) : "none");
    QStringList notes;
    if (d.euid == 0) notes << "runs with effective uid 0 (root)";
    if (d.ruid != d.euid) notes << "real and effective uid differ (setuid in effect)";
    if (d.tracerPid) notes << "is being traced by another process";
    ids += notes.isEmpty() ? QString("<br><br><span style='color:gray'>Facts only: nothing here is a verdict on whether the process is safe.</span>")
                           : QString("<br><br><b>Notes</b><br>• %1").arg(notes.join("<br>• "));
    secInfo_->setText(ids);

    using psm::platform::capabilityNames;
    std::map<std::string, std::array<bool, 5>> table;
    const uint64_t sets[5] = {d.caps.effective, d.caps.permitted, d.caps.inheritable, d.caps.bounding, d.caps.ambient};
    for (int s = 0; s < 5; ++s)
        for (const auto& n : capabilityNames(sets[s])) table[n][size_t(s)] = true;
    // order by capability number: rebuild from bit positions
    std::vector<TableModel::Row> rows;
    uint64_t all = sets[0] | sets[1] | sets[2] | sets[3] | sets[4];
    int idx = 0;
    for (int bit = 0; bit < 64; ++bit) {
        if (!(all & (1ull << bit))) continue;
        std::string name = capabilityNames(1ull << bit)[0];
        const auto& f = table[name];
        QStringList cells{qs(name)};
        for (bool b : f) cells << (b ? kCheck : QString());
        QColor tint = f[0] ? QColor(Theme::palette().warn) : QColor();
        if (tint.isValid()) tint.setAlpha(45);
        rows.push_back({idx++, cells, {}, tint, {}});
    }
    caps_->model->setRows(std::move(rows));
    int eff = int(capabilityNames(d.caps.effective).size());
    caps_->info->setText(eff ? QString("%1 effective capabilities (highlighted)").arg(eff)
                             : QString("No effective capabilities. The bounding set only limits what could be gained."));
}

}  // namespace psm::ui
