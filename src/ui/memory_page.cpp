#include "ui/memory_page.hpp"

#include <QCheckBox>
#include <QComboBox>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QSplitter>
#include <QTabWidget>
#include <QVBoxLayout>
#include <algorithm>
#include <map>

#include "core/format.hpp"
#include "ui/inspect_table.hpp"
#include "ui/stat_card.hpp"

namespace psm::ui {

namespace {
QString qs(const std::string& s) { return QString::fromStdString(s); }
QString kbText(uint64_t kb) { return qs(core::formatBytes(kb * 1024)); }
QString addrText(uint64_t a) { return QString("%1").arg(a, 12, 16, QChar('0')); }

const std::map<std::string, const char*>& descriptions() {
    static const std::map<std::string, const char*> d = {
        {"MemTotal", "Total usable RAM"},
        {"MemFree", "RAM that is completely unused"},
        {"MemAvailable", "Estimate of memory available to start applications without swapping"},
        {"Buffers", "Block-device buffers"},
        {"Cached", "Page cache (file contents); includes Shmem"},
        {"SwapCached", "Swapped-out pages that are also still in RAM"},
        {"Active", "Recently used memory, reclaimed last"},
        {"Inactive", "Memory not recently used, reclaimed first"},
        {"Active(anon)", "Active memory not backed by a file"},
        {"Inactive(anon)", "Inactive memory not backed by a file"},
        {"Active(file)", "Active page cache"},
        {"Inactive(file)", "Inactive page cache"},
        {"Unevictable", "Cannot be reclaimed (mlock, ramfs)"},
        {"Mlocked", "Locked into RAM by mlock()"},
        {"SwapTotal", "Total swap space"},
        {"SwapFree", "Unused swap space"},
        {"Dirty", "Modified data waiting to be written to disk"},
        {"Writeback", "Data being written to disk right now"},
        {"AnonPages", "Memory not backed by files, mapped into user space"},
        {"Mapped", "Files mapped with mmap (libraries, executables)"},
        {"Shmem", "tmpfs and shared memory"},
        {"KReclaimable", "Kernel memory that can be reclaimed under pressure"},
        {"Slab", "Kernel object caches"},
        {"SReclaimable", "Slab that can be reclaimed"},
        {"SUnreclaim", "Slab that cannot be reclaimed"},
        {"KernelStack", "Kernel stacks of all threads"},
        {"PageTables", "Page tables that map virtual to physical memory"},
        {"NFS_Unstable", "NFS data sent but not yet committed"},
        {"Bounce", "Bounce buffers for old devices"},
        {"CommitLimit", "Total address space the kernel will hand out (overcommit policy)"},
        {"Committed_AS", "Address space promised to processes so far"},
        {"VmallocTotal", "Size of the kernel's vmalloc area (address space, not RAM)"},
        {"Percpu", "Per-CPU allocations"},
        {"AnonHugePages", "Anonymous memory backed by transparent huge pages"},
        {"HardwareCorrupted", "RAM the hardware reported as faulty"},
        {"HugePages_Total", "Pages in the huge page pool (count)"},
        {"HugePages_Free", "Huge pages not yet in use (count)"},
        {"Hugepagesize", "Size of one huge page"},
        {"Hugetlb", "Memory reserved for huge pages"},
    };
    return d;
}
bool isCount(const std::string& n) { return n.rfind("HugePages_", 0) == 0; }
}  // namespace

MemoryPage::MemoryPage(QWidget* parent) : QWidget(parent) {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 20, 24, 16);
    root->setSpacing(8);
    auto* title = new QLabel("Memory");
    title->setObjectName("pageTitle");
    root->addWidget(title);
    tabs_ = new QTabWidget;
    root->addWidget(tabs_, 1);

    // ---- System tab
    auto* sysTab = new QWidget;
    auto* sl = new QVBoxLayout(sysTab);
    sl->setContentsMargins(0, 10, 0, 0);
    auto* cards = new QHBoxLayout;
    cards->setSpacing(10);
    cards->addWidget(total_ = new StatCard("RAM installed"));
    cards->addWidget(avail_ = new StatCard("Available"));
    cards->addWidget(cache_ = new StatCard("Page cache + buffers"));
    cards->addWidget(swap_ = new StatCard("Swap used"));
    cards->addWidget(faults_ = new StatCard("Major page faults"));
    sl->addLayout(cards);
    meminfo_ = new InspectTable({"Field", "Value", "Meaning"}, {1}, "Filter fields…");
    meminfo_->view->setColumnWidth(0, 170);
    meminfo_->view->setColumnWidth(1, 100);
    meminfo_->view->sortByColumn(-1, Qt::AscendingOrder);
    vm_ = new InspectTable({"Kernel counter", "Total", "Per second"}, {1, 2}, "", false);
    vm_->view->setColumnWidth(0, 160);
    vm_->view->setColumnWidth(1, 110);
    vm_->view->sortByColumn(-1, Qt::AscendingOrder);
    top_ = new InspectTable({"PID", "Process", "Resident", "% of RAM"}, {0, 2, 3}, "", false);
    top_->view->setColumnWidth(0, 60);
    top_->view->setColumnWidth(1, 140);
    top_->view->setColumnWidth(2, 90);
    auto* right = new QWidget;
    auto* rl = new QVBoxLayout(right);
    rl->setContentsMargins(0, 0, 0, 0);
    auto* tl = new QLabel("Largest processes (resident memory) — double-click for their address space");
    tl->setObjectName("muted");
    rl->addWidget(tl);
    rl->addWidget(top_, 3);
    auto* vl = new QLabel("Paging activity since boot");
    vl->setObjectName("muted");
    rl->addWidget(vl);
    rl->addWidget(vm_, 2);
    auto* split = new QSplitter(Qt::Horizontal);
    split->setChildrenCollapsible(false);
    split->addWidget(meminfo_);
    split->addWidget(right);
    split->setSizes({560, 460});
    sl->addWidget(split, 1);
    tabs_->addTab(sysTab, "System");

    // ---- Process tab
    auto* pt = new QWidget;
    auto* pl = new QVBoxLayout(pt);
    pl->setContentsMargins(0, 10, 0, 0);
    pl->setSpacing(6);
    auto* bar = new QHBoxLayout;
    bar->addWidget(new QLabel("PID"));
    pid_ = new QSpinBox;
    pid_->setRange(1, 4194304);
    pid_->setMinimumWidth(100);
    inspect_ = new QPushButton("Inspect");
    refresh_ = new QPushButton("Refresh");
    kind_ = new QComboBox;
    kind_->addItems({"All regions", "Heap", "Stack", "Anonymous", "File mappings", "Shared memory", "Special"});
    wx_ = new QCheckBox("Writable + executable only");
    wx_->setToolTip("Regions mapped both writable and executable. JIT compilers legitimately create these; so can packers and exploits. The flag is evidence to look at, not a verdict.");
    bar->addWidget(pid_);
    bar->addWidget(inspect_);
    bar->addWidget(refresh_);
    bar->addSpacing(12);
    bar->addWidget(kind_);
    bar->addWidget(wx_);
    bar->addStretch(1);
    pl->addLayout(bar);
    summary_ = new QLabel("Choose a PID, or right-click a process on the Processes page → Inspect memory.");
    summary_->setObjectName("muted");
    summary_->setWordWrap(true);
    pl->addWidget(summary_);
    banner_ = new QLabel;
    banner_->setWordWrap(true);
    banner_->setStyleSheet(QString("color:%1;").arg(Theme::palette().warn.name()));
    banner_->hide();
    pl->addWidget(banner_);

    regions_ = new InspectTable({"Start", "End", "Size", "Perms", "Kind", "Resident", "PSS", "Private dirty", "Swap", "Offset", "Mapped file / name"}, {2, 5, 6, 7, 8}, "Filter by address, kind, path…");
    regions_->view->setSelectionMode(QAbstractItemView::SingleSelection);
    const int w[] = {115, 115, 75, 60, 150, 80, 75, 105, 70, 70};
    for (int i = 0; i < 10; ++i) regions_->view->setColumnWidth(i, w[i]);
    regions_->view->sortByColumn(0, Qt::AscendingOrder);

    auto* viewer = new QWidget;
    auto* vlay = new QVBoxLayout(viewer);
    vlay->setContentsMargins(0, 4, 0, 0);
    auto* vbar = new QHBoxLayout;
    vbar->addWidget(new QLabel("Address 0x"));
    addr_ = new QLineEdit;
    addr_->setMaximumWidth(170);
    addr_->setPlaceholderText("hex address");
    len_ = new QComboBox;
    for (int n : {256, 1024, 4096, 16384, 65536}) len_->addItem(QString("%1 bytes").arg(n), n);
    read_ = new QPushButton("Read bytes");
    prev_ = new QPushButton("◀ Previous");
    next_ = new QPushButton("Next ▶");
    vbar->addWidget(addr_);
    vbar->addWidget(len_);
    vbar->addWidget(read_);
    vbar->addWidget(prev_);
    vbar->addWidget(next_);
    vbar->addStretch(1);
    viewerNote_ = new QLabel("Read-only. Gh0st never writes to another process's memory. Selecting a region fills in its start address; nothing is read until you press “Read bytes”.");
    viewerNote_->setObjectName("muted");
    viewerNote_->setWordWrap(true);
    vlay->addLayout(vbar);
    vlay->addWidget(viewerNote_);
    hex_ = new QPlainTextEdit;
    hex_->setReadOnly(true);
    hex_->setLineWrapMode(QPlainTextEdit::NoWrap);
    QFont mono = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    mono.setPointSizeF(9.5);
    hex_->setFont(mono);
    vlay->addWidget(hex_, 1);
    auto* psplit = new QSplitter(Qt::Vertical);
    psplit->setChildrenCollapsible(false);
    psplit->addWidget(regions_);
    psplit->addWidget(viewer);
    psplit->setSizes({380, 220});
    pl->addWidget(psplit, 1);
    tabs_->addTab(pt, "Process address space");

    connect(inspect_, &QPushButton::clicked, this, [this] { requestProcess(); });
    connect(pid_, &QSpinBox::editingFinished, this, [this] { if (pid_->value() != shownPid_) requestProcess(); });
    connect(refresh_, &QPushButton::clicked, this, [this] { if (shownPid_ > 0) emit processRequested(shownPid_); });
    connect(kind_, &QComboBox::currentIndexChanged, this, [this] { rebuildRegions(); });
    connect(wx_, &QCheckBox::toggled, this, [this] { rebuildRegions(); });
    connect(regions_->filter, &QLineEdit::textChanged, this, [this] { rebuildRegions(); });
    connect(regions_->view->selectionModel(), &QItemSelectionModel::currentRowChanged, this, [this](const QModelIndex& cur) {
        if (!cur.isValid()) return;
        if (auto* r = regions_->model->rowAt(regions_->proxy->mapToSource(cur).row())) addr_->setText(addrText(quint64(r->key)));
    });
    connect(read_, &QPushButton::clicked, this, [this] { requestBytes(0); });
    connect(addr_, &QLineEdit::returnPressed, this, [this] { requestBytes(0); });
    connect(prev_, &QPushButton::clicked, this, [this] { requestBytes(-lastLen_); });
    connect(next_, &QPushButton::clicked, this, [this] { requestBytes(lastLen_); });
    connect(top_->view, &QTableView::doubleClicked, this, [this](const QModelIndex& i) {
        if (auto* r = top_->model->rowAt(top_->proxy->mapToSource(i).row())) showProcess(int(r->key));
    });
}

void MemoryPage::showTab(int i) { tabs_->setCurrentIndex(i); }

void MemoryPage::showProcess(int pid) {
    tabs_->setCurrentIndex(1);
    pid_->setValue(pid);
    requestProcess();
}

void MemoryPage::requestProcess() {
    shownPid_ = pid_->value();
    hex_->clear();
    summary_->setText("Reading…");
    emit processRequested(shownPid_);
}

void MemoryPage::requestBytes(qint64 delta) {
    if (shownPid_ <= 0) return;
    bool ok = false;
    quint64 a = addr_->text().trimmed().remove("0x").toULongLong(&ok, 16);
    if (!ok) {
        viewerNote_->setText("Enter the address as hexadecimal digits.");
        return;
    }
    lastLen_ = len_->currentData().toInt();
    if (delta < 0 && a < quint64(-delta)) a = 0;
    else a += quint64(delta);
    addr_->setText(addrText(a));
    lastAddr_ = a;
    emit readRequested(shownPid_, a, lastLen_);
}

void MemoryPage::onBytes(int pid, quint64 address, std::shared_ptr<const core::MemoryBytes> b) {
    if (pid != shownPid_) return;
    if (!b->ok) {
        hex_->setPlainText(QString("Cannot read %1 bytes at 0x%2:\n%3").arg(lastLen_).arg(address, 0, 16).arg(qs(b->error)));
        return;
    }
    // Addresses in the dump are the real ones, not offsets.
    QString out;
    const auto& d = b->data;
    for (size_t o = 0; o < d.size(); o += 16) {
        out += QString("%1  ").arg(address + o, 16, 16, QChar('0'));
        QString ascii;
        for (size_t i = 0; i < 16; ++i) {
            if (o + i < d.size()) {
                out += QString("%1 ").arg(d[o + i], 2, 16, QChar('0'));
                ascii += (d[o + i] >= 0x20 && d[o + i] < 0x7f) ? QChar(d[o + i]) : QChar('.');
            } else {
                out += "   ";
            }
            if (i == 7) out += ' ';
        }
        out += " |" + ascii + "|\n";
    }
    if (d.size() < size_t(lastLen_)) out += QString("\n(only %1 of %2 bytes were readable: the mapping ends or changes there)").arg(d.size()).arg(lastLen_);
    hex_->setPlainText(out);
}

void MemoryPage::onProcess(core::ProcessMemoryPtr p) {
    if (p->pid != shownPid_) return;
    proc_ = p;
    banner_->setVisible(false);
    if (p->exited) {
        summary_->setText(QString("Process %1 does not exist (any more).").arg(p->pid));
        regions_->model->setRows({});
        return;
    }
    if (!p->error.empty()) {
        banner_->setText(qs(p->error));
        banner_->show();
        summary_->setText(QString("PID %1: address space not readable.").arg(p->pid));
        regions_->model->setRows({});
        return;
    }
    QStringList notes;
    if (!p->smapsNote.empty()) notes << qs(p->smapsNote);
    if (!notes.isEmpty()) {
        banner_->setText(notes.join("\n"));
        banner_->show();
    }
    if (p->haveSmaps)
        summary_->setText(QString("PID %1 · %2 regions · mapped %3 · resident %4 · proportional (PSS) %5 · anonymous %6 · shared %7 · private %8 · swapped %9 · writable+executable regions: %10")
                              .arg(p->pid).arg(p->regions.size()).arg(kbText(p->mappedKb), kbText(p->rssKb), kbText(p->pssKb), kbText(p->anonymousKb), kbText(p->sharedKb),
                                   kbText(p->privateKb), kbText(p->swapKb)).arg(p->writableExecutable));
    else
        summary_->setText(QString("PID %1 · %2 regions · mapped %3 · writable+executable regions: %4").arg(p->pid).arg(p->regions.size()).arg(kbText(p->mappedKb)).arg(p->writableExecutable));
    rebuildRegions();
}

void MemoryPage::rebuildRegions() {
    if (!proc_ || proc_->exited || !proc_->error.empty()) return;
    const int k = kind_->currentIndex();
    const bool onlyWx = wx_->isChecked();
    std::vector<TableModel::Row> rows;
    for (const auto& r : proc_->regions) {
        const std::string& kd = r.kind;
        bool keep = true;
        switch (k) {
            case 1: keep = kd == "Heap"; break;
            case 2: keep = kd.rfind("Stack", 0) == 0; break;
            case 3: keep = kd.rfind("Anonymous", 0) == 0 || kd == "Named anonymous"; break;
            case 4: keep = kd.find("(file") != std::string::npos; break;
            case 5: keep = kd == "memfd" || kd.rfind("Shared", 0) == 0 || kd == "Anonymous shared"; break;
            case 6: keep = kd == "vDSO" || kd == "vvar" || kd == "vsyscall" || kd == "Special"; break;
            default: break;
        }
        if (!keep || (onlyWx && !(r.writable() && r.executable()))) continue;
        TableModel::Row row;
        row.key = qint64(r.start);
        const bool acct = proc_->haveSmaps;
        QString name = qs(r.path);
        if (r.deleted) name += " (deleted)";
        row.cells = {addrText(r.start), addrText(r.end), kbText(r.sizeKb), qs(r.perms), qs(r.kind), acct ? kbText(r.rssKb) : QString("—"), acct ? kbText(r.pssKb) : QString("—"),
                     acct ? kbText(r.privateDirtyKb) : QString("—"), acct ? kbText(r.swapKb) : QString("—"), QString("%1").arg(r.offset, 0, 16), name};
        row.sort = {qulonglong(r.start), qulonglong(r.end), qulonglong(r.sizeKb), {}, {}, qulonglong(r.rssKb), qulonglong(r.pssKb), qulonglong(r.privateDirtyKb), qulonglong(r.swapKb), qulonglong(r.offset), {}};
        if (r.writable() && r.executable()) {
            QColor c = Theme::palette().warn;
            c.setAlpha(55);
            row.tint = c;
            row.tooltip = "Mapped writable and executable. JIT compilers do this legitimately; it is listed as a fact, not a verdict.";
        } else if (r.deleted) {
            QColor c = Theme::palette().muted;
            c.setAlpha(40);
            row.tint = c;
            row.tooltip = "The mapped file has been deleted from disk but is still in use.";
        }
        rows.push_back(std::move(row));
    }
    regions_->model->setRows(std::move(rows));
    regions_->info->setText(QString("%1 of %2 regions").arg(regions_->proxy->rowCount()).arg(proc_->regions.size()));
}

void MemoryPage::onSnapshot(core::SnapshotPtr s) {
    snap_ = std::move(s);
    rebuildTop();
}

void MemoryPage::rebuildTop() {
    if (!snap_) return;
    std::vector<const core::ProcessInfo*> v;
    for (const auto& p : snap_->processes) v.push_back(&p);
    const size_t n = std::min<size_t>(v.size(), 15);
    std::partial_sort(v.begin(), v.begin() + long(n), v.end(), [](auto* a, auto* b) { return a->rssBytes > b->rssBytes; });
    const double total = double(snap_->mem.totalKb) * 1024.0;
    std::vector<TableModel::Row> rows;
    for (size_t i = 0; i < n; ++i) {
        TableModel::Row r;
        r.key = v[i]->pid;
        r.cells = {QString::number(v[i]->pid), qs(v[i]->name), qs(core::formatBytes(v[i]->rssBytes)), total > 0 ? QString("%1 %").arg(100.0 * double(v[i]->rssBytes) / total, 0, 'f', 1) : QString()};
        r.sort = {v[i]->pid, {}, qulonglong(v[i]->rssBytes), qulonglong(v[i]->rssBytes)};
        rows.push_back(std::move(r));
    }
    top_->model->setRows(std::move(rows));
    top_->view->sortByColumn(2, Qt::DescendingOrder);
}

void MemoryPage::onSystem(core::SystemMemoryPtr s) {
    prevSys_ = sys_;
    sys_ = s;
    const uint64_t total = s->get("MemTotal"), avail = s->get("MemAvailable");
    total_->setValue(kbText(total));
    total_->setSubtitle(QString("%1 used").arg(kbText(total > avail ? total - avail : 0)));
    avail_->setValue(kbText(avail));
    avail_->setSubtitle(total ? QString("%1 % of RAM").arg(100.0 * double(avail) / double(total), 0, 'f', 0) : QString());
    cache_->setValue(kbText(s->get("Cached") + s->get("Buffers")));
    cache_->setSubtitle("reclaimable file data");
    const uint64_t st = s->get("SwapTotal"), sf = s->get("SwapFree");
    swap_->setValue(st ? kbText(st - sf) : QString("none"));
    swap_->setSubtitle(st ? QString("of %1").arg(kbText(st)) : QString("no swap configured"));

    std::vector<TableModel::Row> rows;
    int i = 0;
    for (const auto& e : s->meminfo) {
        TableModel::Row r;
        r.key = i++;
        auto d = descriptions().find(e.first);
        r.cells = {qs(e.first), isCount(e.first) ? QString::number(e.second) : kbText(e.second), d == descriptions().end() ? QString() : QString(d->second)};
        r.sort = {{}, qulonglong(e.second), {}};
        rows.push_back(std::move(r));
    }
    meminfo_->model->setRows(std::move(rows));
    meminfo_->info->setText(QString("%1 fields from /proc/meminfo").arg(s->meminfo.size()));
    if (s->ptraceScope.empty()) meminfo_->info->setText(meminfo_->info->text());

    std::vector<TableModel::Row> vr;
    double dt = prevSys_ ? s->timestamp - prevSys_->timestamp : 0;
    double majorRate = -1;
    i = 0;
    for (const auto& e : s->vmstat) {
        TableModel::Row r;
        r.key = i++;
        QString rate = "…";
        double rv = 0;
        if (prevSys_ && dt > 0) {
            for (const auto& q : prevSys_->vmstat)
                if (q.first == e.first && e.second >= q.second) { rv = double(e.second - q.second) / dt; rate = QString::number(rv, 'f', rv < 10 ? 1 : 0); }
        }
        if (e.first == "pgmajfault" && prevSys_ && dt > 0) majorRate = rv;
        r.cells = {qs(e.first), QString::number(e.second), rate};
        r.sort = {{}, qulonglong(e.second), rv};
        vr.push_back(std::move(r));
    }
    vm_->model->setRows(std::move(vr));
    uint64_t major = 0;
    for (auto& e : s->vmstat)
        if (e.first == "pgmajfault") major = e.second;
    faults_->setValue(majorRate >= 0 ? QString("%1 /s").arg(majorRate, 0, 'f', majorRate < 10 ? 1 : 0) : QString("…"));
    faults_->setSubtitle(QString("%1 since boot (disk reads for mapped pages)").arg(major));
}

}  // namespace psm::ui
