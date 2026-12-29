#include "ui/disk_page.hpp"

#include <QCheckBox>
#include <QComboBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QSettings>
#include <QSplitter>
#include <QStackedWidget>
#include <QTabWidget>
#include <QVBoxLayout>
#include <set>

#include "core/format.hpp"
#include "ui/graph_widget.hpp"
#include "ui/inspect_table.hpp"
#include "ui/net_util.hpp"
#include "ui/stat_card.hpp"

namespace psm::ui {

namespace {
QString qs(const std::string& s) { return QString::fromStdString(s); }
QString bytes(uint64_t b) { return qs(core::formatBytes(b)); }
const QString kAll = "All physical disks";
enum DevCol { DName, DType, DModel, DSize, DRead, DWrite, DRIops, DWIops, DUtil, DLat, DQueue, DSched, DevCols };
enum FsCol { FMount, FSource, FType, FSize, FUsed, FAvail, FPct, FInodes, FOpts, FsCols };
enum PCol { PPid, PName, PRead, PWrite, PTotR, PTotW, PCols };
QColor withAlpha(QColor c, int a) { c.setAlpha(a); return c; }
}  // namespace

DiskPage::DiskPage(QWidget* parent) : QWidget(parent) {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 20, 24, 16);
    root->setSpacing(8);
    auto* title = new QLabel("Disk");
    title->setObjectName("pageTitle");
    root->addWidget(title);

    auto* cards = new QHBoxLayout;
    cards->setSpacing(10);
    cards->addWidget(read_ = new StatCard("Read"));
    cards->addWidget(write_ = new StatCard("Write"));
    cards->addWidget(busy_ = new StatCard("Busiest disk"));
    cards->addWidget(rootFs_ = new StatCard("Root filesystem"));
    root->addLayout(cards);
    warn_ = new QLabel;
    warn_->setWordWrap(true);
    warn_->setStyleSheet(QString("color:%1;").arg(Theme::palette().warn.name()));
    warn_->hide();
    root->addWidget(warn_);

    tabs_ = new QTabWidget;
    root->addWidget(tabs_, 1);

    // Devices
    auto* dev = new QWidget;
    auto* dl = new QVBoxLayout(dev);
    dl->setContentsMargins(0, 8, 0, 0);
    showAll_ = new QCheckBox("Show partitions and virtual devices (loop, device-mapper, zram…)");
    dl->addWidget(showAll_);
    auto* busyNote = new QLabel("Busy % is the share of time the device had requests in flight. Near 100 % on an SSD does not by itself mean it is saturated.");
    busyNote->setObjectName("muted");
    busyNote->setWordWrap(true);
    dl->addWidget(busyNote);
    devices_ = new InspectTable({"Device", "Type", "Model", "Size", "Read/s", "Write/s", "Read IOPS", "Write IOPS", "Busy %", "Latency r/w", "Queue", "Scheduler"},
                                {DSize, DRead, DWrite, DRIops, DWIops, DUtil, DLat, DQueue}, "", false);
    devices_->view->setSelectionMode(QAbstractItemView::SingleSelection);
    const int w[] = {90, 90, 140, 70, 80, 80, 90, 90, 70, 105, 60};
    for (int i = 0; i < DevCols - 1; ++i) devices_->view->setColumnWidth(i, w[i]);
    auto* glow = new QWidget;
    auto* gl = new QVBoxLayout(glow);
    gl->setContentsMargins(0, 0, 0, 0);
    auto* grow = new QHBoxLayout;
    auto* gl1 = new QLabel("Throughput history");
    gl1->setObjectName("muted");
    graphSel_ = new QComboBox;
    graphSel_->addItem(kAll);
    grow->addWidget(gl1);
    grow->addWidget(graphSel_);
    grow->addStretch(1);
    gl->addLayout(grow);
    graphs_ = new QStackedWidget;
    gl->addWidget(graphs_, 1);
    auto* split = new QSplitter(Qt::Vertical);
    split->setChildrenCollapsible(false);
    split->addWidget(devices_);
    split->addWidget(glow);
    split->setSizes({230, 260});
    dl->addWidget(split, 1);
    graphs_->setCurrentWidget(graphFor(kAll));
    tabs_->addTab(dev, "Devices");

    // Filesystems
    auto* fsw = new QWidget;
    auto* fl = new QVBoxLayout(fsw);
    fl->setContentsMargins(0, 8, 0, 0);
    showPseudo_ = new QCheckBox("Show pseudo filesystems (proc, sysfs, cgroup, devtmpfs…)");
    fl->addWidget(showPseudo_);
    fs_ = new InspectTable({"Mount point", "Source", "Type", "Size", "Used", "Available", "Use %", "Inodes used", "Options"}, {FSize, FUsed, FAvail, FPct, FInodes}, "Filter mounts…");
    fs_->view->setSelectionMode(QAbstractItemView::SingleSelection);
    const int fw[] = {200, 170, 80, 85, 85, 85, 65, 90};
    for (int i = 0; i < FsCols - 1; ++i) fs_->view->setColumnWidth(i, fw[i]);
    fl->addWidget(fs_, 1);
    auto* fnote = new QLabel("Available is what unprivileged users can still write (filesystems reserve some space for root). Network filesystems are not queried: an unreachable server can block statvfs() for minutes.");
    fnote->setObjectName("muted");
    fnote->setWordWrap(true);
    fl->addWidget(fnote);
    tabs_->addTab(fsw, "Filesystems");

    // Processes
    auto* pw = new QWidget;
    auto* pl = new QVBoxLayout(pw);
    pl->setContentsMargins(0, 8, 0, 0);
    procs_ = new InspectTable({"PID", "Process", "Read/s", "Write/s", "Total read", "Total written"}, {PPid, PRead, PWrite, PTotR, PTotW}, "Filter by name or PID…");
    procs_->view->setSelectionMode(QAbstractItemView::SingleSelection);
    procs_->view->setColumnWidth(0, 70);
    procs_->view->setColumnWidth(1, 200);
    for (int i = 2; i < PCols - 1; ++i) procs_->view->setColumnWidth(i, 100);
    pl->addWidget(procs_, 1);
    procNote_ = new QLabel;
    procNote_->setObjectName("muted");
    procNote_->setWordWrap(true);
    pl->addWidget(procNote_);
    tabs_->addTab(pw, "Processes");

    showAll_->setChecked(QSettings().value("disk/showAll", false).toBool());
    connect(showAll_, &QCheckBox::toggled, this, [this](bool on) { QSettings().setValue("disk/showAll", on); rebuildDevices(); });
    connect(showPseudo_, &QCheckBox::toggled, this, [this] { rebuildFilesystems(); });
    connect(fs_->filter, &QLineEdit::textChanged, this, [this] { rebuildFilesystems(); });
    connect(procs_->filter, &QLineEdit::textChanged, this, [this] { rebuildProcesses(); });
    connect(graphSel_, &QComboBox::currentTextChanged, this, [this](const QString& n) { graphs_->setCurrentWidget(graphFor(n)); });
    connect(devices_->view->selectionModel(), &QItemSelectionModel::currentRowChanged, this, [this](const QModelIndex& cur) {
        if (!cur.isValid()) return;
        const QString n = devices_->proxy->index(cur.row(), DName).data().toString();
        const int i = graphSel_->findText(n);
        if (i >= 0) graphSel_->setCurrentIndex(i);
    });
    connect(procs_->view, &QTableView::doubleClicked, this, [this](const QModelIndex& i) {
        if (auto* r = procs_->model->rowAt(procs_->proxy->mapToSource(i).row())) emit inspectRequested(int(r->key));
    });
}

void DiskPage::showTab(int i) { tabs_->setCurrentIndex(i); }

GraphWidget* DiskPage::graphFor(const QString& name) {
    if (auto* g = graphMap_.value(name)) return g;
    const Palette& pal = Theme::palette();
    auto* g = new GraphWidget;
    g->setTitle(name);
    g->addSeries("read", pal.cpu);
    g->addSeries("write", pal.warn);
    g->setCapacity(120);
    g->setFormatter(formatRate);
    g->setMinimumHeight(150);
    graphs_->addWidget(g);
    graphMap_.insert(name, g);
    return g;
}

void DiskPage::onSnapshot(core::DiskSnapshotPtr s) {
    if (s->parts & core::DiskDevices) {
        lastDev_ = s;
        if (!s->first) {
            double r = 0, w = 0;
            for (const auto& d : s->devices) {
                if (d.kind != "Disk" || d.type.rfind("RAM", 0) == 0) continue;
                r += d.readBps;
                w += d.writeBps;
                auto* g = graphFor(qs(d.name));
                g->push(0, d.readBps);
                g->push(1, d.writeBps);
                if (graphSel_->findText(qs(d.name)) < 0) graphSel_->addItem(qs(d.name));
            }
            auto* g = graphFor(kAll);
            g->push(0, r);
            g->push(1, w);
        }
        rebuildDevices();
    }
    if (s->parts & (core::DiskFilesystems | core::DiskProcesses)) {
        lastDetail_ = s;
        rebuildFilesystems();
        rebuildProcesses();
    }
    QStringList warns;
    for (const auto& w : s->warnings) warns << qs(w);
    warn_->setText(warns.join("\n"));
    warn_->setVisible(!warns.isEmpty());
}

void DiskPage::rebuildDevices() {
    if (!lastDev_) return;
    const auto& s = *lastDev_;
    const bool all = showAll_->isChecked();
    std::vector<TableModel::Row> rows;
    double r = 0, w = 0, bestUtil = -1;
    QString bestName;
    for (const auto& d : s.devices) {
        const bool physical = d.kind == "Disk" && d.type.rfind("RAM", 0) != 0;
        if (physical) {
            r += d.readBps;
            w += d.writeBps;
            if (d.utilPercent > bestUtil) {
                bestUtil = d.utilPercent;
                bestName = qs(d.name);
            }
        }
        if (!all && !physical) continue;
        TableModel::Row row;
        row.key = qint64(d.major) * 1000000 + d.minor;
        const bool ok = !s.first;
        auto lat = [](double v) { return v < 0 ? QString("—") : QString("%1 ms").arg(v, 0, 'f', v < 10 ? 1 : 0); };
        QString name = qs(d.name);
        if (d.kind == "Partition") name = "  " + name;
        row.cells = {name, qs(d.type), qs(d.model), d.sizeBytes ? bytes(d.sizeBytes) : QString("—"), ok ? formatRate(d.readBps) : "…", ok ? formatRate(d.writeBps) : "…",
                     ok ? QString::number(d.readIops, 'f', 0) : "…", ok ? QString::number(d.writeIops, 'f', 0) : "…", ok ? QString::number(d.utilPercent, 'f', 0) : "…",
                     ok ? lat(d.readLatencyMs) + " / " + lat(d.writeLatencyMs) : QString("…"), QString::number(d.inFlight), qs(d.scheduler)};
        row.sort = {qs(d.name).toLower(), {}, {}, qulonglong(d.sizeBytes), d.readBps, d.writeBps, d.readIops, d.writeIops, d.utilPercent, d.readLatencyMs, qulonglong(d.inFlight), {}};
        if (ok && d.utilPercent >= 90) row.tint = withAlpha(Theme::palette().warn, 50);
        row.tooltip = d.kind == "Partition" ? QString("Partition of %1").arg(qs(d.parent)) : QString();
        rows.push_back(std::move(row));
    }
    devices_->model->setRows(std::move(rows));
    devices_->info->setText(QString("%1 devices").arg(devices_->proxy->rowCount()));
    read_->setValue(s.first ? "…" : formatRate(r));
    write_->setValue(s.first ? "…" : formatRate(w));
    read_->setSubtitle("all physical disks");
    write_->setSubtitle("all physical disks");
    busy_->setValue(bestUtil >= 0 && !s.first ? bestName : QString("…"));
    busy_->setSubtitle(bestUtil >= 0 && !s.first ? QString("%1 % busy").arg(bestUtil, 0, 'f', 0) : QString());
}

void DiskPage::rebuildFilesystems() {
    if (!lastDetail_ || !(lastDetail_->parts & core::DiskFilesystems)) return;
    const bool pseudo = showPseudo_->isChecked();
    std::vector<TableModel::Row> rows;
    int i = 0;
    for (const auto& f : lastDetail_->filesystems) {
        const int key = i++;
        if (f.pseudo && !pseudo) continue;
        TableModel::Row r;
        r.key = key;
        QString used = "—", pct = "—", ino = "—";
        double frac = -1;
        if (f.haveUsage && f.totalBytes > 0) {
            const uint64_t u = f.totalBytes - f.freeBytes;
            frac = double(u) / double(f.totalBytes);
            used = bytes(u);
            pct = QString("%1").arg(frac * 100.0, 0, 'f', 0);
        }
        if (f.haveUsage && f.inodes > 0) ino = QString("%1 %").arg(100.0 * double(f.inodes - f.inodesFree) / double(f.inodes), 0, 'f', 0);
        r.cells = {qs(f.mountPoint), qs(f.source), qs(f.fsType), f.haveUsage ? bytes(f.totalBytes) : "—", used, f.haveUsage ? bytes(f.availBytes) : "—", pct, ino, qs(f.options)};
        r.sort = {{}, {}, {}, qulonglong(f.totalBytes), qulonglong(f.totalBytes - f.freeBytes), qulonglong(f.availBytes), frac, {}, {}};
        if (frac >= 0.95) r.tint = withAlpha(Theme::palette().bad, 60);
        else if (frac >= 0.85) r.tint = withAlpha(Theme::palette().warn, 50);
        if (!f.usageError.empty()) r.tooltip = qs(f.usageError);
        else if (f.readOnly) r.tooltip = "Mounted read-only";
        rows.push_back(std::move(r));
        if (f.mountPoint == "/" && f.haveUsage) {
            rootFs_->setValue(QString("%1 % used").arg(frac * 100.0, 0, 'f', 0));
            rootFs_->setSubtitle(QString("%1 free of %2").arg(bytes(f.availBytes), bytes(f.totalBytes)));
        }
    }
    fs_->model->setRows(std::move(rows));
    fs_->info->setText(QString("%1 mounts shown").arg(fs_->proxy->rowCount()));
}

void DiskPage::rebuildProcesses() {
    if (!lastDetail_ || !(lastDetail_->parts & core::DiskProcesses)) return;
    const auto& s = *lastDetail_;
    std::vector<TableModel::Row> rows;
    for (const auto& p : s.processes) {
        TableModel::Row r;
        r.key = p.pid;
        const bool ok = s.processRatesValid;
        r.cells = {QString::number(p.pid), qs(p.name), ok ? formatRate(p.readBps) : "…", ok ? formatRate(p.writeBps) : "…", bytes(p.readBytes), bytes(p.writeBytes)};
        r.sort = {p.pid, qs(p.name).toLower(), p.readBps, p.writeBps, qulonglong(p.readBytes), qulonglong(p.writeBytes)};
        rows.push_back(std::move(r));
    }
    procs_->model->setRows(std::move(rows));
    if (!procs_->view->horizontalHeader()->isSortIndicatorShown() || procs_->view->horizontalHeader()->sortIndicatorSection() == 0) procs_->view->sortByColumn(PWrite, Qt::DescendingOrder);
    procs_->info->setText(QString("%1 processes have done storage I/O").arg(procs_->proxy->rowCount()));
    procNote_->setText(QString("Counts bytes that actually reached or were requested from storage (not cached reads). %1 of %2 processes could not be read: other users' I/O counters need root or CAP_SYS_PTRACE.")
                           .arg(s.processesDenied).arg(s.processesDenied + s.processesScanned));
}

}  // namespace psm::ui
