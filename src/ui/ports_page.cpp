#include "ui/ports_page.hpp"

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QMenu>
#include <QSettings>
#include <QVBoxLayout>
#include <map>

#include "ui/inspect_table.hpp"
#include "ui/net_util.hpp"

namespace psm::ui {

namespace {
enum Col { Port, Proto, Bind, Exposure, Service, Pid, Process, User, Conns, ColCount };
}

PortsPage::PortsPage(QWidget* parent) : QWidget(parent) {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 20, 24, 16);
    root->setSpacing(8);

    auto* head = new QHBoxLayout;
    auto* title = new QLabel("Ports");
    title->setObjectName("pageTitle");
    head->addWidget(title);
    head->addSpacing(16);
    proto_ = new QComboBox;
    proto_->addItems({"TCP and UDP", "TCP listening", "UDP bound"});
    exposure_ = new QComboBox;
    exposure_->addItems({"Any exposure", "Reachable beyond loopback", "Loopback only"});
    head->addWidget(proto_);
    head->addWidget(exposure_);
    head->addStretch(1);
    root->addLayout(head);

    coverage_ = new QLabel;
    coverage_->setWordWrap(true);
    coverage_->setStyleSheet(QString("color:%1;").arg(Theme::palette().warn.name()));
    coverage_->hide();
    root->addWidget(coverage_);

    table_ = new InspectTable({"Port", "Proto", "Bound to", "Exposure", "Service (hint)", "PID", "Process", "User", "Connections"},
                              {Port, Pid, Conns}, "Filter by port, address, service, process…");
    table_->view->setContextMenuPolicy(Qt::CustomContextMenu);
    table_->view->setSelectionMode(QAbstractItemView::SingleSelection);
    const int w[] = {60, 62, 170, 130, 140, 55, 120, 80};
    for (int i = 0; i < ColCount - 1; ++i) table_->view->setColumnWidth(i, w[i]);
    table_->view->sortByColumn(Port, Qt::AscendingOrder);
    root->addWidget(table_, 1);

    auto* note = new QLabel(
        "“Exposure” reflects the bind address only: a socket bound to all interfaces may still be blocked by a firewall, which Gh0st does not "
        "read. The service name is the port's registered name from the services database, a hint rather than proof of what is running.");
    note->setObjectName("muted");
    note->setWordWrap(true);
    root->addWidget(note);

    QSettings s;
    proto_->setCurrentIndex(qBound(0, s.value("ports/proto", 0).toInt(), 2));
    exposure_->setCurrentIndex(qBound(0, s.value("ports/exposure", 0).toInt(), 2));
    connect(proto_, &QComboBox::currentIndexChanged, this, [this](int i) { QSettings().setValue("ports/proto", i); rebuild(); });
    connect(exposure_, &QComboBox::currentIndexChanged, this, [this](int i) { QSettings().setValue("ports/exposure", i); rebuild(); });
    connect(table_->filter, &QLineEdit::textChanged, this, [this] { rebuild(); });
    connect(table_->view, &QWidget::customContextMenuRequested, this, &PortsPage::showContextMenu);
    connect(table_->view, &QTableView::doubleClicked, this, [this](const QModelIndex& i) {
        if (auto* r = table_->model->rowAt(table_->proxy->mapToSource(i).row())) {
            const int pid = r->sort.size() > Pid ? r->sort[Pid].toInt() : 0;
            if (pid > 0) emit inspectRequested(pid);
        }
    });
}

void PortsPage::onSnapshot(core::NetSnapshotPtr s) {
    if (!(s->parts & core::NetSockets)) return;
    last_ = std::move(s);
    rebuild();
}

void PortsPage::rebuild() {
    if (!last_) return;
    const core::NetSnapshot& snap = *last_;
    using core::SockProto;

    // Established TCP connections per local port (both directions of traffic arriving at a listener).
    std::map<std::pair<bool, uint16_t>, int> established;   // (udp?, port) -> count
    for (const auto& k : snap.sockets)
        if (k.proto == SockProto::Tcp && k.state == "ESTABLISHED") ++established[{false, k.localPort}];

    const int pf = proto_->currentIndex(), ef = exposure_->currentIndex();
    std::vector<TableModel::Row> rows;
    int tcpListen = 0, udpBound = 0, exposed = 0, unknownOwner = 0;
    for (const auto& k : snap.sockets) {
        const bool tcp = k.proto == SockProto::Tcp && k.listening;
        const bool udp = (k.proto == SockProto::Udp || k.proto == SockProto::UdpLite) && k.bound;
        if (!tcp && !udp) continue;
        if (tcp) ++tcpListen;
        else ++udpBound;
        const bool reachable = k.scope != core::BindScope::Loopback;
        if (reachable) ++exposed;
        if (k.pid == 0 && k.inode != 0) ++unknownOwner;
        if ((pf == 1 && !tcp) || (pf == 2 && !udp)) continue;
        if ((ef == 1 && !reachable) || (ef == 2 && reachable)) continue;

        TableModel::Row r;
        r.key = qint64(qHash(QString("%1|%2|%3|%4|%5").arg(int(k.proto)).arg(k.ipv6).arg(k.inode).arg(QString::fromStdString(k.localAddr)).arg(k.localPort)));
        QString pid = k.pid > 0 ? QString::number(k.pid) : "?";
        QString tip;
        if (k.pid == 0) tip = "The owning process is not visible to this user (needs root or CAP_SYS_PTRACE).";
        r.cells = {QString::number(k.localPort), core::sockProtoName(k.proto, k.ipv6), QString::fromStdString(k.localAddr),
                   core::bindScopeName(k.scope), serviceHint(k.localPort, !tcp), pid, QString::fromStdString(k.process), userNameFor(k.uid),
                   tcp ? QString::number(established.count({false, k.localPort}) ? established[{false, k.localPort}] : 0) : QString("—")};
        r.sort = {int(k.localPort), {}, {}, {}, {}, k.pid, {}, {}, tcp ? established[{false, k.localPort}] : -1};
        if (!tip.isEmpty()) r.tooltip = tip;
        rows.push_back(std::move(r));
    }
    table_->model->setRows(std::move(rows));
    table_->info->setText(QString("%1 of %2 · %3 TCP listening · %4 UDP bound · %5 reachable beyond loopback · %6 unattributed")
                              .arg(table_->proxy->rowCount()).arg(tcpListen + udpBound).arg(tcpListen).arg(udpBound).arg(exposed).arg(unknownOwner));
    QStringList notes;
    if (snap.processesDenied > 0)
        notes << QString("%1 of %2 processes could not be inspected, so their ports show no owner. Run as root or grant CAP_SYS_PTRACE for complete attribution.")
                     .arg(snap.processesDenied).arg(snap.processesDenied + snap.processesScanned);
    for (const auto& w : snap.warnings) notes << QString::fromStdString(w);
    coverage_->setText(notes.join("\n"));
    coverage_->setVisible(!notes.isEmpty());
}

void PortsPage::showContextMenu(const QPoint& pos) {
    QModelIndex idx = table_->view->indexAt(pos);
    if (!idx.isValid()) return;
    table_->view->selectRow(idx.row());
    const auto* r = table_->model->rowAt(table_->proxy->mapToSource(idx).row());
    if (!r) return;
    const int pid = r->sort.size() > Pid ? r->sort[Pid].toInt() : 0;
    QMenu menu(this);
    QAction* ins = menu.addAction("Inspect owning process…");
    ins->setEnabled(pid > 0);
    connect(ins, &QAction::triggered, this, [this, pid] { emit inspectRequested(pid); });
    menu.addSeparator();
    auto addCopy = [&](const QString& label, const QString& text) {
        QAction* a = menu.addAction(label);
        connect(a, &QAction::triggered, this, [text] { QApplication::clipboard()->setText(text); });
    };
    addCopy("Copy port", r->cells[Port]);
    const bool v6 = r->cells[Bind].contains(':');
    addCopy("Copy address:port", (v6 ? "[" + r->cells[Bind] + "]" : r->cells[Bind]) + ":" + r->cells[Port]);
    menu.exec(table_->view->viewport()->mapToGlobal(pos));
}

}  // namespace psm::ui
