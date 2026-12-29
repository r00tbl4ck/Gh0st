#include "ui/connections_page.hpp"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QMenu>
#include <QSettings>
#include <QVBoxLayout>

#include "ui/inspect_table.hpp"
#include "ui/net_util.hpp"

namespace psm::ui {

namespace {
enum Col { Proto, Local, Remote, State, Pid, Process, Host, User, SendQ, RecvQ, ColCount };

bool isLoopbackAddr(const std::string& a) { return a == "::1" || a.rfind("127.", 0) == 0 || a.rfind("::ffff:127.", 0) == 0; }
}  // namespace

ConnectionsPage::ConnectionsPage(const DnsNameCache* names, QWidget* parent) : QWidget(parent), names_(names) {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 20, 24, 16);
    root->setSpacing(8);

    auto* head = new QHBoxLayout;
    auto* title = new QLabel("Connections");
    title->setObjectName("pageTitle");
    head->addWidget(title);
    head->addSpacing(16);
    proto_ = new QComboBox;
    proto_->addItems({"Internet sockets (TCP/UDP/raw)", "TCP", "UDP", "Raw", "Unix domain", "All"});
    state_ = new QComboBox;
    state_->addItems({"Any state", "ESTABLISHED", "LISTEN", "TIME_WAIT", "CLOSE_WAIT", "SYN_SENT", "SYN_RECV", "FIN_WAIT", "CONNECTED", "UNCONNECTED"});
    hideLoopback_ = new QCheckBox("Hide loopback");
    hideLoopback_->setToolTip("Hide sockets whose local and remote ends are both loopback addresses (127.0.0.0/8, ::1).");
    head->addWidget(proto_);
    head->addWidget(state_);
    head->addWidget(hideLoopback_);
    head->addStretch(1);
    root->addLayout(head);

    coverage_ = new QLabel;
    coverage_->setWordWrap(true);
    coverage_->setStyleSheet(QString("color:%1;").arg(Theme::palette().warn.name()));
    coverage_->hide();
    root->addWidget(coverage_);

    table_ = new InspectTable({"Proto", "Local address", "Remote address", "State", "PID", "Process", "Remote host (seen in DNS)", "User", "Send-Q", "Recv-Q"},
                              {Pid, SendQ, RecvQ}, "Filter by address, port, process, state…");
    table_->view->setContextMenuPolicy(Qt::CustomContextMenu);
    table_->view->setSelectionMode(QAbstractItemView::SingleSelection);
    const int w[] = {64, 170, 180, 100, 55, 120, 180, 70, 55, 55};
    for (int i = 0; i < ColCount - 1; ++i) table_->view->setColumnWidth(i, w[i]);
    table_->view->sortByColumn(Process, Qt::AscendingOrder);
    root->addWidget(table_, 1);

    QSettings s;
    proto_->setCurrentIndex(qBound(0, s.value("connections/proto", 0).toInt(), proto_->count() - 1));
    hideLoopback_->setChecked(s.value("connections/hideLoopback", false).toBool());

    connect(proto_, &QComboBox::currentIndexChanged, this, [this](int i) { QSettings().setValue("connections/proto", i); rebuild(); });
    connect(state_, &QComboBox::currentIndexChanged, this, [this] { rebuild(); });
    connect(hideLoopback_, &QCheckBox::toggled, this, [this](bool on) { QSettings().setValue("connections/hideLoopback", on); rebuild(); });
    connect(table_->filter, &QLineEdit::textChanged, this, [this] { rebuild(); });
    connect(table_->view, &QWidget::customContextMenuRequested, this, &ConnectionsPage::showContextMenu);
    connect(table_->view, &QTableView::doubleClicked, this, [this](const QModelIndex& i) {
        if (auto* r = table_->model->rowAt(table_->proxy->mapToSource(i).row()); r && r->key != 0) {
            const int pid = r->sort.size() > Pid ? r->sort[Pid].toInt() : 0;
            if (pid > 0) emit inspectRequested(pid);
        }
    });
}

void ConnectionsPage::setProtocolFilter(int i) { proto_->setCurrentIndex(i); }

void ConnectionsPage::onSnapshot(core::NetSnapshotPtr s) {
    if (!(s->parts & core::NetSockets)) return;
    last_ = std::move(s);
    rebuild();
}

void ConnectionsPage::rebuild() {
    if (!last_) return;
    const core::NetSnapshot& snap = *last_;
    using core::SockProto;
    const int pf = proto_->currentIndex();
    const QString stateFilter = state_->currentIndex() == 0 ? QString() : state_->currentText();
    const bool hideLo = hideLoopback_->isChecked();

    std::vector<TableModel::Row> rows;
    int established = 0, listening = 0, unknownOwner = 0, shown = 0;
    for (const auto& k : snap.sockets) {
        if (k.state == "ESTABLISHED") ++established;
        if (k.listening) ++listening;
        const bool inet = k.proto != SockProto::Unix;
        switch (pf) {
            case 0: if (!inet) continue; break;
            case 1: if (k.proto != SockProto::Tcp) continue; break;
            case 2: if (k.proto != SockProto::Udp && k.proto != SockProto::UdpLite) continue; break;
            case 3: if (k.proto != SockProto::Raw) continue; break;
            case 4: if (k.proto != SockProto::Unix) continue; break;
            default: break;
        }
        const QString st = QString::fromStdString(k.state);
        if (!stateFilter.isEmpty() && !st.startsWith(stateFilter)) continue;
        if (hideLo && inet && isLoopbackAddr(k.localAddr) && (k.remoteAddr.empty() || isLoopbackAddr(k.remoteAddr) || k.remoteAddr == "0.0.0.0" || k.remoteAddr == "::")) continue;
        ++shown;

        TableModel::Row r;
        r.key = qint64(qHash(QString("%1|%2|%3|%4|%5|%6|%7").arg(int(k.proto)).arg(k.ipv6).arg(k.inode)
                                 .arg(QString::fromStdString(k.localAddr)).arg(k.localPort)
                                 .arg(QString::fromStdString(k.remoteAddr)).arg(k.remotePort)));
        QString proto = core::sockProtoName(k.proto, k.ipv6);
        if (k.proto == SockProto::Unix) proto += " " + QString::fromStdString(k.sockType);
        const bool remoteSet = k.remotePort != 0 || (!k.remoteAddr.empty() && k.remoteAddr != "0.0.0.0" && k.remoteAddr != "::");
        const QString remote = k.proto == SockProto::Unix || !remoteSet ? QString() : formatEndpoint(k, true);
        QString host;
        if (remoteSet && k.proto != SockProto::Unix && names_) host = names_->lookup(k.remoteAddr);

        QString pid, proc;
        int pidKey = 0;
        QString tip;
        if (k.pid > 0) {
            pid = QString::number(k.pid);
            pidKey = k.pid;
            proc = QString::fromStdString(k.process);
            if (k.ownerCount > 1) {
                proc += QString(" (+%1)").arg(k.ownerCount - 1);
                tip = QString("Shared by %1 processes; showing the lowest PID.").arg(k.ownerCount);
            }
        } else if (k.inode == 0) {
            pid = proc = "kernel";
            tip = "Sockets in TIME_WAIT and similar closing states are held by the kernel, not by any process.";
        } else {
            pid = "?";
            ++unknownOwner;
            tip = "The owning process is not visible to this user (needs root or CAP_SYS_PTRACE to read its file descriptors).";
        }
        const bool isUnix = k.proto == SockProto::Unix;
        r.cells = {proto, formatEndpoint(k, false), remote, st, pid, proc, host, isUnix ? QString() : userNameFor(k.uid),
                   isUnix ? QString() : QString::number(k.txQueue), isUnix ? QString() : QString::number(k.rxQueue)};
        // Unattributed rows sort after named processes in both directions of the default ordering.
        r.sort = {{}, {}, {}, {}, pidKey, proc.isEmpty() ? QString(QChar(0xffff)) : proc.toLower(), {}, {}, qulonglong(k.txQueue), qulonglong(k.rxQueue)};
        if (!tip.isEmpty()) r.tooltip = tip;
        rows.push_back(std::move(r));
    }
    table_->model->setRows(std::move(rows));
    // Rows carry the owner pid in sort[Pid]; the double-click handler reads it back from there.

    const int visible = table_->proxy->rowCount();
    table_->info->setText(QString("%1 of %2 sockets · %3 established · %4 listening · %5 unattributed · scan %6 ms")
                              .arg(visible).arg(snap.sockets.size()).arg(established).arg(listening).arg(unknownOwner).arg(snap.sampleCostMs, 0, 'f', 1));
    QStringList notes;
    if (snap.processesDenied > 0)
        notes << QString("Owners are only shown for processes this user may inspect: %1 of %2 processes could not be read. "
                         "Run Gh0st as root, or grant it CAP_SYS_PTRACE, for complete attribution.")
                     .arg(snap.processesDenied).arg(snap.processesDenied + snap.processesScanned);
    for (const auto& w : snap.warnings) notes << QString::fromStdString(w);
    coverage_->setText(notes.join("\n"));
    coverage_->setVisible(!notes.isEmpty());
}

void ConnectionsPage::showContextMenu(const QPoint& pos) {
    QModelIndex idx = table_->view->indexAt(pos);
    if (!idx.isValid()) return;
    table_->view->selectRow(idx.row());
    const int srow = table_->proxy->mapToSource(idx).row();
    const auto* r = table_->model->rowAt(srow);
    if (!r) return;
    const int pid = r->sort.size() > Pid ? r->sort[Pid].toInt() : 0;
    QMenu menu(this);
    QAction* ins = menu.addAction("Inspect owning process…");
    ins->setEnabled(pid > 0);
    connect(ins, &QAction::triggered, this, [this, pid] { emit inspectRequested(pid); });
    menu.addSeparator();
    auto addCopy = [&](const QString& label, const QString& text) {
        QAction* a = menu.addAction(label);
        a->setEnabled(!text.isEmpty());
        connect(a, &QAction::triggered, this, [text] { QApplication::clipboard()->setText(text); });
    };
    addCopy("Copy local address", r->cells[Local]);
    addCopy("Copy remote address", r->cells[Remote]);
    addCopy("Copy remote host name", r->cells[Host]);
    addCopy("Copy PID", pid > 0 ? QString::number(pid) : QString());
    menu.exec(table_->view->viewport()->mapToGlobal(pos));
}

}  // namespace psm::ui
