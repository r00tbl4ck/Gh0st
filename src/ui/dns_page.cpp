#include "ui/dns_page.hpp"

#include <QDateTime>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QTabWidget>
#include <QTimer>
#include <QVBoxLayout>

#include "ui/inspect_table.hpp"
#include "ui/net_util.hpp"

namespace psm::ui {

namespace {
enum LogCol { Time, Proc, Name, Type, Result, Answers, Server, Latency, Via, LogCols };
enum SockCol { SProto, SLocal, SRemote, SState, SPid, SProcess, SPurpose };
QString qs(const std::string& s) { return QString::fromStdString(s); }
}  // namespace

DnsPage::DnsPage(DnsNameCache* names, QWidget* parent) : QWidget(parent), names_(names) {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 20, 24, 16);
    root->setSpacing(8);

    auto* head = new QHBoxLayout;
    auto* title = new QLabel("DNS Monitor");
    title->setObjectName("pageTitle");
    head->addWidget(title);
    head->addSpacing(16);
    toggle_ = new QPushButton("Start capture");
    clear_ = new QPushButton("Clear log");
    head->addWidget(toggle_);
    head->addWidget(clear_);
    head->addStretch(1);
    status_ = new QLabel("Capture is off.");
    status_->setObjectName("muted");
    head->addWidget(status_);
    root->addLayout(head);

    banner_ = new QLabel;
    banner_->setWordWrap(true);
    banner_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    banner_->hide();
    root->addWidget(banner_);

    tabs_ = new QTabWidget;
    root->addWidget(tabs_, 1);

    log_ = new InspectTable({"Time", "Process", "Name", "Type", "Result", "Answers", "Server", "Latency", "Via"}, {Latency},
                            "Filter by name, process, answer, server…");
    log_->view->setSelectionMode(QAbstractItemView::SingleSelection);
    const int w[] = {95, 120, 200, 60, 90, 200, 130, 65};
    for (int i = 0; i < LogCols - 1; ++i) log_->view->setColumnWidth(i, w[i]);
    log_->view->sortByColumn(Time, Qt::DescendingOrder);
    log_->info->setText("No queries captured yet. Press “Start capture” to watch DNS traffic on this machine.");
    tabs_->addTab(log_, "Query log");

    auto* cfgTab = new QWidget;
    auto* cl = new QVBoxLayout(cfgTab);
    cl->setContentsMargins(0, 8, 0, 0);
    auto* box = new QWidget;
    box->setObjectName("infoBox");
    box->setAttribute(Qt::WA_StyledBackground, true);
    grid_ = new QGridLayout(box);
    grid_->setHorizontalSpacing(18);
    grid_->setColumnStretch(1, 1);
    cl->addWidget(box);
    explain_ = new QLabel;
    explain_->setObjectName("muted");
    explain_->setWordWrap(true);
    cl->addWidget(explain_);
    auto* sl = new QLabel("Sockets using DNS-related ports (53, 853, 5353, 5355)");
    sl->setObjectName("muted");
    cl->addWidget(sl);
    sockets_ = new InspectTable({"Proto", "Local", "Remote", "State", "PID", "Process", "Purpose"}, {SPid}, "Filter…", false);
    sockets_->view->setSelectionMode(QAbstractItemView::SingleSelection);
    const int sw[] = {62, 180, 190, 110, 55, 140};
    for (int i = 0; i < 6; ++i) sockets_->view->setColumnWidth(i, sw[i]);
    cl->addWidget(sockets_, 1);
    tabs_->addTab(cfgTab, "Resolvers and DNS sockets");

    connect(toggle_, &QPushButton::clicked, this, [this] {
        if (running_) emit stopRequested();
        else emit startRequested();
    });
    connect(clear_, &QPushButton::clicked, this, [this] {
        table_.clear();
        names_->clear();
        emit namesChanged();
        rebuildLog();
    });
    connect(log_->filter, &QLineEdit::textChanged, this, [this] { rebuildLog(); });
    connect(sockets_->view, &QTableView::doubleClicked, this, [this](const QModelIndex& i) {
        if (auto* r = sockets_->model->rowAt(sockets_->proxy->mapToSource(i).row())) {
            const int pid = r->sort.size() > SPid ? r->sort[SPid].toInt() : 0;
            if (pid > 0) emit inspectRequested(pid);
        }
    });
    connect(log_->view, &QTableView::doubleClicked, this, [this](const QModelIndex& i) {
        if (auto* r = log_->model->rowAt(log_->proxy->mapToSource(i).row())) {
            const qint64 idx = r->key - qint64(table_.evicted());   // row key is the transaction's sequence number
            const int pid = idx >= 0 && idx < qint64(table_.rows().size()) ? table_.rows()[size_t(idx)].pid : 0;
            if (pid > 0) emit inspectRequested(pid);
        }
    });
    // Coalesce bursts of events into one table rebuild.
    auto* t = new QTimer(this);
    t->setInterval(250);
    connect(t, &QTimer::timeout, this, [this] {
        if (dirty_) {
            dirty_ = false;
            rebuildLog();
        }
    });
    t->start();
}

void DnsPage::showTab(int i) { tabs_->setCurrentIndex(i); }

void DnsPage::onEvents(core::DnsEventsPtr events) {
    bool learned = false;
    for (const auto& e : *events) {
        table_.apply(e);
        if (e.msg.response && !e.msg.answers.empty()) {
            names_->learn(e);
            learned = true;
        }
    }
    dirty_ = true;
    if (learned) emit namesChanged();
}

void DnsPage::onState(bool running, const QString& message, quint64 packets, quint64 decoded, quint64 undecodable, quint64 dropped) {
    running_ = running;
    packets_ = packets;
    decoded_ = decoded;
    undecodable_ = undecodable;
    dropped_ = dropped;
    toggle_->setText(running ? "Stop capture" : "Start capture");
    if (!message.isEmpty()) {
        const bool error = !running && !message.startsWith("Capture stopped");
        banner_->setText(message);
        banner_->setStyleSheet(QString("color:%1;").arg((error ? Theme::palette().warn : Theme::palette().muted).name()));
        banner_->setVisible(true);
    }
    if (running) {
        status_->setText(QString("Capturing · %1 DNS packets decoded · %2 matched but undecodable · %3 dropped by kernel").arg(decoded).arg(undecodable).arg(dropped));
    } else {
        status_->setText(packets_ || decoded_ ? QString("Stopped · %1 DNS packets decoded").arg(decoded) : "Capture is off.");
    }
    if (!running && table_.rows().empty() && !message.isEmpty() && !message.startsWith("Capture stopped"))
        log_->info->setText("Capture could not start — see the message above.");
}

void DnsPage::onConfig(core::DnsConfigPtr cfg) {
    cfg_ = std::move(cfg);
    showConfig();
}

void DnsPage::onSnapshot(core::NetSnapshotPtr s) {
    if (!(s->parts & core::NetSockets)) return;
    snap_ = std::move(s);
    rebuildSockets();
}

void DnsPage::rebuildLog() {
    const auto now = QDateTime::currentSecsSinceEpoch();
    std::vector<TableModel::Row> rows;
    rows.reserve(table_.rows().size());
    int pending = 0, failed = 0;
    for (const auto& t : table_.rows()) {
        TableModel::Row r;
        r.key = qint64(t.seq);
        const QDateTime when = QDateTime::fromMSecsSinceEpoch(qint64(t.time() * 1000.0));
        QString result;
        if (t.haveResponse) {
            result = qs(t.rcode);
            if (t.rcode != "NOERROR") ++failed;
        } else if (now - qint64(t.queryTime) < 5) {
            result = "waiting…";
            ++pending;
        } else {
            result = "no response seen";
        }
        QStringList ans;
        for (const auto& a : t.answers) ans << (a.type == "A" || a.type == "AAAA" ? qs(a.data) : qs(a.type) + " " + qs(a.data));
        QString proc = t.pid > 0 ? QString("%1 (%2)").arg(qs(t.process)).arg(t.pid) : QString("—");
        QString via = qs(t.transport) + (t.service != "DNS" ? " · " + qs(t.service) : QString()) + (t.ifname.empty() ? QString() : " · " + qs(t.ifname));
        if (t.retries) via += QString(" · %1 retr%2").arg(t.retries).arg(t.retries == 1 ? "y" : "ies");
        if (t.truncated) via += " · truncated";
        r.cells = {when.toString("HH:mm:ss.zzz"), proc, qs(t.qname), qs(t.qtype), result, ans.join(", "),
                   QString("%1:%2").arg(qs(t.server)).arg(t.serverPort), t.latencyMs >= 0 ? QString("%1 ms").arg(t.latencyMs, 0, 'f', 1) : QString("—"), via};
        r.sort = {qulonglong(t.seq), {}, {}, {}, {}, {}, {}, t.latencyMs, {}};
        if (t.haveResponse && t.rcode != "NOERROR") r.tint = QColor(Theme::palette().bad.red(), Theme::palette().bad.green(), Theme::palette().bad.blue(), 45);
        if (!t.haveQuery) r.tooltip = "Only the response was captured (the query was sent before capture started, or was not visible).";
        rows.push_back(std::move(r));
    }
    log_->model->setRows(std::move(rows));
    if (!table_.rows().empty()) {
        log_->info->setText(QString("%1 of %2 transactions%3 · %4 non-NOERROR · %5 awaiting a response")
                                .arg(log_->proxy->rowCount()).arg(table_.rows().size())
                                .arg(table_.evicted() ? QString(" (%1 older ones discarded)").arg(table_.evicted()) : QString())
                                .arg(failed).arg(pending));
    }
}

void DnsPage::rebuildSockets() {
    if (!snap_) return;
    std::vector<TableModel::Row> rows;
    for (const auto& k : snap_->sockets) {
        if (k.proto != core::SockProto::Tcp && k.proto != core::SockProto::Udp) continue;
        QString purpose = dnsPortPurpose(k.remotePort);
        if (purpose.isEmpty()) purpose = dnsPortPurpose(k.localPort);
        if (purpose.isEmpty()) continue;
        TableModel::Row r;
        r.key = qint64(qHash(QString("%1|%2|%3|%4|%5|%6").arg(int(k.proto)).arg(k.ipv6).arg(k.inode).arg(qs(k.localAddr)).arg(k.localPort).arg(k.remotePort)));
        const bool remoteSet = k.remotePort != 0;
        r.cells = {core::sockProtoName(k.proto, k.ipv6), formatEndpoint(k, false), remoteSet ? formatEndpoint(k, true) : QString(), qs(k.state),
                   k.pid > 0 ? QString::number(k.pid) : (k.inode == 0 ? "kernel" : "?"), qs(k.process), purpose};
        r.sort = {{}, {}, {}, {}, k.pid, {}, {}};
        rows.push_back(std::move(r));
    }
    sockets_->model->setRows(std::move(rows));
    sockets_->info->setText(QString("%1 sockets").arg(sockets_->proxy->rowCount()));
}

void DnsPage::showConfig() {
    while (QLayoutItem* it = grid_->takeAt(0)) {
        delete it->widget();
        delete it;
    }
    if (!cfg_) return;
    int row = 0;
    auto add = [&](const QString& k, const QString& v) {
        auto* kl = new QLabel(k);
        kl->setObjectName("muted");
        kl->setAlignment(Qt::AlignTop | Qt::AlignLeft);
        auto* vl = new QLabel(v.isEmpty() ? QString("—") : v);
        vl->setTextInteractionFlags(Qt::TextSelectableByMouse);
        vl->setWordWrap(true);
        grid_->addWidget(kl, row, 0);
        grid_->addWidget(vl, row, 1);
        ++row;
    };
    auto join = [](const std::vector<std::string>& v) {
        QStringList l;
        for (const auto& s : v) l << qs(s);
        return l.join(", ");
    };
    const auto& c = *cfg_;
    if (!c.resolvConfReadable) add(qs(c.resolvConfPath), "cannot be read");
    add("Resolvers (" + qs(c.resolvConfPath) + ")", join(c.nameservers));
    if (!c.resolvConfTarget.empty()) add("resolv.conf points to", qs(c.resolvConfTarget));
    add("Local stub resolver", c.localStub ? "Yes — applications query a resolver on this machine, which forwards upstream" : "No — applications query the servers above directly");
    if (!c.upstreamServers.empty()) add("Upstream servers (" + qs(c.upstreamSource) + ")", join(c.upstreamServers));
    add("Search domains", join(c.searchDomains));
    add("Options", join(c.options));
    add("Lookup order (nsswitch “hosts”)", qs(c.hostsOrder));
    explain_->setText(
        c.localStub
            ? "Because a local stub resolver is in use, the query log shows two hops for each lookup: the application's query to the stub on loopback, and the stub's own "
              "query to the upstream server. Both are real packets. DNS over TLS/HTTPS is encrypted and cannot be read by a packet capture; it appears only in the socket table below."
            : "The query log shows each application's query going to the configured resolver. DNS over TLS/HTTPS is encrypted and cannot be read by a packet capture; "
              "it appears only in the socket table below.");
}

}  // namespace psm::ui
