#include "ui/network_page.hpp"

#include <QComboBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QScrollArea>
#include <QSettings>
#include <QSplitter>
#include <QStackedWidget>
#include <QVBoxLayout>
#include <set>

#include "core/format.hpp"
#include "ui/graph_widget.hpp"
#include "ui/inspect_table.hpp"
#include "ui/net_util.hpp"
#include "ui/stat_card.hpp"

namespace psm::ui {

namespace {
enum Col { Name, Type, State, Ipv4, Ipv6, Mtu, Speed, RxRate, TxRate, RxTotal, TxTotal, ColCount };
QString qs(const std::string& s) { return QString::fromStdString(s); }
QString bytes(uint64_t b) { return qs(core::formatBytes(b)); }
const QString kAll = "All interfaces (excluding loopback)";

QString stateText(const core::InterfaceInfo& i) {
    if (i.operState == "unknown" && i.up) return "up";
    return qs(i.operState);
}
}  // namespace

NetworkPage::NetworkPage(QWidget* parent) : QWidget(parent) {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 20, 24, 16);
    root->setSpacing(10);

    auto* title = new QLabel("Network");
    title->setObjectName("pageTitle");
    root->addWidget(title);

    auto* cards = new QHBoxLayout;
    cards->setSpacing(10);
    cards->addWidget(down_ = new StatCard("Download"));
    cards->addWidget(up_ = new StatCard("Upload"));
    cards->addWidget(rxTotal_ = new StatCard("Received since boot"));
    cards->addWidget(txTotal_ = new StatCard("Sent since boot"));
    root->addLayout(cards);

    table_ = new InspectTable({"Interface", "Type", "State", "IPv4", "IPv6", "MTU", "Link speed", "↓ Rate", "↑ Rate", "Received", "Sent"},
                              {Mtu, Speed, RxRate, TxRate, RxTotal, TxTotal}, "Filter interfaces…", false);
    table_->view->setSelectionMode(QAbstractItemView::SingleSelection);
    const int w[] = {95, 125, 60, 125, 200, 52, 95, 85, 85, 80, 80};
    for (int i = 0; i < ColCount; ++i) table_->view->setColumnWidth(i, w[i]);
    table_->view->horizontalHeader()->setStretchLastSection(false);
    table_->view->sortByColumn(Name, Qt::AscendingOrder);
    table_->setMinimumHeight(150);

    auto* lower = new QWidget;
    auto* lh = new QHBoxLayout(lower);
    lh->setContentsMargins(0, 0, 0, 0);
    lh->setSpacing(10);
    auto* gcol = new QVBoxLayout;
    auto* grow = new QHBoxLayout;
    auto* glabel = new QLabel("Throughput history");
    glabel->setObjectName("muted");
    graphSel_ = new QComboBox;
    grow->addWidget(glabel);
    grow->addWidget(graphSel_);
    grow->addStretch(1);
    gcol->addLayout(grow);
    graphs_ = new QStackedWidget;
    gcol->addWidget(graphs_, 1);
    lh->addLayout(gcol, 3);
    details_ = new QLabel;
    details_->setObjectName("infoBox");
    details_->setTextFormat(Qt::RichText);
    details_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    details_->setAlignment(Qt::AlignTop | Qt::AlignLeft);
    details_->setWordWrap(true);
    details_->setMinimumWidth(320);
    auto* detailScroll = new QScrollArea;
    detailScroll->setWidgetResizable(true);
    detailScroll->setFrameShape(QFrame::NoFrame);
    detailScroll->setWidget(details_);
    detailScroll->setMinimumWidth(340);
    lh->addWidget(detailScroll, 2);

    auto* split = new QSplitter(Qt::Vertical);
    split->setChildrenCollapsible(false);
    split->addWidget(table_);
    split->addWidget(lower);
    split->setStretchFactor(0, 2);
    split->setStretchFactor(1, 3);
    split->setSizes({200, 420});
    root->addWidget(split, 1);

    graphSel_->addItem(kAll);
    showGraph(kAll);
    connect(graphSel_, &QComboBox::currentTextChanged, this, [this](const QString& n) {
        if (syncing_) return;
        showGraph(n);
        // keep the table selection in step
        if (n != kAll)
            for (int r = 0; r < table_->proxy->rowCount(); ++r)
                if (table_->proxy->index(r, Name).data().toString() == n) {
                    syncing_ = true;
                    table_->view->selectRow(r);
                    syncing_ = false;
                    break;
                }
        updateDetails();
    });
    connect(table_->view->selectionModel(), &QItemSelectionModel::selectionChanged, this, [this] { onSelectionChanged(); });
}

GraphWidget* NetworkPage::graphFor(const QString& name) {
    if (auto* g = graphMap_.value(name)) return g;
    const Palette& pal = Theme::palette();
    auto* g = new GraphWidget;
    g->setTitle(name == kAll ? kAll : name);
    g->addSeries("↓ receive", pal.cpu);
    g->addSeries("↑ send", pal.warn);
    g->setCapacity(120);
    g->setFormatter(formatRate);
    g->setMinimumHeight(170);
    graphs_->addWidget(g);
    graphMap_.insert(name, g);
    return g;
}

void NetworkPage::showGraph(const QString& name) { graphs_->setCurrentWidget(graphFor(name)); }

void NetworkPage::onSelectionChanged() {
    if (syncing_) return;
    auto sel = table_->view->selectionModel()->selectedRows(Name);
    if (sel.isEmpty()) return;
    const QString name = sel.first().data().toString();
    syncing_ = true;
    const int i = graphSel_->findText(name);
    if (i >= 0) graphSel_->setCurrentIndex(i);
    showGraph(name);
    syncing_ = false;
    updateDetails();
}

void NetworkPage::onSnapshot(core::NetSnapshotPtr sp) {
    if (!(sp->parts & core::NetIfaces)) return;
    last_ = sp;
    const core::NetSnapshot& s = *sp;
    const bool haveRates = !s.first && s.intervalSec > 0;

    double rx = 0, tx = 0;
    uint64_t rxTot = 0, txTot = 0;
    int active = 0;
    std::vector<TableModel::Row> rows;
    std::set<QString> names;
    for (const auto& i : s.ifaces) {
        const QString name = qs(i.name);
        names.insert(name);
        if (!i.loopback) {
            rx += i.rxRate;
            tx += i.txRate;
            rxTot += i.rxBytes;
            txTot += i.txBytes;
            if (i.up && i.running) ++active;
        }
        QStringList v4, v6;
        for (const auto& a : i.addrs) (a.ipv6 ? v6 : v4) << QString("%1/%2").arg(qs(a.addr)).arg(a.prefix);
        TableModel::Row r;
        r.key = i.index ? i.index : qint64(qHash(name));
        r.cells = {name, qs(i.type), stateText(i), v4.join(", "), v6.join(", "), i.mtu ? QString::number(i.mtu) : QString(),
                   i.speedMbps > 0 ? QString("%1 Mb/s").arg(i.speedMbps) : QString("—"),
                   haveRates ? formatRate(i.rxRate) : QString("…"), haveRates ? formatRate(i.txRate) : QString("…"), bytes(i.rxBytes), bytes(i.txBytes),
                   QString("%1 / %2").arg(i.rxErrors).arg(i.txErrors), QString("%1 / %2").arg(i.rxDropped).arg(i.txDropped)};
        r.sort = {{}, {}, {}, {}, {}, i.mtu, qlonglong(i.speedMbps), i.rxRate, i.txRate, qulonglong(i.rxBytes), qulonglong(i.txBytes)};
        r.tooltip = {};
        rows.push_back(std::move(r));

        if (haveRates) {
            auto* g = graphFor(name);
            g->push(0, i.rxRate);
            g->push(1, i.txRate);
        }
        if (graphSel_->findText(name) < 0) graphSel_->addItem(name);
    }
    if (haveRates) {
        auto* g = graphFor(kAll);
        g->push(0, rx);
        g->push(1, tx);
    }
    // Interfaces that vanished (e.g. a removed USB adapter or container veth) leave the selector; their history is dropped with them.
    for (int k = graphSel_->count() - 1; k >= 1; --k)
        if (!names.count(graphSel_->itemText(k))) {
            const QString gone = graphSel_->itemText(k);
            syncing_ = true;
            graphSel_->removeItem(k);
            syncing_ = false;
            if (auto* g = graphMap_.take(gone)) {
                graphs_->removeWidget(g);
                g->deleteLater();
            }
        }

    table_->model->setRows(std::move(rows));

    down_->setValue(haveRates ? formatRate(rx) : "…");
    up_->setValue(haveRates ? formatRate(tx) : "…");
    down_->setSubtitle(QString("%1 active interface%2").arg(active).arg(active == 1 ? "" : "s"));
    up_->setSubtitle("all interfaces except loopback");
    rxTotal_->setValue(bytes(rxTot));
    txTotal_->setValue(bytes(txTot));
    rxTotal_->setSubtitle("counters since the interfaces came up");
    txTotal_->setSubtitle("counters since the interfaces came up");

    // First time: pre-select the busiest real interface so the lower half shows something useful.
    if (!autoSelected_ && !s.ifaces.empty()) {
        autoSelected_ = true;
        QString pick;
        uint64_t best = 0;
        for (const auto& i : s.ifaces)
            if (!i.loopback && i.up && i.rxBytes + i.txBytes >= best) {
                best = i.rxBytes + i.txBytes;
                pick = qs(i.name);
            }
        if (pick.isEmpty()) pick = qs(s.ifaces.front().name);
        for (int r = 0; r < table_->proxy->rowCount(); ++r)
            if (table_->proxy->index(r, Name).data().toString() == pick) {
                table_->view->selectRow(r);
                break;
            }
    }
    updateDetails();
}

void NetworkPage::updateDetails() {
    if (!last_) return;
    const QString sel = graphSel_->currentText();
    if (sel == kAll) {
        details_->setText("<b>All interfaces</b><br><span style='color:gray'>Totals exclude the loopback interface, which only carries traffic between "
                          "programs on this machine. Select an interface in the table to see its details.</span>");
        return;
    }
    const core::InterfaceInfo* i = nullptr;
    for (const auto& x : last_->ifaces)
        if (qs(x.name) == sel) i = &x;
    if (!i) {
        details_->clear();
        return;
    }
    auto row = [](const QString& k, const QString& v) { return QString("<tr><td style='color:gray;padding-right:12px'>%1</td><td>%2</td></tr>").arg(k, v.toHtmlEscaped()); };
    QString h = QString("<b style='font-size:11pt'>%1</b><table style='margin-top:6px'>").arg(sel.toHtmlEscaped());
    h += row("Type", qs(i->type));
    h += row("State", stateText(*i) + (i->running ? " (carrier present)" : (i->up ? " (no carrier)" : "")));
    h += row("MAC address", i->mac.empty() ? "—" : qs(i->mac));
    h += row("MTU", QString::number(i->mtu));
    h += row("Link speed", i->speedMbps > 0 ? QString("%1 Mb/s %2").arg(i->speedMbps).arg(qs(i->duplex)) : "not reported by the driver");
    for (const auto& a : i->addrs)
        h += row(a.ipv6 ? "IPv6" : "IPv4", QString("%1/%2%3").arg(qs(a.addr)).arg(a.prefix).arg(a.scope.empty() ? "" : " (" + qs(a.scope) + ")"));
    if (i->addrs.empty()) h += row("Addresses", "none assigned");
    h += row("Packets rx / tx", QString("%1 / %2").arg(i->rxPackets).arg(i->txPackets));
    h += row("Errors rx / tx", QString("%1 / %2").arg(i->rxErrors).arg(i->txErrors));
    h += row("Dropped rx / tx", QString("%1 / %2").arg(i->rxDropped).arg(i->txDropped));
    h += "</table>";
    details_->setText(h);
}

}  // namespace psm::ui
