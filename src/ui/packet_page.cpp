#include "ui/packet_page.hpp"

#include <QAbstractTableModel>
#include <QTextEdit>
#include <functional>
#include <memory>
#include <QCheckBox>
#include <QComboBox>
#include <QFileDialog>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSettings>
#include <QSortFilterProxyModel>
#include <QSplitter>
#include <QTableView>
#include <QTextBlock>
#include <QTextCursor>
#include <QTreeWidget>
#include <QVBoxLayout>

#include "ui/theme.hpp"

namespace psm::ui {

namespace {
constexpr size_t kMaxPackets = 100000;
enum Col { No, Time, Source, Destination, Protocol, Length, Info, ColCount };
constexpr int kOffsetRole = Qt::UserRole + 10, kLengthRole = Qt::UserRole + 11, kSortRole = Qt::UserRole + 1;
}  // namespace

class PacketModel : public QAbstractTableModel {
public:
    using QAbstractTableModel::QAbstractTableModel;
    int rowCount(const QModelIndex& p = {}) const override { return p.isValid() ? 0 : int(pk_.size()); }
    int columnCount(const QModelIndex& p = {}) const override { return p.isValid() ? 0 : ColCount; }
    QVariant headerData(int s, Qt::Orientation o, int role) const override {
        static const char* h[] = {"No.", "Time (s)", "Source", "Destination", "Protocol", "Length", "Info"};
        if (o == Qt::Horizontal && role == Qt::DisplayRole && s >= 0 && s < ColCount) return h[s];
        if (o == Qt::Horizontal && role == Qt::TextAlignmentRole && (s == No || s == Time || s == Length)) return int(Qt::AlignRight | Qt::AlignVCenter);
        return {};
    }
    QVariant data(const QModelIndex& i, int role) const override {
        if (!i.isValid() || i.row() >= int(pk_.size())) return {};
        const core::PacketRecord& p = pk_[size_t(i.row())];
        const int c = i.column();
        if (role == Qt::DisplayRole || role == kSortRole) {
            const bool sort = role == kSortRole;
            switch (c) {
                case No: return qulonglong(p.no);
                case Time: return sort ? QVariant(p.time) : QVariant(QString::number(p.time - t0_, 'f', 6));
                case Source: return QString::fromStdString(p.src);
                case Destination: return QString::fromStdString(p.dst);
                case Protocol: return QString::fromStdString(p.protocol);
                case Length: return p.wireLen;
                case Info: return QString::fromStdString(p.info);
            }
        } else if (role == Qt::TextAlignmentRole) {
            return int(((c == No || c == Time || c == Length) ? Qt::AlignRight : Qt::AlignLeft) | Qt::AlignVCenter);
        } else if (role == Qt::BackgroundRole) {
            const Palette& pal = Theme::palette();
            auto tint = [](QColor c2, int a) { c2.setAlpha(a); return QVariant(QBrush(c2)); };
            const std::string& pr = p.protocol;
            if (p.info.find("[RST") != std::string::npos || p.info.find(", RST") != std::string::npos) return tint(pal.bad, 55);
            if (pr == "DNS" || pr == "mDNS" || pr == "LLMNR") return tint(pal.mem, 42);
            if (pr == "TLS" || pr == "HTTP") return tint(pal.good, 32);
            if (pr == "ICMP" || pr == "ICMPv6") return tint(pal.warn, 38);
            if (pr == "ARP") return tint(pal.swap, 34);
        }
        return {};
    }
    void append(const std::vector<core::PacketRecord>& v) {
        if (v.empty()) return;
        if (pk_.empty()) t0_ = v.front().time;
        beginInsertRows({}, int(pk_.size()), int(pk_.size() + v.size()) - 1);
        pk_.insert(pk_.end(), v.begin(), v.end());
        endInsertRows();
    }
    void clear() {
        beginResetModel();
        pk_.clear();
        endResetModel();
    }
    const core::PacketRecord* at(int row) const { return row >= 0 && row < int(pk_.size()) ? &pk_[size_t(row)] : nullptr; }
    const std::vector<core::PacketRecord>& all() const { return pk_; }
    size_t size() const { return pk_.size(); }

private:
    std::vector<core::PacketRecord> pk_;
    double t0_ = 0;
};

PacketPage::PacketPage(QWidget* parent) : QWidget(parent), validator_(core::createPacketCapture()) {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 20, 24, 16);
    root->setSpacing(8);

    auto* head = new QHBoxLayout;
    auto* title = new QLabel("Packet Inspector");
    title->setObjectName("pageTitle");
    head->addWidget(title);
    head->addStretch(1);
    status_ = new QLabel("Capture is off.");
    status_->setObjectName("muted");
    head->addWidget(status_);
    root->addLayout(head);

    auto* bar = new QHBoxLayout;
    iface_ = new QComboBox;
    iface_->setMinimumWidth(170);
    std::string err;
    iface_->addItem("any (all interfaces)", "any");
    for (const auto& d : validator_->devices(err)) {
        const QString n = QString::fromStdString(d.name);
        if (n == "any" || n.startsWith("nflog") || n.startsWith("nfqueue") || n.startsWith("dbus") || n.startsWith("usbmon") || n.startsWith("bluetooth")) continue;
        iface_->addItem(d.description.empty() ? n : n + " — " + QString::fromStdString(d.description), n);
    }
    filter_ = new QLineEdit;
    filter_->setPlaceholderText("Capture filter, e.g. tcp port 443");
    filter_->setClearButtonEnabled(true);
    filter_->setMinimumWidth(220);
    iface_->setMinimumWidth(190);
    iface_->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    iface_->setMinimumContentsLength(20);
    promisc_ = new QCheckBox("Promiscuous");
    promisc_->setToolTip("Also capture frames addressed to other machines on the same segment. Off by default.");
    toggle_ = new QPushButton("Start capture");
    clear_ = new QPushButton("Clear");
    open_ = new QPushButton("Open…");
    save_ = new QPushButton("Save…");
    bar->addWidget(new QLabel("Interface"));
    bar->addWidget(iface_);
    bar->addWidget(filter_, 1);
    bar->addWidget(promisc_);
    bar->addWidget(toggle_);
    bar->addWidget(clear_);
    bar->addWidget(open_);
    bar->addWidget(save_);
    root->addLayout(bar);

    banner_ = new QLabel;
    banner_->setWordWrap(true);
    banner_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    banner_->hide();
    root->addWidget(banner_);

    auto* dbar = new QHBoxLayout;
    display_ = new QLineEdit;
    display_->setPlaceholderText("Filter the list (matches any column)…");
    display_->setClearButtonEnabled(true);
    follow_ = new QCheckBox("Follow newest");
    follow_->setChecked(true);
    dbar->addWidget(display_, 1);
    dbar->addWidget(follow_);
    root->addLayout(dbar);

    model_ = new PacketModel(this);
    proxy_ = new QSortFilterProxyModel(this);
    proxy_->setSourceModel(model_);
    proxy_->setSortRole(kSortRole);
    proxy_->setFilterKeyColumn(-1);
    proxy_->setFilterCaseSensitivity(Qt::CaseInsensitive);
    view_ = new QTableView;
    view_->setModel(proxy_);
    view_->setSortingEnabled(true);
    view_->sortByColumn(-1, Qt::AscendingOrder);   // arrival order until the user sorts
    view_->setAlternatingRowColors(false);
    view_->setSelectionBehavior(QAbstractItemView::SelectRows);
    view_->setSelectionMode(QAbstractItemView::SingleSelection);
    view_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    view_->setShowGrid(false);
    view_->setWordWrap(false);
    view_->verticalHeader()->setVisible(false);
    view_->verticalHeader()->setDefaultSectionSize(22);
    view_->verticalHeader()->setSectionResizeMode(QHeaderView::Fixed);
    view_->horizontalHeader()->setStretchLastSection(true);
    view_->horizontalHeader()->setHighlightSections(false);
    const int w[] = {60, 85, 170, 170, 90, 75};
    for (int i = 0; i < ColCount - 1; ++i) view_->setColumnWidth(i, w[i]);

    tree_ = new QTreeWidget;
    tree_->setHeaderHidden(true);
    tree_->setUniformRowHeights(true);
    tree_->setIndentation(16);
    hex_ = new QPlainTextEdit;
    hex_->setReadOnly(true);
    hex_->setLineWrapMode(QPlainTextEdit::NoWrap);
    QFont mono = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    mono.setPointSizeF(9.5);
    hex_->setFont(mono);

    auto* lower = new QSplitter(Qt::Horizontal);
    lower->setChildrenCollapsible(false);
    lower->addWidget(tree_);
    lower->addWidget(hex_);
    lower->setSizes({520, 560});
    auto* split = new QSplitter(Qt::Vertical);
    split->setChildrenCollapsible(false);
    split->addWidget(view_);
    split->addWidget(lower);
    split->setSizes({360, 260});
    root->addWidget(split, 1);

    auto* note = new QLabel(
        "Capture needs CAP_NET_RAW (root, or: sudo setcap cap_net_raw+ep <path to gh0st>). Only traffic to and from this machine is captured unless “Promiscuous” is on. "
        "Encrypted payloads (TLS, QUIC, SSH, VPNs) are shown as far as the clear-text headers go. Up to 100,000 packets are kept in memory; Save… writes a standard .pcap file.");
    note->setObjectName("muted");
    note->setWordWrap(true);
    root->addWidget(note);

    QSettings s;
    const int idx = iface_->findData(s.value("packets/iface", "any"));
    if (idx >= 0) iface_->setCurrentIndex(idx);
    filter_->setText(s.value("packets/filter").toString());
    promisc_->setChecked(s.value("packets/promisc", false).toBool());

    connect(filter_, &QLineEdit::textChanged, this, &PacketPage::validateFilter);
    connect(display_, &QLineEdit::textChanged, this, [this](const QString& t) { proxy_->setFilterFixedString(t.trimmed()); updateStatus(); });
    connect(view_->selectionModel(), &QItemSelectionModel::currentRowChanged, this, [this] { selectionChanged(); });
    connect(tree_, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem* it) {
        if (it) highlight(it->data(0, kOffsetRole).toULongLong(), it->data(0, kLengthRole).toULongLong());
    });
    connect(toggle_, &QPushButton::clicked, this, [this] {
        if (running_) {
            emit stopRequested();
            return;
        }
        const QString f = filter_->text().trimmed();
        std::string e;
        if (!validator_->validateFilter(f.toStdString(), e)) {
            banner_->setText("Invalid capture filter: " + QString::fromStdString(e));
            banner_->setStyleSheet(QString("color:%1;").arg(Theme::palette().warn.name()));
            banner_->show();
            return;
        }
        if (!confirmDiscard("Starting a new capture")) return;
        clearAll();
        QSettings st;
        st.setValue("packets/iface", iface_->currentData());
        st.setValue("packets/filter", f);
        st.setValue("packets/promisc", promisc_->isChecked());
        banner_->hide();
        emit startRequested(iface_->currentData().toString(), f, promisc_->isChecked());
    });
    connect(clear_, &QPushButton::clicked, this, [this] {
        if (confirmDiscard("Clearing the list")) clearAll();
    });
    connect(open_, &QPushButton::clicked, this, [this] {
        if (running_) {
            banner_->setText("Stop the capture before opening a file.");
            banner_->setStyleSheet(QString("color:%1;").arg(Theme::palette().warn.name()));
            banner_->show();
            return;
        }
        const QString path = QFileDialog::getOpenFileName(this, "Open capture file", QString(), "Capture files (*.pcap *.cap);;All files (*)");
        if (path.isEmpty() || !confirmDiscard("Opening a file")) return;
        clearAll();
        emit openRequested(path);
    });
    connect(save_, &QPushButton::clicked, this, [this] {
        if (model_->size() == 0) {
            banner_->setText("There are no packets to save.");
            banner_->setStyleSheet(QString("color:%1;").arg(Theme::palette().warn.name()));
            banner_->show();
            return;
        }
        QString path = QFileDialog::getSaveFileName(this, "Save capture", "capture.pcap", "pcap files (*.pcap)");
        if (path.isEmpty()) return;
        if (!path.endsWith(".pcap")) path += ".pcap";
        emit saveRequested(path, std::make_shared<const std::vector<core::PacketRecord>>(model_->all()));
    });
    validateFilter();
    updateStatus();
}

PacketPage::~PacketPage() = default;

void PacketPage::validateFilter() {
    std::string e;
    const bool ok = validator_->validateFilter(filter_->text().trimmed().toStdString(), e);
    filter_->setStyleSheet(ok ? QString() : QString("QLineEdit { border-color: %1; color: %1; }").arg(Theme::palette().bad.name()));
    filter_->setToolTip(ok ? "Berkeley Packet Filter expression, applied in the kernel before packets reach Gh0st." : QString::fromStdString(e));
}

bool PacketPage::confirmDiscard(const QString& what) {
    if (!dirty_ || model_->size() == 0) return true;
    return QMessageBox::question(this, "Discard captured packets?",
                                 QString("%1 discards %2 packets that have not been saved. Continue?").arg(what).arg(model_->size())) == QMessageBox::Yes;
}

void PacketPage::clearAll() {
    model_->clear();
    tree_->clear();
    hex_->clear();
    dirty_ = false;
    limitHit_ = 0;
    captured_ = dropped_ = 0;
    updateStatus();
}

void PacketPage::onPackets(core::PacketBatchPtr batch) {
    size_t room = kMaxPackets > model_->size() ? kMaxPackets - model_->size() : 0;
    if (batch->size() <= room) {
        model_->append(*batch);
    } else {
        model_->append(std::vector<core::PacketRecord>(batch->begin(), batch->begin() + long(room)));
        limitHit_ += qint64(batch->size() - room);
        if (running_) emit stopRequested();
        banner_->setText(QString("The buffer limit of %1 packets was reached and the capture was stopped. Save the capture, then Clear to continue.").arg(kMaxPackets));
        banner_->setStyleSheet(QString("color:%1;").arg(Theme::palette().warn.name()));
        banner_->show();
    }
    dirty_ = true;
    if (follow_->isChecked() && proxy_->sortColumn() < 0) view_->scrollToBottom();
    updateStatus();
}

void PacketPage::onState(bool running, const QString& message, quint64 captured, quint64 dropped) {
    running_ = running;
    captured_ = captured;
    dropped_ = dropped;
    toggle_->setText(running ? "Stop capture" : "Start capture");
    iface_->setEnabled(!running);
    filter_->setEnabled(!running);
    promisc_->setEnabled(!running);
    open_->setEnabled(!running);
    if (!message.isEmpty()) {
        const bool error = !running && !message.startsWith("Capture stopped");
        banner_->setText(message);
        banner_->setStyleSheet(QString("color:%1;").arg((error ? Theme::palette().warn : Theme::palette().muted).name()));
        banner_->show();
    }
    updateStatus();
}

void PacketPage::onFileDone(bool ok, bool wasLoad, const QString& message) {
    if (ok && wasLoad) selectFirst();
    banner_->setText(ok ? message : "File error: " + message);
    banner_->setStyleSheet(QString("color:%1;").arg((ok ? Theme::palette().muted : Theme::palette().warn).name()));
    banner_->show();
    if (ok) dirty_ = false;
    updateStatus();
}

void PacketPage::updateStatus() {
    QString s = running_ ? "Capturing" : (model_->size() ? "Stopped" : "Capture is off");
    s += QString(" · %1 packets").arg(model_->size());
    if (!display_->text().isEmpty()) s += QString(" (%1 shown)").arg(proxy_->rowCount());
    if (running_ || dropped_) s += QString(" · %1 dropped by kernel").arg(dropped_);
    if (limitHit_) s += QString(" · %1 not stored").arg(limitHit_);
    status_->setText(s);
}

void PacketPage::startCapture() { toggle_->click(); }

void PacketPage::selectFirst() {
    if (proxy_->rowCount() > 0) view_->selectRow(0);
}

void PacketPage::selectionChanged() {
    const QModelIndex cur = view_->currentIndex();
    showPacket(cur.isValid() ? model_->at(proxy_->mapToSource(cur).row()) : nullptr);
}

void PacketPage::showPacket(const core::PacketRecord* p) {
    tree_->clear();
    hex_->clear();
    if (!p) return;
    std::function<void(const core::DissectNode&, QTreeWidgetItem*)> build = [&](const core::DissectNode& n, QTreeWidgetItem* parent) {
        auto* it = parent ? new QTreeWidgetItem(parent) : new QTreeWidgetItem(tree_);
        it->setText(0, QString::fromStdString(n.text));
        it->setData(0, kOffsetRole, qulonglong(n.offset));
        it->setData(0, kLengthRole, qulonglong(n.length));
        for (const auto& c : n.children) build(c, it);
    };
    build(core::dissect(*p), nullptr);
    tree_->expandAll();
    // Collapse the frame/link detail by default: the interesting layers are above them.
    if (tree_->topLevelItemCount() == 1) {
        auto* frame = tree_->topLevelItem(0);
        for (int i = 0; i < frame->childCount(); ++i)
            if (i == 0 || frame->child(i)->text(0).startsWith("Ethernet") || frame->child(i)->text(0).startsWith("Linux")) frame->child(i)->setExpanded(false);
    }
    hex_->setPlainText(QString::fromStdString(core::hexDump(p->data.data(), p->data.size())));
}

void PacketPage::highlight(size_t off, size_t len) {
    QList<QTextEdit::ExtraSelection> sels;
    if (len > 0) {
        const QColor c = Theme::palette().accent;
        QColor bg = c;
        bg.setAlpha(90);
        QTextDocument* doc = hex_->document();
        auto mark = [&](int line, int from, int to) {
            QTextBlock b = doc->findBlockByNumber(line);
            if (!b.isValid()) return;
            QTextCursor cur(doc);
            cur.setPosition(b.position() + from);
            cur.setPosition(b.position() + to, QTextCursor::KeepAnchor);
            QTextEdit::ExtraSelection e;
            e.cursor = cur;
            e.format.setBackground(bg);
            sels.append(e);
        };
        for (size_t i = off; i < off + len; ++i) {
            const int line = int(i / 16), col = int(i % 16);
            const int hexStart = 10 + col * 3 + (col >= 8 ? 1 : 0);
            mark(line, hexStart, hexStart + 2);
            mark(line, 61 + col, 62 + col);
        }
    }
    hex_->setExtraSelections(sels);
    if (len > 0) {
        QTextCursor cur(hex_->document()->findBlockByNumber(int(off / 16)));
        hex_->setTextCursor(cur);
        hex_->centerCursor();
    }
}

}  // namespace psm::ui
