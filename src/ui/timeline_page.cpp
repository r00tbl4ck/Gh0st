#include "ui/timeline_page.hpp"

#include <QAbstractTableModel>
#include <QCheckBox>
#include <QComboBox>
#include <QDateTime>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSettings>
#include <QSignalBlocker>
#include <QSortFilterProxyModel>
#include <QTableView>
#include <QVBoxLayout>

#include "ui/theme.hpp"

namespace psm::ui {

namespace {
constexpr size_t kMaxEvents = 50000;
QString qs(const std::string& s) { return QString::fromStdString(s); }
enum Col { CTime, CCat, CEvent, CSubject, CDetail, NCols };
}  // namespace

class TimelineModel : public QAbstractTableModel {
public:
    using QAbstractTableModel::QAbstractTableModel;
    int rowCount(const QModelIndex& p = {}) const override { return p.isValid() ? 0 : int(ev_.size()); }
    int columnCount(const QModelIndex& p = {}) const override { return p.isValid() ? 0 : NCols; }
    QVariant headerData(int s, Qt::Orientation o, int role) const override {
        static const char* h[] = {"Time", "Category", "Event", "Subject", "Details"};
        if (o == Qt::Horizontal && role == Qt::DisplayRole && s >= 0 && s < NCols) return h[s];
        return {};
    }
    QVariant data(const QModelIndex& i, int role) const override {
        if (!i.isValid() || i.row() >= int(ev_.size())) return {};
        const core::TimelineEvent& e = ev_[size_t(i.row())];
        if (role == Qt::DisplayRole) {
            switch (i.column()) {
                case CTime: return QDateTime::fromMSecsSinceEpoch(qint64(e.time * 1000)).toString("HH:mm:ss");
                case CCat: return qs(core::eventCategoryName(e.category));
                case CEvent: return qs(e.kind);
                case CSubject: return qs(e.title);
                case CDetail: return qs(e.detail);
            }
        } else if (role == Qt::ToolTipRole) {
            return QDateTime::fromMSecsSinceEpoch(qint64(e.time * 1000)).toString("yyyy-MM-dd HH:mm:ss") + "\n" + qs(e.detail) +
                   "\n\nThe time is when the change was noticed; it happened at some point since the previous sample.";
        } else if (role == Qt::BackgroundRole) {
            const Palette& p = Theme::palette();
            auto tint = [](QColor c, int a) { c.setAlpha(a); return QVariant(QBrush(c)); };
            if (e.severity == core::Severity::Review) return tint(p.bad, 55);
            if (e.severity == core::Severity::Notable) return tint(p.warn, 40);
            if (e.kind == "started" || e.kind == "connected" || e.kind == "link up") return tint(p.good, 16);
            if (e.category == core::EventCategory::Monitor) return tint(p.muted, 30);
        } else if (role == Qt::ForegroundRole && (e.kind == "exited" || e.kind == "closed" || e.kind == "stopped listening")) {
            return QBrush(Theme::palette().muted);
        } else if (role == Qt::UserRole) {
            return qulonglong(e.seq);
        } else if (role == Qt::UserRole + 1) {
            return e.pid;
        }
        return {};
    }
    void append(const std::vector<core::TimelineEvent>& v) {
        if (v.empty()) return;
        const int over = int(std::max<long>(0, long(ev_.size() + v.size()) - long(kMaxEvents)));
        if (over > 0) {
            beginRemoveRows({}, 0, over - 1);
            ev_.erase(ev_.begin(), ev_.begin() + over);
            endRemoveRows();
        }
        beginInsertRows({}, int(ev_.size()), int(ev_.size() + v.size()) - 1);
        ev_.insert(ev_.end(), v.begin(), v.end());
        endInsertRows();
    }
    void clear() {
        beginResetModel();
        ev_.clear();
        endResetModel();
    }
    const core::TimelineEvent* at(int r) const { return r >= 0 && r < int(ev_.size()) ? &ev_[size_t(r)] : nullptr; }
    size_t size() const { return ev_.size(); }

private:
    std::deque<core::TimelineEvent> ev_;
};

class TimelineFilter : public QSortFilterProxyModel {
public:
    using QSortFilterProxyModel::QSortFilterProxyModel;
    bool cat[4] = {true, true, true, true};
    int minSev = 0;
    QString text;
    bool filterAcceptsRow(int row, const QModelIndex&) const override {
        auto* m = static_cast<TimelineModel*>(sourceModel());
        const core::TimelineEvent* e = m->at(row);
        if (!e) return false;
        if (e->category != core::EventCategory::Monitor) {
            const int c = e->category == core::EventCategory::Process ? 0 : e->category == core::EventCategory::Network ? 1 : e->category == core::EventCategory::Service ? 2 : 3;
            if (!cat[c]) return false;
        }
        if (int(e->severity) < minSev) return false;
        if (!text.isEmpty()) {
            const QString hay = qs(e->title) + " " + qs(e->detail) + " " + qs(e->kind);
            if (!hay.contains(text, Qt::CaseInsensitive)) return false;
        }
        return true;
    }
};

TimelinePage::TimelinePage(QWidget* parent) : QWidget(parent) {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 20, 24, 16);
    root->setSpacing(8);
    auto* head = new QHBoxLayout;
    auto* title = new QLabel("Event Timeline");
    title->setObjectName("pageTitle");
    head->addWidget(title);
    head->addStretch(1);
    status_ = new QLabel;
    status_->setObjectName("muted");
    head->addWidget(status_);
    root->addLayout(head);

    auto* bar = new QHBoxLayout;
    const char* names[] = {"Processes", "Network", "Services", "Interfaces"};
    for (int i = 0; i < 4; ++i) {
        cats_[i] = new QCheckBox(names[i]);
        cats_[i]->setChecked(true);
        bar->addWidget(cats_[i]);
    }
    sev_ = new QComboBox;
    sev_->addItems({"All events", "Notable and Review", "Review only"});
    text_ = new QLineEdit;
    text_->setPlaceholderText("Filter events…");
    text_->setClearButtonEnabled(true);
    bar->addSpacing(8);
    bar->addWidget(sev_);
    bar->addWidget(text_, 1);
    pause_ = new QPushButton("Pause");
    clear_ = new QPushButton("Clear");
    bar->addWidget(pause_);
    bar->addWidget(clear_);
    root->addLayout(bar);

    auto* bar2 = new QHBoxLayout;
    track_ = new QCheckBox("Track network connections");
    track_->setToolTip("Reads every process's socket table each sample (about 40 ms per sample on a typical desktop) so connections and listeners show up as events. Off: only processes, services and interfaces are tracked.");
    track_->setChecked(QSettings().value("timeline/connections", true).toBool());
    trace_ = new QCheckBox("Trace every exec");
    trace_->setToolTip("Subscribes to the kernel's process-event connector so even processes that live for a few milliseconds are recorded the moment they run. "
                       "Off by default: it adds an event per program start (heavy during compiles). Some kernels require CAP_NET_ADMIN for this.");
    traceNote_ = new QLabel;
    traceNote_->setWordWrap(true);
    traceNote_->setStyleSheet(QString("color:%1;").arg(Theme::palette().warn.name()));
    traceNote_->hide();
    follow_ = new QCheckBox("Follow newest");
    follow_->setChecked(true);
    bar2->addWidget(track_);
    bar2->addSpacing(12);
    bar2->addWidget(trace_);
    bar2->addStretch(1);
    bar2->addWidget(follow_);
    root->addLayout(bar2);

    root->addWidget(traceNote_);
    model_ = new TimelineModel(this);
    proxy_ = new TimelineFilter(this);
    proxy_->setSourceModel(model_);
    view_ = new QTableView;
    view_->setModel(proxy_);
    view_->setSelectionBehavior(QAbstractItemView::SelectRows);
    view_->setSelectionMode(QAbstractItemView::SingleSelection);
    view_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    view_->setShowGrid(false);
    view_->setWordWrap(false);
    view_->verticalHeader()->setVisible(false);
    view_->verticalHeader()->setDefaultSectionSize(24);
    view_->verticalHeader()->setSectionResizeMode(QHeaderView::Fixed);
    view_->horizontalHeader()->setStretchLastSection(true);
    view_->horizontalHeader()->setHighlightSections(false);
    view_->setColumnWidth(CTime, 80);
    view_->setColumnWidth(CCat, 90);
    view_->setColumnWidth(CEvent, 170);
    view_->setColumnWidth(CSubject, 260);
    root->addWidget(view_, 1);

    auto* note = new QLabel("Events are changes noticed between two samples, so their time is only as precise as the refresh interval, and a process that starts and exits within one interval is not seen unless \"Trace every exec\" is on (then every program start is recorded as it happens, though a process that is already gone has no name or command line to show). "
                            "The timeline only covers the time Gh0st is running; what was already running at start-up is a baseline, not an event.");
    note->setObjectName("muted");
    note->setWordWrap(true);
    root->addWidget(note);

    for (int i = 0; i < 4; ++i) connect(cats_[i], &QCheckBox::toggled, this, [this] { applyFilter(); });
    connect(sev_, &QComboBox::currentIndexChanged, this, [this] { applyFilter(); });
    connect(text_, &QLineEdit::textChanged, this, [this] { applyFilter(); });
    connect(pause_, &QPushButton::clicked, this, [this] {
        paused_ = !paused_;
        pause_->setText(paused_ ? "Resume" : "Pause");
        if (!paused_) flushPending();
        updateStatus();
    });
    connect(clear_, &QPushButton::clicked, this, [this] {
        model_->clear();
        pending_.clear();
        updateStatus();
    });
    connect(track_, &QCheckBox::toggled, this, [this](bool on) {
        QSettings().setValue("timeline/connections", on);
        emit trackConnectionsChanged(on);
    });
    connect(trace_, &QCheckBox::toggled, this, [this](bool on) {
        traceNote_->hide();
        emit traceExecChanged(on);
    });
    connect(view_, &QTableView::doubleClicked, this, [this](const QModelIndex& i) {
        const int pid = proxy_->mapToSource(i).data(Qt::UserRole + 1).toInt();
        if (pid > 0) emit inspectRequested(pid);
    });
    updateStatus();
}

void TimelinePage::setTraceState(bool running, QString error, quint64 lost) {
    if (!error.isEmpty()) {
        QSignalBlocker b(trace_);
        trace_->setChecked(false);
        traceNote_->setText("Exec tracing could not start: " + error);
        traceNote_->show();
    } else if (running && lost > 0) {
        traceNote_->setText(QString("Exec tracing: the kernel dropped %1 event(s) because Gh0st could not read fast enough; some short-lived processes may be missing.").arg(lost));
        traceNote_->show();
    } else if (!running) {
        QSignalBlocker b(trace_);
        trace_->setChecked(false);
    }
}

void TimelinePage::setTraceExec(bool on) { trace_->setChecked(on); }

bool TimelinePage::trackConnections() const { return track_->isChecked(); }

void TimelinePage::applyFilter() {
    for (int i = 0; i < 4; ++i) proxy_->cat[i] = cats_[i]->isChecked();
    proxy_->minSev = sev_->currentIndex();
    proxy_->text = text_->text().trimmed();
    proxy_->invalidate();
    updateStatus();
}

void TimelinePage::flushPending() {
    if (pending_.empty()) return;
    model_->append(pending_);
    pending_.clear();
    if (follow_->isChecked()) view_->scrollToBottom();
}

void TimelinePage::addEvents(const std::vector<core::TimelineEvent>& ev) {
    if (ev.empty()) return;
    if (paused_) pending_.insert(pending_.end(), ev.begin(), ev.end());
    else {
        model_->append(ev);
        if (follow_->isChecked()) view_->scrollToBottom();
    }
    updateStatus();
}

void TimelinePage::updateStatus() {
    QString s = QString("%1 events").arg(model_->size());
    if (proxy_->rowCount() != int(model_->size())) s += QString(" (%1 shown)").arg(proxy_->rowCount());
    if (paused_) s += QString(" · paused, %1 waiting").arg(pending_.size());
    status_->setText(s);
}

}  // namespace psm::ui
