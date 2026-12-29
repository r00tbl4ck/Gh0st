#include "ui/units_page.hpp"

#include <QComboBox>
#include <QDateTime>
#include <QHBoxLayout>
#include <QLabel>
#include <QTabWidget>
#include <QTimer>
#include <QVBoxLayout>
#include <chrono>

#include "core/format.hpp"
#include "ui/inspect_table.hpp"
#include "ui/stat_card.hpp"

namespace psm::ui {

namespace {
QString qs(const std::string& s) { return QString::fromStdString(s); }
QColor alpha(QColor c, int a) { c.setAlpha(a); return c; }
double now() { return std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count(); }
QString when(double epoch) { return epoch > 0 ? QDateTime::fromSecsSinceEpoch(qint64(epoch)).toString("ddd yyyy-MM-dd HH:mm") : QString("—"); }
QString span(double secs) {
    secs = std::max(0.0, secs);
    return qs(core::formatDuration(secs));
}
enum TCol { TName, TActivates, TSchedule, TNext, TIn, TLast, TAgo, TState, TEnabled };
enum SCol { SName, SListen, STrig, SState, SAccept, SConn, SAcc, SEnabled };
}  // namespace

UnitsPage::UnitsPage(QWidget* parent) : QWidget(parent) {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 20, 24, 16);
    root->setSpacing(8);
    auto* head = new QHBoxLayout;
    auto* title = new QLabel("Timers & Sockets");
    title->setObjectName("pageTitle");
    head->addWidget(title);
    head->addStretch(1);
    scope_ = new QComboBox;
    scope_->addItem("System units", int(core::ServiceScope::System));
    scope_->addItem("User units", int(core::ServiceScope::User));
    head->addWidget(scope_);
    root->addLayout(head);

    auto* cards = new QHBoxLayout;
    cards->setSpacing(10);
    cards->addWidget(timerTotal_ = new StatCard("Timers"));
    cards->addWidget(timerActive_ = new StatCard("Scheduled"));
    cards->addWidget(timerNext_ = new StatCard("Next to run"));
    cards->addWidget(sockTotal_ = new StatCard("Sockets"));
    cards->addWidget(sockListening_ = new StatCard("Listening"));
    sockAccept_ = nullptr;
    timerActive_->setAccent(Theme::palette().good);
    timerNext_->setAccent(Theme::palette().mem);
    sockListening_->setAccent(Theme::palette().warn);
    root->addLayout(cards);

    banner_ = new QLabel;
    banner_->setWordWrap(true);
    banner_->setStyleSheet(QString("color:%1;").arg(Theme::palette().warn.name()));
    banner_->hide();
    root->addWidget(banner_);

    tabs_ = new QTabWidget;
    timers_ = new InspectTable({"Timer", "Runs", "Schedule", "Next run", "In", "Last run", "Ago", "State", "Enabled"}, {TIn, TAgo}, "Filter timers…");
    const int tw[] = {220, 200, 230, 150, 80, 150, 80, 80};
    for (int i = 0; i < 8; ++i) timers_->view->setColumnWidth(i, tw[i]);
    sockets_ = new InspectTable({"Socket", "Listens on", "Starts", "State", "Per-connection", "Open", "Accepted", "Enabled"}, {SConn, SAcc}, "Filter sockets…");
    const int sw[] = {230, 330, 220, 90, 110, 60, 80};
    for (int i = 0; i < 7; ++i) sockets_->view->setColumnWidth(i, sw[i]);
    tabs_->addTab(timers_, "Timers");
    tabs_->addTab(sockets_, "Sockets");
    root->addWidget(tabs_, 1);

    auto* note = new QLabel("Timers start a service on a schedule; socket units listen for a service and start it on the first connection (socket activation), so a listening address here can exist before its program runs. "
                            "Read-only: change them with systemctl. Times are in your local time zone; calendar timers list their next run as computed by systemd.");
    note->setObjectName("muted");
    note->setWordWrap(true);
    root->addWidget(note);

    tick_ = new QTimer(this);
    tick_->setInterval(1000);
    connect(tick_, &QTimer::timeout, this, [this] { if (isVisible() && tabs_->currentIndex() == 0) rebuildTimers(); });
    tick_->start();
    connect(scope_, &QComboBox::currentIndexChanged, this, [this] { rebuildTimers(); rebuildSockets(); });
    connect(timers_->filter, &QLineEdit::textChanged, this, [this] { rebuildTimers(); });
    connect(sockets_->filter, &QLineEdit::textChanged, this, [this] { rebuildSockets(); });
}

void UnitsPage::setTab(int i) { tabs_->setCurrentIndex(i); }
core::ServiceScope UnitsPage::scope() const { return core::ServiceScope(scope_->currentData().toInt()); }

void UnitsPage::onTimers(core::TimerListPtr l) {
    tl_[int(l->scope)] = l;
    if (l->scope == scope()) rebuildTimers();
}
void UnitsPage::onSockets(core::SocketListPtr l) {
    sl_[int(l->scope)] = l;
    if (l->scope == scope()) rebuildSockets();
}

void UnitsPage::rebuildTimers() {
    const auto& l = tl_[int(scope())];
    if (!l) return;
    if (!l->error.empty()) {
        banner_->setText(qs(l->error));
        banner_->show();
        timers_->model->setRows({});
        timerTotal_->setValue("–");
        return;
    }
    banner_->hide();
    const double t = now();
    int scheduled = 0;
    const core::TimerUnit* next = nullptr;
    std::vector<TableModel::Row> rows;
    for (const auto& u : l->timers) {
        if (u.nextEpoch > 0) {
            ++scheduled;
            if (!next || u.nextEpoch < next->nextEpoch) next = &u;
        }
        TableModel::Row r;
        r.key = qint64(qHash(qs(u.name)));
        QString sched;
        for (const auto& s : u.schedule) sched += (sched.isEmpty() ? "" : " · ") + qs(s);
        r.cells = {qs(u.name), qs(u.activates), sched.isEmpty() ? QString("—") : sched, when(u.nextEpoch), u.nextEpoch > 0 ? span(u.nextEpoch - t) : QString("—"), when(u.lastEpoch),
                   u.lastEpoch > 0 ? span(t - u.lastEpoch) : QString("—"), qs(u.activeState), u.fileState.empty() ? QString("—") : qs(u.fileState)};
        r.sort = {qs(u.name).toLower(), {}, {}, u.nextEpoch > 0 ? u.nextEpoch : 9e18, u.nextEpoch > 0 ? u.nextEpoch : 9e18, u.lastEpoch, -u.lastEpoch, {}, {}};
        r.tooltip = qs(u.description) + (u.result.empty() || u.result == "success" ? "" : "\nLast result: " + qs(u.result));
        if (u.result == "failed" || u.result == "exit-code") r.tint = alpha(Theme::palette().bad, 50);
        else if (u.nextEpoch > 0 && u.nextEpoch - t < 3600) r.tint = alpha(Theme::palette().good, 22);
        rows.push_back(std::move(r));
    }
    timers_->model->setRows(std::move(rows));
    timers_->info->setText(QString("%1 shown · sampled in %2 ms").arg(timers_->proxy->rowCount()).arg(l->costMs, 0, 'f', 0));
    timerTotal_->setValue(QString::number(l->timers.size()));
    timerActive_->setValue(QString::number(scheduled));
    timerActive_->setSubtitle("have a next run time");
    timerNext_->setValue(next ? "in " + span(next->nextEpoch - t) : QString("–"));
    timerNext_->setSubtitle(next ? qs(next->name) : QString("nothing scheduled"));
}

void UnitsPage::rebuildSockets() {
    const auto& l = sl_[int(scope())];
    if (!l) return;
    if (!l->error.empty()) {
        banner_->setText(qs(l->error));
        banner_->show();
        sockets_->model->setRows({});
        sockTotal_->setValue("–");
        return;
    }
    int listening = 0;
    std::vector<TableModel::Row> rows;
    for (const auto& u : l->sockets) {
        listening += u.subState == "listening" || u.subState == "running";
        TableModel::Row r;
        r.key = qint64(qHash(qs(u.name)));
        QString listen, trig;
        for (const auto& s : u.listen) listen += (listen.isEmpty() ? "" : " · ") + qs(s);
        for (const auto& s : u.triggers) trig += (trig.isEmpty() ? "" : ", ") + qs(s);
        r.cells = {qs(u.name), listen.isEmpty() ? QString("—") : listen, trig.isEmpty() ? QString("—") : trig, qs(u.subState), u.accept ? "yes" : "no",
                   u.connections >= 0 ? QString::number(u.connections) : QString("—"), u.accepted >= 0 ? QString::number(u.accepted) : QString("—"), u.fileState.empty() ? QString("—") : qs(u.fileState)};
        r.sort = {qs(u.name).toLower(), {}, {}, {}, {}, qlonglong(u.connections), qlonglong(u.accepted), {}};
        r.tooltip = qs(u.description);
        if (u.activeState == "failed") r.tint = alpha(Theme::palette().bad, 50);
        else if (u.subState == "listening" || u.subState == "running") r.tint = alpha(Theme::palette().good, 14);
        rows.push_back(std::move(r));
    }
    sockets_->model->setRows(std::move(rows));
    sockets_->info->setText(QString("%1 shown · sampled in %2 ms").arg(sockets_->proxy->rowCount()).arg(l->costMs, 0, 'f', 0));
    sockTotal_->setValue(QString::number(l->sockets.size()));
    sockListening_->setValue(QString::number(listening));
    sockListening_->setSubtitle("waiting for connections");
}

}  // namespace psm::ui
