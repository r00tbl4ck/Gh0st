#include "ui/dashboard_page.hpp"

#include <QGridLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QScrollArea>
#include <QVBoxLayout>
#include <cmath>

#include "core/format.hpp"
#include "ui/graph_widget.hpp"
#include "ui/stat_card.hpp"
#include "ui/theme.hpp"

namespace psm::ui {

namespace {
QString pct(double v) { return QString::number(v, 'f', 1) + " %"; }
QString kb(uint64_t v) { return QString::fromStdString(core::formatBytes(v * 1024)); }
}  // namespace

DashboardPage::DashboardPage(QWidget* parent) : QWidget(parent) {
    auto* outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    auto* scroll = new QScrollArea;
    scroll->setWidgetResizable(true);
    outer->addWidget(scroll);
    auto* body = new QWidget;
    body->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);   // never force a horizontal scrollbar
    scroll->setWidget(body);
    auto* root = new QVBoxLayout(body);
    root->setContentsMargins(24, 20, 24, 20);
    root->setSpacing(14);

    auto* title = new QLabel("Dashboard");
    title->setObjectName("pageTitle");
    root->addWidget(title);

    auto* cards = new QHBoxLayout;
    cards->setSpacing(12);
    cards->addWidget(uptime_ = new StatCard("Uptime"));
    cards->addWidget(load_ = new StatCard("Load average"));
    cards->addWidget(procs_ = new StatCard("Processes"));
    cards->addWidget(threads_ = new StatCard("Threads"));
    cards->addWidget(fds_ = new StatCard("Open file handles"));
    uptime_->setAccent(Theme::palette().good);
    load_->setAccent(Theme::palette().warn);
    procs_->setAccent(Theme::palette().cpu);
    threads_->setAccent(Theme::palette().mem);
    fds_->setAccent(Theme::palette().accent);
    root->addLayout(cards);

    const Palette& pal = Theme::palette();

    cpu_ = new GraphWidget;
    cpu_->setTitle("CPU utilization (all cores)");
    cpu_->addSeries("CPU", pal.cpu);
    cpu_->setFixedRange(0, 100);
    cpu_->setCapacity(120);
    cpu_->setFormatter(pct);
    cpu_->setMinimumHeight(190);
    root->addWidget(cpu_, 2);

    auto* coresTitle = new QLabel("Per-core utilization");
    coresTitle->setObjectName("muted");
    root->addWidget(coresTitle);
    coresHost_ = new QWidget;
    coresGrid_ = new QGridLayout(coresHost_);
    coresGrid_->setContentsMargins(0, 0, 0, 0);
    coresGrid_->setSpacing(8);
    root->addWidget(coresHost_);

    mem_ = new GraphWidget;
    mem_->setTitle("Memory");
    mem_->addSeries("RAM", pal.mem);
    mem_->addSeries("Swap", pal.swap);
    mem_->setFixedRange(0, 100);
    mem_->setCapacity(120);
    mem_->setFormatter(pct);
    mem_->setMinimumHeight(170);
    root->addWidget(mem_, 2);

    memDetail_ = new QLabel;
    memDetail_->setObjectName("muted");
    memDetail_->setWordWrap(true);
    memDetail_->setTextInteractionFlags(Qt::TextSelectableByMouse);
    root->addWidget(memDetail_);
    root->addStretch(1);
}

void DashboardPage::ensureCoreTiles(size_t n) {
    const Palette& pal = Theme::palette();
    const int cols = n <= 4 ? int(n) : (n <= 8 ? 4 : (n <= 12 ? 6 : 8));
    while (coreTiles_.size() < n) {
        auto* g = new GraphWidget;
        g->setCompact(true);
        g->setTitle(QString("CPU %1").arg(coreTiles_.size()));
        g->addSeries("util", pal.cpu);
        g->setFixedRange(0, 100);
        g->setCapacity(60);
        g->setFormatter([](double v) { return QString::number(v, 'f', 0) + "%"; });
        size_t i = coreTiles_.size();
        coresGrid_->addWidget(g, int(i) / cols, int(i) % cols);
        coreTiles_.push_back(g);
    }
}

void DashboardPage::onSnapshot(core::SnapshotPtr sp) {
    const auto& s = *sp;
    if (s.first) return;  // CPU values need two samples
    cpu_->push(0, s.cpuTotal);
    ensureCoreTiles(s.cpuCores.size());
    for (size_t i = 0; i < s.cpuCores.size(); ++i) coreTiles_[i]->push(0, s.cpuCores[i]);

    double ramPct = s.mem.totalKb ? 100.0 * double(s.mem.usedKb()) / double(s.mem.totalKb) : 0;
    double swapPct = s.mem.swapTotalKb ? 100.0 * double(s.mem.swapUsedKb()) / double(s.mem.swapTotalKb) : 0;
    mem_->push(0, ramPct);
    mem_->push(1, swapPct);
    memDetail_->setText(
        QString("RAM  used %1 of %2  ·  available %3  ·  cached %4  ·  buffers %5  ·  shared %6      "
                "Swap  used %7 of %8")
            .arg(kb(s.mem.usedKb()), kb(s.mem.totalKb), kb(s.mem.availableKb), kb(s.mem.cachedKb),
                 kb(s.mem.buffersKb), kb(s.mem.shmemKb), kb(s.mem.swapUsedKb()), kb(s.mem.swapTotalKb)));

    uptime_->setValue(QString::fromStdString(core::formatDuration(s.uptimeSeconds)));
    uptime_->setSubtitle("since boot");
    load_->setValue(QString("%1  %2  %3").arg(s.load.one, 0, 'f', 2).arg(s.load.five, 0, 'f', 2).arg(s.load.fifteen, 0, 'f', 2));
    load_->setSubtitle(QString("1 / 5 / 15 min  ·  %1 runnable").arg(s.load.runnable));
    procs_->setValue(QString::number(s.processCount));
    procs_->setSubtitle(QString("scan took %1 ms").arg(s.sampleCostMs, 0, 'f', 1));
    threads_->setValue(QString::number(s.threadCount));
    threads_->setSubtitle("across all processes");
    fds_->setValue(QString::number(s.fdAllocated));
    fds_->setSubtitle(s.fdMax > (1ull << 40) ? QString("no fixed system limit") : QString("system limit %1").arg(s.fdMax));
}

}  // namespace psm::ui
