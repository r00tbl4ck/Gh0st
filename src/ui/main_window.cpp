#include "ui/main_window.hpp"

#include <QApplication>
#include <chrono>
#include <QLinearGradient>
#include <QPainter>
#include <QPainterPath>
#include <QPixmap>
#include <cmath>
#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QSettings>
#include <QStackedWidget>
#include <QStatusBar>
#include <QVBoxLayout>

#include "ui/connections_page.hpp"
#include "ui/dashboard_page.hpp"
#include "ui/disk_monitor.hpp"
#include "ui/disk_page.hpp"
#include "ui/dns_page.hpp"
#include "ui/intel_monitors.hpp"
#include "ui/memory_monitor.hpp"
#include "ui/memory_page.hpp"
#include "ui/packet_monitor.hpp"
#include "ui/packet_page.hpp"
#include "ui/security_page.hpp"
#include "ui/services_page.hpp"
#include "ui/timeline_page.hpp"
#include "ui/details_page.hpp"
#include "ui/net_util.hpp"
#include "ui/network_monitor.hpp"
#include "ui/network_page.hpp"
#include "ui/ports_page.hpp"
#include "ui/processes_page.hpp"
#include "ui/settings_page.hpp"
#include "ui/system_monitor.hpp"
#include "ui/backdrop.hpp"
#include "ui/icons.hpp"
#include "ui/theme.hpp"

namespace psm::ui {

MainWindow::MainWindow() {
    setWindowTitle("Gh0st");
    resize(1280, 800);

    auto* central = new QWidget;
    auto* h = new QHBoxLayout(central);
    h->setContentsMargins(0, 0, 0, 0);
    h->setSpacing(0);

    auto* side = new BackdropSide;
    side->setObjectName("sidebar");
    side->setAttribute(Qt::WA_StyledBackground, true);
    side->setFixedWidth(210);
    auto* sl = new QVBoxLayout(side);
    sl->setContentsMargins(0, 0, 0, 8);
    sl->setSpacing(0);
    auto* brandBox = new QWidget;
    auto* bl = new QHBoxLayout(brandBox);
    bl->setContentsMargins(18, 20, 14, 14);
    bl->setSpacing(10);
    brandMark_ = new QLabel;
    brandMark_->setFixedSize(34, 34);
    auto* brandText = new QVBoxLayout;
    brandText->setSpacing(0);
    auto* brand = new QLabel("GH0ST");
    brand->setObjectName("brand");
    auto* brandSub = new QLabel("// system monitor");
    brandSub->setObjectName("brandSub");
    brandText->addWidget(brand);
    brandText->addWidget(brandSub);
    bl->addWidget(brandMark_);
    bl->addLayout(brandText, 1);
    sl->addWidget(brandBox);
    nav_ = new QListWidget;
    nav_->setObjectName("nav");
    nav_->setFocusPolicy(Qt::NoFocus);
    sl->addWidget(nav_, 1);
    h->addWidget(side);

    pages_ = new BackdropStack;
    h->addWidget(pages_, 1);
    setCentralWidget(central);

    auto* dash = new DashboardPage;
    auto* procs = new ProcessesPage;
    procs_ = procs;
    auto* details = new DetailsPage;
    details_ = details;
    names_ = std::make_unique<DnsNameCache>();
    auto* network = new NetworkPage;
    auto* conns = new ConnectionsPage(names_.get());
    conns_ = conns;
    auto* ports = new PortsPage;
    auto* dns = new DnsPage(names_.get());
    dns_ = dns;
    auto* packets = new PacketPage;
    packets_ = packets;
    auto* memory = new MemoryPage;
    memory_ = memory;
    auto* disk = new DiskPage;
    disk_ = disk;
    auto* services = new ServicesPage;
    services_ = services;
    auto* security = new SecurityPage;
    security_ = security;
    auto* timeline = new TimelinePage;
    timelinePage_ = timeline;
    timelineSockets_ = timeline->trackConnections();
    auto* settings = new SettingsPage;
    // Only pages that are fully implemented appear in the sidebar. The order here defines the page indices
    // used by --page: 0 Dashboard, 1 Processes, 2 Process Details, 3 Network, 4 Connections, 5 Ports, 6 DNS Monitor, 7 Packet Inspector, 8 Memory, 9 Disk, 10 Services, 11 Security, 12 Timeline, 13 Settings.
    struct Entry { const char* label; QWidget* page; };
    for (const Entry& e : {Entry{"Dashboard", dash}, Entry{"Processes", procs}, Entry{"Process Details", details}, Entry{"Network", network},
                           Entry{"Connections", conns}, Entry{"Ports", ports}, Entry{"DNS Monitor", dns}, Entry{"Packet Inspector", packets}, Entry{"Memory", memory}, Entry{"Disk", disk}, Entry{"Services", services}, Entry{"Security", security}, Entry{"Timeline", timeline}, Entry{"Settings", settings}}) {
        nav_->addItem(e.label);
        pages_->addWidget(e.page);
    }
    // Terminal-style page titles: "> Name_".
    for (QLabel* t : pages_->findChildren<QLabel*>("pageTitle")) t->setText("> " + t->text() + "_");
    nav_->setIconSize(QSize(20, 20));
    refreshIcons();
    connect(nav_, &QListWidget::currentRowChanged, pages_, &QStackedWidget::setCurrentIndex);
    nav_->setCurrentRow(0);

    status_ = new QLabel("Waiting for first sample…");
    statusBar()->addWidget(status_, 1);

    qRegisterMetaType<psm::core::SnapshotPtr>("psm::core::SnapshotPtr");
    monitor_ = new SystemMonitor;
    monitor_->moveToThread(&thread_);
    connect(&thread_, &QThread::finished, monitor_, &QObject::deleteLater);
    connect(monitor_, &SystemMonitor::snapshot, dash, &DashboardPage::onSnapshot);
    connect(monitor_, &SystemMonitor::snapshot, procs, &ProcessesPage::onSnapshot);
    connect(monitor_, &SystemMonitor::snapshot, this, &MainWindow::onSnapshot);
    connect(monitor_, &SystemMonitor::snapshot, details, &DetailsPage::onSnapshot);
    connect(monitor_, &SystemMonitor::inspection, details, &DetailsPage::onInspection);
    connect(details, &DetailsPage::liveRequest, monitor_, &SystemMonitor::setLiveInspect);
    connect(details, &DetailsPage::onceRequest, monitor_, &SystemMonitor::inspectOnce);
    auto inspect = [this, details](int pid) {
        details->setPid(pid);
        nav_->setCurrentRow(2);
    };
    connect(procs, &ProcessesPage::inspectRequested, this, inspect);
    connect(conns, &ConnectionsPage::inspectRequested, this, inspect);
    connect(ports, &PortsPage::inspectRequested, this, inspect);
    connect(dns, &DnsPage::inspectRequested, this, inspect);
    connect(disk, &DiskPage::inspectRequested, this, inspect);
    connect(procs, &ProcessesPage::memoryRequested, this, [this, memory](int pid) {
        memory->showProcess(pid);
        nav_->setCurrentRow(8);
    });
    connect(settings, &SettingsPage::intervalChanged, monitor_, &SystemMonitor::setIntervalMs);
    connect(settings, &SettingsPage::themeChanged, this,
            [this](bool dark) {
                Theme::apply(*qobject_cast<QApplication*>(QApplication::instance()), dark);
                refreshIcons();
            });
    thread_.start();
    const int interval = SettingsPage::savedIntervalMs();
    QMetaObject::invokeMethod(monitor_, [m = monitor_, interval] { m->start(interval); }, Qt::QueuedConnection);

    // Network sampling runs in a second worker: walking every process's fd table must not delay process sampling.
    netMonitor_ = new NetworkMonitor;
    netMonitor_->moveToThread(&netThread_);
    connect(&netThread_, &QThread::finished, netMonitor_, &QObject::deleteLater);
    connect(netMonitor_, &NetworkMonitor::snapshot, network, &NetworkPage::onSnapshot);
    connect(netMonitor_, &NetworkMonitor::snapshot, conns, &ConnectionsPage::onSnapshot);
    connect(netMonitor_, &NetworkMonitor::snapshot, ports, &PortsPage::onSnapshot);
    connect(netMonitor_, &NetworkMonitor::snapshot, dns, &DnsPage::onSnapshot);
    connect(netMonitor_, &NetworkMonitor::dnsEvents, dns, &DnsPage::onEvents);
    connect(netMonitor_, &NetworkMonitor::dnsState, dns, &DnsPage::onState);
    connect(netMonitor_, &NetworkMonitor::dnsConfigured, dns, &DnsPage::onConfig);
    connect(dns, &DnsPage::startRequested, netMonitor_, &NetworkMonitor::startDns);
    connect(dns, &DnsPage::stopRequested, netMonitor_, &NetworkMonitor::stopDns);
    connect(dns, &DnsPage::namesChanged, conns, &ConnectionsPage::refreshNames);
    connect(settings, &SettingsPage::intervalChanged, netMonitor_, &NetworkMonitor::setIntervalMs);
    // The socket table (and its per-process attribution) is only sampled while a page that shows it is visible.
    connect(nav_, &QListWidget::currentRowChanged, this, [this](int row) {
        pageSockets_ = row == 4 || row == 5 || row == 6;
        updateSocketWant();
        QMetaObject::invokeMethod(servicesMonitor_, [m = servicesMonitor_, on = row == 10] { m->setFast(on); }, Qt::QueuedConnection);
        if (row == 11 && !security_->everScanned()) security_->scanNow();
        if (row == 6) QMetaObject::invokeMethod(netMonitor_, &NetworkMonitor::refreshDnsConfig, Qt::QueuedConnection);
        QMetaObject::invokeMethod(memoryMonitor_, [m = memoryMonitor_, on = row == 8] { m->setWantSystem(on); }, Qt::QueuedConnection);
        QMetaObject::invokeMethod(diskMonitor_, [m = diskMonitor_, on = row == 9] { m->setWantDetails(on); }, Qt::QueuedConnection);
    });

    // Packet capture shares the network worker thread (both are pcap/proc work that must stay off the GUI thread).
    packetMonitor_ = new PacketMonitor;
    packetMonitor_->moveToThread(&netThread_);
    connect(&netThread_, &QThread::finished, packetMonitor_, &QObject::deleteLater);
    connect(packets, &PacketPage::startRequested, packetMonitor_, &PacketMonitor::start);
    connect(packets, &PacketPage::stopRequested, packetMonitor_, &PacketMonitor::stop);
    connect(packets, &PacketPage::openRequested, packetMonitor_, &PacketMonitor::loadFile);
    connect(packets, &PacketPage::saveRequested, packetMonitor_, &PacketMonitor::saveFile);
    connect(packetMonitor_, &PacketMonitor::packets, packets, &PacketPage::onPackets);
    connect(packetMonitor_, &PacketMonitor::state, packets, &PacketPage::onState);
    connect(packetMonitor_, &PacketMonitor::fileDone, packets, &PacketPage::onFileDone);

    memoryMonitor_ = new MemoryMonitor;
    memoryMonitor_->moveToThread(&thread_);
    connect(&thread_, &QThread::finished, memoryMonitor_, &QObject::deleteLater);
    connect(memory, &MemoryPage::processRequested, memoryMonitor_, &MemoryMonitor::inspectProcess);
    connect(memory, &MemoryPage::readRequested, memoryMonitor_, &MemoryMonitor::readBytes);
    connect(memoryMonitor_, &MemoryMonitor::systemMemory, memory, &MemoryPage::onSystem);
    connect(memoryMonitor_, &MemoryMonitor::processMemory, memory, &MemoryPage::onProcess);
    connect(memoryMonitor_, &MemoryMonitor::bytesRead, memory, &MemoryPage::onBytes);
    connect(monitor_, &SystemMonitor::snapshot, memory, &MemoryPage::onSnapshot);
    connect(settings, &SettingsPage::intervalChanged, memoryMonitor_, &MemoryMonitor::setIntervalMs);

    diskMonitor_ = new DiskMonitor;
    diskMonitor_->moveToThread(&diskThread_);   // own thread: a hung mount must not stall anything else
    connect(&diskThread_, &QThread::finished, diskMonitor_, &QObject::deleteLater);
    connect(diskMonitor_, &DiskMonitor::snapshot, disk, &DiskPage::onSnapshot);
    connect(settings, &SettingsPage::intervalChanged, diskMonitor_, &DiskMonitor::setIntervalMs);
    diskThread_.start();
    QMetaObject::invokeMethod(diskMonitor_, [m = diskMonitor_, interval] { m->start(interval); }, Qt::QueuedConnection);
    // systemd and the security scanner run subprocesses and wide /proc scans: their own worker thread.
    servicesMonitor_ = new ServicesMonitor;
    servicesMonitor_->moveToThread(&svcThread_);
    securityMonitor_ = new SecurityMonitor;
    securityMonitor_->moveToThread(&svcThread_);
    connect(&svcThread_, &QThread::finished, servicesMonitor_, &QObject::deleteLater);
    connect(&svcThread_, &QThread::finished, securityMonitor_, &QObject::deleteLater);
    connect(services, &ServicesPage::detailRequested, servicesMonitor_, &ServicesMonitor::requestDetail);
    connect(services, &ServicesPage::actionRequested, servicesMonitor_, &ServicesMonitor::runAction);
    connect(services, &ServicesPage::inspectRequested, this, inspect);
    connect(servicesMonitor_, &ServicesMonitor::serviceList, services, &ServicesPage::onList);
    connect(servicesMonitor_, &ServicesMonitor::serviceDetail, services, &ServicesPage::onDetail);
    connect(servicesMonitor_, &ServicesMonitor::actionDone, services, &ServicesPage::onActionDone);
    connect(security, &SecurityPage::scanRequested, securityMonitor_, &SecurityMonitor::scan);
    connect(securityMonitor_, &SecurityMonitor::report, security, &SecurityPage::onReport);
    connect(security, &SecurityPage::inspectRequested, this, inspect);
    connect(security, &SecurityPage::memoryRequested, this, [this, memory](int pid) {
        memory->showProcess(pid);
        nav_->setCurrentRow(8);
    });
    svcThread_.start();
    QMetaObject::invokeMethod(servicesMonitor_, [m = servicesMonitor_, interval] { m->start(interval); }, Qt::QueuedConnection);

    // Event timeline: diffs of the snapshots every monitor already produces.
    connect(monitor_, &SystemMonitor::snapshot, this, [this, timeline](psm::core::SnapshotPtr sn) {
        const double now = std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count();
        timeline->addEvents(timelineBuilder_.feed(*sn, now));
    });
    connect(netMonitor_, &NetworkMonitor::snapshot, this, [this, timeline](psm::core::NetSnapshotPtr sn) { timeline->addEvents(timelineBuilder_.feed(*sn)); });
    connect(servicesMonitor_, &ServicesMonitor::serviceList, this, [this, timeline](psm::core::ServiceListPtr l) { timeline->addEvents(timelineBuilder_.feed(*l)); });
    connect(timeline, &TimelinePage::inspectRequested, this, inspect);
    connect(timeline, &TimelinePage::trackConnectionsChanged, this, [this](bool on) {
        timelineSockets_ = on;
        if (on) timelineBuilder_.resetSockets();   // sockets were not sampled while off: start from a fresh baseline instead of a burst
        updateSocketWant();
    });

    netThread_.start();
    updateSocketWant();
    QMetaObject::invokeMethod(netMonitor_, [m = netMonitor_, interval] { m->start(interval); }, Qt::QueuedConnection);
    QMetaObject::invokeMethod(netMonitor_, &NetworkMonitor::refreshDnsConfig, Qt::QueuedConnection);

    QSettings s;
    if (s.contains("ui/geometry")) restoreGeometry(s.value("ui/geometry").toByteArray());
}

MainWindow::~MainWindow() {
    QSettings().setValue("ui/geometry", saveGeometry());
    thread_.quit();
    svcThread_.quit();
    diskThread_.quit();
    netThread_.quit();   // NetworkMonitor's destructor stops a running packet capture
    thread_.wait();
    svcThread_.wait();
    diskThread_.wait();
    netThread_.wait();
}

void MainWindow::refreshIcons() {
    static const char* names[] = {"dashboard", "processes", "details", "network", "connections", "ports", "dns", "packets", "memory", "disk", "services", "security", "timeline", "settings"};
    const Palette& pal = Theme::palette();
    for (int i = 0; i < nav_->count() && i < 14; ++i) nav_->item(i)->setIcon(navIcon(names[i], pal.muted, pal.accent));
    // Logo mark: a shuriken on a dark tile.
    QPixmap pm(68, 68);
    pm.setDevicePixelRatio(2);
    pm.fill(Qt::transparent);
    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing);
    p.setPen(QPen(pal.accent, 1.4));
    p.setBrush(Theme::isDark() ? QColor("#04110a") : QColor("#e3ede6"));
    p.drawRoundedRect(QRectF(0.7, 0.7, 32.6, 32.6), 7, 7);
    QPainterPath star;
    const QPointF c(17, 17);
    for (int i = 0; i < 8; ++i) {
        const double ang = M_PI / 4 * i - M_PI / 2;
        const double r = (i % 2 == 0) ? 12.5 : 4.2;
        const QPointF pt(c.x() + r * std::cos(ang), c.y() + r * std::sin(ang));
        if (i == 0) star.moveTo(pt);
        else star.lineTo(pt);
    }
    star.closeSubpath();
    p.setPen(Qt::NoPen);
    p.setBrush(pal.accent);
    p.drawPath(star);
    p.setBrush(Theme::isDark() ? QColor("#04110a") : QColor("#e3ede6"));
    p.drawEllipse(c, 2.2, 2.2);
    p.end();
    brandMark_->setPixmap(pm);
}

void MainWindow::showPage(int i) { nav_->setCurrentRow(i); }
int MainWindow::pageCount() const { return pages_->count(); }
void MainWindow::inspectPid(int pid, int tab) {
    details_->setPid(pid);
    details_->setTab(tab);
    nav_->setCurrentRow(2);
}
void MainWindow::setProcessTree(bool on) { procs_->setTreeView(on); }
void MainWindow::setConnectionsProtocol(int index) { conns_->setProtocolFilter(index); }
void MainWindow::setDnsTab(int index) { dns_->showTab(index); }
void MainWindow::updateSocketWant() {
    const bool want = pageSockets_ || timelineSockets_;
    QMetaObject::invokeMethod(netMonitor_, [m = netMonitor_, want] { m->setWantSockets(want); }, Qt::QueuedConnection);
}
void MainWindow::selectService(const QString& name) { services_->selectUnit(name); }
void MainWindow::scanSecurity() { security_->scanNow(); }
void MainWindow::startPacketCapture() { packets_->startCapture(); }
void MainWindow::openPcap(const QString& path) {
    QMetaObject::invokeMethod(packetMonitor_, [m = packetMonitor_, path] { m->loadFile(path); }, Qt::QueuedConnection);
}
void MainWindow::showMemoryProcess(int pid, int tab) {
    if (pid > 0) memory_->showProcess(pid);
    memory_->showTab(tab);
}
void MainWindow::setDiskTab(int index) { disk_->showTab(index); }
void MainWindow::startDnsCapture() { QMetaObject::invokeMethod(netMonitor_, &NetworkMonitor::startDns, Qt::QueuedConnection); }

void MainWindow::onSnapshot(core::SnapshotPtr s) {
    status_->setText(QString("%1 processes · %2 threads · last scan %3 ms · interval %4 s")
                         .arg(s->processCount).arg(s->threadCount)
                         .arg(s->sampleCostMs, 0, 'f', 1)
                         .arg(SettingsPage::savedIntervalMs() / 1000.0, 0, 'g', 2));
}

}  // namespace psm::ui
