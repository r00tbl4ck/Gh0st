#pragma once
#include "core/timeline.hpp"
#include <QMainWindow>
#include <QThread>
#include <memory>

#include "core/types.hpp"

class QListWidget;
class QStackedWidget;
class QLabel;

namespace psm::ui {

class SystemMonitor;
class NetworkMonitor;
class PacketMonitor;
class MemoryMonitor;
class DiskMonitor;
class ServicesMonitor;
class SecurityMonitor;
class ExecMonitor;
class DnsNameCache;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    MainWindow();
    ~MainWindow() override;
    void showPage(int index);
    int pageCount() const;
    void inspectPid(int pid, int tab);   // used by the --inspect command-line option
    void setProcessTree(bool on);
    void setConnectionsProtocol(int index);
    void setDnsTab(int index);
    void selectService(const QString& name);
    void scanSecurity();
    void enableExecTrace();
    bool exportCurrentTo(const QString& path, bool rawCsv, QString* error);
    void startPacketCapture();
    void openPcap(const QString& path);
    void showMemoryProcess(int pid, int tab);
    void setDiskTab(int index);
    void startDnsCapture();   // same as pressing "Start capture" on the DNS page

private:
    void setupMenus();
    void exportCurrentView();
    void exportSecurityReport();
    void refreshIcons();
    void onSnapshot(psm::core::SnapshotPtr s);

    QListWidget* nav_;
    QLabel* brandMark_ = nullptr;
    QStackedWidget* pages_;
    QLabel* status_;
    class DetailsPage* details_ = nullptr;
    class ProcessesPage* procs_ = nullptr;
    class ConnectionsPage* conns_ = nullptr;
    class DnsPage* dns_ = nullptr;
    class PacketPage* packets_ = nullptr;
    class MemoryPage* memory_ = nullptr;
    class DiskPage* disk_ = nullptr;
    class ServicesPage* services_ = nullptr;
    class SecurityPage* security_ = nullptr;
    class TimelinePage* timelinePage_ = nullptr;
    QThread thread_, netThread_, diskThread_, svcThread_, execThread_;
    SystemMonitor* monitor_;
    NetworkMonitor* netMonitor_;
    PacketMonitor* packetMonitor_;
    MemoryMonitor* memoryMonitor_;
    DiskMonitor* diskMonitor_;
    ServicesMonitor* servicesMonitor_;
    SecurityMonitor* securityMonitor_;
    ExecMonitor* execMonitor_;
    core::TimelineBuilder timelineBuilder_;
    bool pageSockets_ = false, timelineSockets_ = true;
    void updateSocketWant();
    std::unique_ptr<DnsNameCache> names_;
};

}  // namespace psm::ui
