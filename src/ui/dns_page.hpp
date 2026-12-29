#pragma once
#include <QWidget>
#include <deque>

#include "core/dns.hpp"
#include "core/net.hpp"

class QGridLayout;
class QLabel;
class QPushButton;
class QTabWidget;

namespace psm::ui {

class InspectTable;
class DnsNameCache;

// DNS activity: a live query log (needs packet-capture permission) plus the resolver configuration and
// the sockets currently talking to DNS ports (needs none).
class DnsPage : public QWidget {
    Q_OBJECT
public:
    DnsPage(DnsNameCache* names, QWidget* parent = nullptr);
    void showTab(int i);

public slots:
    void onEvents(psm::core::DnsEventsPtr events);
    void onState(bool running, const QString& message, quint64 packets, quint64 decoded, quint64 undecodable, quint64 dropped);
    void onConfig(psm::core::DnsConfigPtr cfg);
    void onSnapshot(psm::core::NetSnapshotPtr s);

signals:
    void startRequested();
    void stopRequested();
    void inspectRequested(int pid);
    void namesChanged();

private:
    void rebuildLog();
    void rebuildSockets();
    void showConfig();

    DnsNameCache* names_;
    core::DnsTransactionTable table_;
    QPushButton *toggle_, *clear_;
    QLabel *status_, *banner_;
    QTabWidget* tabs_;
    InspectTable *log_, *sockets_;
    QGridLayout* grid_;
    QLabel* explain_;
    core::DnsConfigPtr cfg_;
    core::NetSnapshotPtr snap_;
    bool running_ = false;
    bool dirty_ = false;
    quint64 packets_ = 0, decoded_ = 0, undecodable_ = 0, dropped_ = 0;
};

}  // namespace psm::ui
