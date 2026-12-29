#pragma once
#include <QObject>
#include <QString>
#include <QTimer>
#include <memory>

#include "core/dns.hpp"
#include "core/net.hpp"

namespace psm::ui {

// Lives in its own worker thread (separate from SystemMonitor, because attributing sockets to processes
// walks every /proc/<pid>/fd). Interfaces are sampled continuously (cheap, feeds the history graphs);
// the socket table only while a page that shows it is visible. DNS capture runs only on request.
class NetworkMonitor : public QObject {
    Q_OBJECT
public:
    explicit NetworkMonitor(QObject* parent = nullptr);
    ~NetworkMonitor() override;

public slots:
    void start(int intervalMs);
    void setIntervalMs(int ms);
    void setWantSockets(bool on);
    void sampleNow();
    void startDns();
    void stopDns();
    void refreshDnsConfig();

signals:
    void snapshot(psm::core::NetSnapshotPtr s);
    void dnsEvents(psm::core::DnsEventsPtr events);
    void dnsConfigured(psm::core::DnsConfigPtr cfg);
    // running / human-readable status or error / counters
    void dnsState(bool running, const QString& message, quint64 packets, quint64 decoded, quint64 undecodable, quint64 dropped);

private:
    void pollDns();
    void emitDnsState(const QString& message);

    std::unique_ptr<core::INetworkSampler> sampler_;
    std::unique_ptr<core::IDnsCapture> capture_;
    QTimer* timer_;
    QTimer* dnsTimer_;
    bool wantSockets_ = false;
    int dnsTick_ = 0;
};

}  // namespace psm::ui
