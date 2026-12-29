#include "ui/network_monitor.hpp"

#include <QMetaType>

namespace psm::ui {

NetworkMonitor::NetworkMonitor(QObject* parent)
    : QObject(parent), sampler_(core::createNetworkSampler()), capture_(core::createDnsCapture()), timer_(new QTimer(this)), dnsTimer_(new QTimer(this)) {
    qRegisterMetaType<psm::core::NetSnapshotPtr>("psm::core::NetSnapshotPtr");
    qRegisterMetaType<psm::core::DnsEventsPtr>("psm::core::DnsEventsPtr");
    qRegisterMetaType<psm::core::DnsConfigPtr>("psm::core::DnsConfigPtr");
    timer_->setTimerType(Qt::CoarseTimer);
    connect(timer_, &QTimer::timeout, this, &NetworkMonitor::sampleNow);
    dnsTimer_->setInterval(100);
    connect(dnsTimer_, &QTimer::timeout, this, &NetworkMonitor::pollDns);
}

NetworkMonitor::~NetworkMonitor() {
    if (capture_) capture_->stop();
}

void NetworkMonitor::start(int intervalMs) {
    sampleNow();   // baseline for the rate calculation
    timer_->start(intervalMs);
}

void NetworkMonitor::setIntervalMs(int ms) { timer_->start(ms); }

void NetworkMonitor::setWantSockets(bool on) {
    const bool was = wantSockets_;
    wantSockets_ = on;
    if (on && !was) sampleNow();   // show data immediately instead of after the next tick
}

void NetworkMonitor::sampleNow() {
    unsigned parts = core::NetIfaces;
    if (wantSockets_) parts |= core::NetSockets;
    emit snapshot(sampler_->sample(parts));
}

void NetworkMonitor::refreshDnsConfig() { emit dnsConfigured(std::make_shared<core::DnsConfig>(sampler_->dnsConfig())); }

void NetworkMonitor::startDns() {
    std::string err;
    if (capture_->running()) return;
    if (!capture_->start("any", err)) {
        emitDnsState(QString::fromStdString(err));
        return;
    }
    dnsTick_ = 0;
    dnsTimer_->start();
    emitDnsState("Capturing DNS (port 53), mDNS (5353) and LLMNR (5355) on all interfaces.");
}

void NetworkMonitor::stopDns() {
    dnsTimer_->stop();
    // Collect what was still queued, then stop.
    auto rest = capture_->poll();
    if (!rest.empty()) emit dnsEvents(std::make_shared<const std::vector<core::DnsEvent>>(std::move(rest)));
    capture_->stop();
    emitDnsState("Capture stopped.");
}

void NetworkMonitor::pollDns() {
    auto ev = capture_->poll();
    if (!ev.empty()) emit dnsEvents(std::make_shared<const std::vector<core::DnsEvent>>(std::move(ev)));
    if (++dnsTick_ % 10 == 0) emitDnsState({});   // counters about once a second
}

void NetworkMonitor::emitDnsState(const QString& message) {
    const auto st = capture_->stats();
    emit dnsState(capture_->running(), message, st.packetsSeen, st.dnsDecoded, st.undecodable, st.droppedByKernel);
}

}  // namespace psm::ui
