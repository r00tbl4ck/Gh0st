#include "ui/packet_monitor.hpp"

#include <QMetaType>

namespace psm::ui {

namespace {
constexpr size_t kLoadLimit = 200000;
}

PacketMonitor::PacketMonitor(QObject* parent) : QObject(parent), cap_(core::createPacketCapture()), timer_(new QTimer(this)) {
    qRegisterMetaType<psm::core::PacketBatchPtr>("psm::core::PacketBatchPtr");
    timer_->setInterval(40);
    connect(timer_, &QTimer::timeout, this, &PacketMonitor::poll);
}

PacketMonitor::~PacketMonitor() {
    if (cap_) cap_->stop();
}

void PacketMonitor::start(const QString& iface, const QString& filter, bool promiscuous) {
    if (cap_->running()) return;
    std::string err;
    if (!cap_->start(iface.toStdString(), filter.trimmed().toStdString(), promiscuous, 65535, err)) {
        emit state(false, QString::fromStdString(err), 0, 0);
        return;
    }
    tick_ = 0;
    timer_->start();
    emit state(true, QString("Capturing on %1%2.").arg(iface, promiscuous ? " (promiscuous mode)" : ""), 0, 0);
}

void PacketMonitor::stop() {
    timer_->stop();
    auto rest = cap_->poll(100000);
    if (!rest.empty()) emit packets(std::make_shared<const std::vector<core::PacketRecord>>(std::move(rest)));
    const auto st = cap_->stats();
    cap_->stop();
    emit state(false, "Capture stopped.", st.captured, cap_->stats().droppedByKernel);
}

void PacketMonitor::poll() {
    auto p = cap_->poll(2000);
    if (!p.empty()) emit packets(std::make_shared<const std::vector<core::PacketRecord>>(std::move(p)));
    if (++tick_ % 12 == 0) {   // about twice a second
        const auto st = cap_->stats();
        emit state(true, {}, st.captured, st.droppedByKernel);
    }
}

void PacketMonitor::loadFile(const QString& path) {
    std::vector<core::PacketRecord> pk;
    std::string err;
    if (!cap_->load(path.toStdString(), pk, err, kLoadLimit)) {
        emit fileDone(false, true, QString::fromStdString(err));
        return;
    }
    const size_t n = pk.size();
    emit packets(std::make_shared<const std::vector<core::PacketRecord>>(std::move(pk)));
    emit fileDone(true, true, QString("Loaded %1 packets from %2%3").arg(n).arg(path, n >= kLoadLimit ? QString(" (stopped at the %1 packet limit)").arg(kLoadLimit) : QString()));
}

void PacketMonitor::saveFile(const QString& path, core::PacketBatchPtr packets) {
    std::string err;
    if (!cap_->save(path.toStdString(), *packets, err)) emit fileDone(false, false, QString::fromStdString(err));
    else emit fileDone(true, false, QString("Saved %1 packets to %2").arg(packets->size()).arg(path));
}

}  // namespace psm::ui
