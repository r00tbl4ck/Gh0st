#pragma once
#include <QObject>
#include <QString>
#include <QTimer>
#include <memory>

#include "core/packet.hpp"

namespace psm::ui {

// Worker-thread wrapper around the packet capture: polls the capture, loads and saves pcap files.
class PacketMonitor : public QObject {
    Q_OBJECT
public:
    explicit PacketMonitor(QObject* parent = nullptr);
    ~PacketMonitor() override;

public slots:
    void start(const QString& iface, const QString& filter, bool promiscuous);
    void stop();
    void loadFile(const QString& path);
    void saveFile(const QString& path, psm::core::PacketBatchPtr packets);

signals:
    void packets(psm::core::PacketBatchPtr batch);
    // running, message (error or note, may be empty), packets captured, dropped by kernel
    void state(bool running, const QString& message, quint64 captured, quint64 dropped);
    void fileDone(bool ok, bool wasLoad, const QString& message);

private:
    void poll();

    std::unique_ptr<core::IPacketCapture> cap_;
    QTimer* timer_;
    int tick_ = 0;
};

}  // namespace psm::ui
