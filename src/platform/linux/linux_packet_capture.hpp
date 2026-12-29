#pragma once
#include <pcap/pcap.h>

#include <string>

#include "core/packet.hpp"

namespace psm::platform {

class LinuxPacketCapture : public core::IPacketCapture {
public:
    ~LinuxPacketCapture() override { stop(); }
    std::vector<core::CaptureDevice> devices(std::string& error) override;
    bool validateFilter(const std::string& filter, std::string& error) override;
    bool start(const std::string& iface, const std::string& filter, bool promiscuous, int snaplen, std::string& error) override;
    void stop() override;
    bool running() const override { return handle_ != nullptr; }
    std::vector<core::PacketRecord> poll(size_t maxPackets) override;
    core::PacketCaptureStats stats() const override;
    bool save(const std::string& path, const std::vector<core::PacketRecord>& packets, std::string& error) override;
    bool load(const std::string& path, std::vector<core::PacketRecord>& out, std::string& error, size_t maxPackets) override;

private:
    struct Batch {
        LinuxPacketCapture* self;
        std::vector<core::PacketRecord>* out;
    };
    static void onPacket(u_char* user, const pcap_pkthdr* h, const u_char* bytes);
    bool accept(core::PacketRecord& r, const u_char* bytes, uint32_t caplen);

    pcap_t* handle_ = nullptr;
    int linktype_ = 0;
    std::string iface_;
    uint64_t counter_ = 0;
    mutable core::PacketCaptureStats stats_;
};

}  // namespace psm::platform
