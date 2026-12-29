#pragma once
#include <pcap/pcap.h>

#include <chrono>
#include <string>
#include <unordered_map>
#include <vector>

#include "core/dns.hpp"
#include "platform/linux/net_owner.hpp"

namespace psm::platform {

// Captures DNS (port 53), mDNS (5353) and LLMNR (5355) traffic with libpcap and decodes it.
// DNS-over-TLS / DNS-over-HTTPS are encrypted and therefore not visible here.
class LinuxDnsCapture : public core::IDnsCapture {
public:
    explicit LinuxDnsCapture(std::string procRoot = "/proc") : owners_(std::move(procRoot)) {}
    ~LinuxDnsCapture() override { stop(); }
    bool start(const std::string& iface, std::string& error) override;
    void stop() override;
    bool running() const override { return handle_ != nullptr; }
    std::vector<core::DnsEvent> poll() override;
    core::DnsCaptureStats stats() const override;

    // Exposed for tests: decodes one captured frame of the given link type.
    // Returns false if the frame is not decodable DNS (counted in stats).
    bool handleFrame(int linktype, const uint8_t* data, size_t caplen, double ts);

private:
    static void onPacket(u_char* user, const pcap_pkthdr* h, const u_char* bytes);
    void attribute(core::DnsEvent& ev, bool toClient);

    pcap_t* handle_ = nullptr;
    int linktype_ = 0;
    SocketOwners owners_;
    std::vector<core::DnsEvent> pending_;
    mutable core::DnsCaptureStats stats_;
    struct Cached { int pid = 0; std::string comm; std::chrono::steady_clock::time_point at; };
    std::unordered_map<std::string, Cached> cache_;
};

}  // namespace psm::platform
