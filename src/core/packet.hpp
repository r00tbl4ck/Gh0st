#pragma once
// Packet records, protocol dissection and the capture interface (Phase 4).
// Dissection is platform-neutral: it works on raw bytes plus a pcap link type.
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace psm::core {

// pcap link-layer header types handled by the dissector (values are the standard DLT numbers).
enum LinkType : int { LinkEthernet = 1, LinkRaw = 12, LinkLinuxSll = 113, LinkIpv4 = 228, LinkIpv6 = 229, LinkLinuxSll2 = 276 };

struct PacketRecord {
    uint64_t no = 0;              // 1-based capture sequence number
    double time = 0;              // seconds since epoch
    uint32_t wireLen = 0;         // length on the wire
    int linkType = LinkEthernet;
    std::string ifname;           // "" if the link type does not say
    std::vector<uint8_t> data;    // captured bytes (may be shorter than wireLen)
    // Summary columns, filled by summarize():
    std::string src, dst;         // addresses (IP, or MAC for non-IP frames)
    uint16_t srcPort = 0, dstPort = 0;
    std::string protocol;         // highest recognised layer: "TCP", "DNS", "TLS", "ARP", ...
    std::string info;             // one-line description
};

// Fills src/dst/ports/protocol/info. Never fails: unrecognised frames get protocol "Ethernet"/"Unknown" and a hex hint.
void summarize(PacketRecord& p);

struct DissectNode {
    std::string text;
    size_t offset = 0, length = 0;    // byte range in PacketRecord::data this node describes (length 0 = none)
    std::vector<DissectNode> children;
};
// Protocol tree for the details pane: Frame, link layer, network, transport, application.
DissectNode dissect(const PacketRecord& p);

// "00000000  de ad be ef ...  |....|" – 16 bytes per line.
std::string hexDump(const uint8_t* d, size_t n);

using PacketBatchPtr = std::shared_ptr<const std::vector<PacketRecord>>;

struct CaptureDevice {
    std::string name;
    std::string description;
    bool up = false, loopback = false;
};

struct PacketCaptureStats {
    uint64_t captured = 0;        // packets delivered to Gh0st
    uint64_t droppedByKernel = 0;
    uint64_t droppedByLimit = 0;  // not stored because the buffer limit was reached (set by the UI layer)
};

class IPacketCapture {
public:
    virtual ~IPacketCapture() = default;
    virtual std::vector<CaptureDevice> devices(std::string& error) = 0;
    // Checks a BPF expression without starting a capture ("" error = valid).
    virtual bool validateFilter(const std::string& filter, std::string& error) = 0;
    virtual bool start(const std::string& iface, const std::string& filter, bool promiscuous, int snaplen, std::string& error) = 0;
    virtual void stop() = 0;
    virtual bool running() const = 0;
    virtual std::vector<PacketRecord> poll(size_t maxPackets) = 0;   // non-blocking, summarized
    virtual PacketCaptureStats stats() const = 0;
    // pcap file I/O (no privileges needed).
    virtual bool save(const std::string& path, const std::vector<PacketRecord>& packets, std::string& error) = 0;
    virtual bool load(const std::string& path, std::vector<PacketRecord>& out, std::string& error, size_t maxPackets) = 0;
};
std::unique_ptr<IPacketCapture> createPacketCapture();

}  // namespace psm::core
