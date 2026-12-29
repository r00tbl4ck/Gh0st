#pragma once
// DNS wire-format parsing, query/response pairing and the capture interface.
// Everything here is platform-neutral; only the capture source is a backend.
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace psm::core {

struct DnsQuestion {
    std::string name;
    std::string type;       // "A", "AAAA", ... or "TYPE65280"
};

struct DnsRecord {
    std::string name;
    std::string type;
    uint32_t ttl = 0;
    std::string data;       // human readable rdata ("93.184.216.34", "target.example.", "10 mail.example.", ...)
};

struct DnsMessage {
    uint16_t id = 0;
    bool response = false;
    uint8_t opcode = 0;
    bool authoritative = false, truncated = false, recursionDesired = false, recursionAvailable = false;
    std::string rcode;      // "NOERROR", "NXDOMAIN", ...
    std::vector<DnsQuestion> questions;
    std::vector<DnsRecord> answers;
    uint16_t authorityCount = 0, additionalCount = 0;
    bool partial = false;   // the answer section could not be fully decoded (truncated or malformed)
};

// Parses one DNS message (UDP payload, or a TCP message without its 2-byte length prefix).
// nullopt when even the header and question section are not valid.
std::optional<DnsMessage> parseDnsMessage(const uint8_t* data, size_t len);

const char* dnsTypeName(uint16_t type, std::string& scratch);
const char* dnsRcodeName(unsigned rcode, std::string& scratch);

// One captured DNS packet.
struct DnsEvent {
    double time = 0;                    // seconds since epoch (capture timestamp)
    std::string transport;              // "UDP" | "TCP"
    std::string service;                // "DNS" | "mDNS" | "LLMNR"
    std::string srcAddr, dstAddr;
    uint16_t srcPort = 0, dstPort = 0;
    std::string ifname;                 // "" when the capture source does not tell
    DnsMessage msg;
    int pid = 0;                        // owner of the sending socket, for queries; 0 = unknown
    std::string process;
};

// A query and (if seen) its response, paired by transport, DNS id and the two endpoints.
struct DnsTransaction {
    uint64_t seq = 0;                   // stable, increasing
    bool haveQuery = false, haveResponse = false;
    double queryTime = 0, responseTime = 0;
    double latencyMs = -1;              // response - query capture timestamps; -1 if unpaired
    std::string transport, service;
    std::string client, server;
    uint16_t clientPort = 0, serverPort = 0;
    uint16_t dnsId = 0;
    std::string ifname;
    std::string qname, qtype;
    std::string rcode;                  // "" until a response is seen
    std::vector<DnsRecord> answers;
    bool truncated = false;
    int retries = 0;                    // identical queries repeated before a response arrived
    int pid = 0;
    std::string process;
    double time() const { return haveQuery ? queryTime : responseTime; }
};

class DnsTransactionTable {
public:
    explicit DnsTransactionTable(size_t maxRows = 5000) : max_(maxRows) {}
    // Folds an event into the table and returns the transaction it created or updated.
    const DnsTransaction& apply(const DnsEvent& e);
    const std::deque<DnsTransaction>& rows() const { return rows_; }
    uint64_t evicted() const { return firstSeq_; }
    void clear();

private:
    DnsTransaction* findPending(const std::string& key);
    size_t max_;
    std::deque<DnsTransaction> rows_;
    uint64_t firstSeq_ = 0;     // seq of rows_.front()
    uint64_t nextSeq_ = 0;
    std::unordered_map<std::string, uint64_t> latest_;   // pairing key -> seq of newest transaction
};

using DnsEventsPtr = std::shared_ptr<const std::vector<DnsEvent>>;

struct DnsCaptureStats {
    uint64_t packetsSeen = 0;     // packets delivered by the capture filter
    uint64_t dnsDecoded = 0;
    uint64_t undecodable = 0;     // matched the port filter but were not valid DNS (e.g. DNS-over-TLS, fragments)
    uint64_t droppedByKernel = 0;
};

class IDnsCapture {
public:
    virtual ~IDnsCapture() = default;
    // Starts capturing on `iface` ("any" = all interfaces). On failure returns false and fills `error`
    // with the reason and, for permission problems, how to grant the capability.
    virtual bool start(const std::string& iface, std::string& error) = 0;
    virtual void stop() = 0;
    virtual bool running() const = 0;
    // Collects packets that arrived since the last call (non-blocking).
    virtual std::vector<DnsEvent> poll() = 0;
    virtual DnsCaptureStats stats() const = 0;
};
std::unique_ptr<IDnsCapture> createDnsCapture();

}  // namespace psm::core
