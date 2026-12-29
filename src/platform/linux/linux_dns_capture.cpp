#include "platform/linux/linux_dns_capture.hpp"

#include <net/if.h>
#include <unistd.h>

#include <cstring>

#include "core/ip.hpp"

namespace psm::platform {

namespace {

uint16_t be16(const uint8_t* p) { return uint16_t((p[0] << 8) | p[1]); }
uint32_t be32(const uint8_t* p) { return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3]; }

constexpr int kDltEn10mb = 1, kDltRaw = 12, kDltLinuxSll = 113, kDltIpv4 = 228, kDltIpv6 = 229, kDltLinuxSll2 = 276;
constexpr uint16_t kArphrdLoopback = 772;
constexpr uint8_t kPktOutgoing = 4;

std::string selfExe() {
    char buf[4096];
    const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof buf - 1);
    return n > 0 ? std::string(buf, size_t(n)) : std::string("<path to gh0st>");
}

const char* serviceFor(uint16_t a, uint16_t b) {
    if (a == 53 || b == 53) return "DNS";
    if (a == 5353 || b == 5353) return "mDNS";
    if (a == 5355 || b == 5355) return "LLMNR";
    return nullptr;
}

}  // namespace

bool LinuxDnsCapture::start(const std::string& iface, std::string& error) {
    if (handle_) return true;
    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    pcap_t* h = pcap_create(iface.c_str(), errbuf);
    if (!h) {
        error = errbuf;
        return false;
    }
    pcap_set_snaplen(h, 65535);
    pcap_set_promisc(h, 0);            // only traffic to/from this host; never promiscuous
    pcap_set_timeout(h, 50);
    pcap_set_immediate_mode(h, 1);
    pcap_set_buffer_size(h, 4 << 20);
    const int rc = pcap_activate(h);
    if (rc < 0) {
        error = std::string(pcap_statustostr(rc));
        if (const char* g = pcap_geterr(h); g && *g) error += std::string(": ") + g;
        if (rc == PCAP_ERROR_PERM_DENIED)
            error += "\nCapturing packets needs CAP_NET_RAW. Run Gh0st as root, or grant just that capability:\n  sudo setcap cap_net_raw+ep " + selfExe();
        pcap_close(h);
        return false;
    }
    const int dlt = pcap_datalink(h);
    if (dlt != kDltEn10mb && dlt != kDltRaw && dlt != kDltLinuxSll && dlt != kDltLinuxSll2 && dlt != kDltIpv4 && dlt != kDltIpv6) {
        error = std::string("unsupported link type on '") + iface + "': " + (pcap_datalink_val_to_name(dlt) ? pcap_datalink_val_to_name(dlt) : "unknown");
        pcap_close(h);
        return false;
    }
    bpf_program prog{};
    if (pcap_compile(h, &prog, "(udp or tcp) and (port 53 or port 5353 or port 5355)", 1, PCAP_NETMASK_UNKNOWN) != 0 ||
        pcap_setfilter(h, &prog) != 0) {
        error = std::string("cannot install capture filter: ") + pcap_geterr(h);
        pcap_freecode(&prog);
        pcap_close(h);
        return false;
    }
    pcap_freecode(&prog);
    pcap_setnonblock(h, 1, errbuf);
    handle_ = h;
    linktype_ = dlt;
    stats_ = {};
    pending_.clear();
    cache_.clear();
    return true;
}

void LinuxDnsCapture::stop() {
    if (!handle_) return;
    struct pcap_stat ps{};
    if (pcap_stats(handle_, &ps) == 0) stats_.droppedByKernel = ps.ps_drop;
    pcap_close(handle_);
    handle_ = nullptr;
}

void LinuxDnsCapture::onPacket(u_char* user, const pcap_pkthdr* h, const u_char* bytes) {
    auto* self = reinterpret_cast<LinuxDnsCapture*>(user);
    ++self->stats_.packetsSeen;
    self->handleFrame(self->linktype_, bytes, h->caplen, double(h->ts.tv_sec) + double(h->ts.tv_usec) / 1e6);
}

std::vector<core::DnsEvent> LinuxDnsCapture::poll() {
    if (handle_) pcap_dispatch(handle_, 256, &LinuxDnsCapture::onPacket, reinterpret_cast<u_char*>(this));
    std::vector<core::DnsEvent> out;
    out.swap(pending_);
    return out;
}

core::DnsCaptureStats LinuxDnsCapture::stats() const {
    core::DnsCaptureStats s = stats_;
    if (handle_) {
        struct pcap_stat ps{};
        if (pcap_stats(handle_, &ps) == 0) s.droppedByKernel = ps.ps_drop;
    }
    return s;
}

bool LinuxDnsCapture::handleFrame(int lt, const uint8_t* d, size_t len, double ts) {
    size_t off = 0;
    int ifindex = 0;
    if (lt == kDltEn10mb) {
        if (len < 14) return false;
        uint16_t et = be16(d + 12);
        off = 14;
        for (int i = 0; i < 2 && (et == 0x8100 || et == 0x88a8); ++i) {   // VLAN tags
            if (len < off + 4) return false;
            et = be16(d + off + 2);
            off += 4;
        }
        if (et != 0x0800 && et != 0x86dd) return false;
    } else if (lt == kDltLinuxSll) {
        if (len < 16) return false;
        const uint16_t pkttype = be16(d), hatype = be16(d + 2);
        if (hatype == kArphrdLoopback && pkttype == kPktOutgoing) return false;   // loopback frames are delivered twice; keep the received copy
        const uint16_t proto = be16(d + 14);
        if (proto != 0x0800 && proto != 0x86dd) return false;
        off = 16;
    } else if (lt == kDltLinuxSll2) {
        if (len < 20) return false;
        const uint16_t proto = be16(d);
        ifindex = int(be32(d + 4));
        const uint16_t hatype = be16(d + 8);
        const uint8_t pkttype = d[10];
        if (hatype == kArphrdLoopback && pkttype == kPktOutgoing) return false;
        if (proto != 0x0800 && proto != 0x86dd) return false;
        off = 20;
    }   // raw IP link types start at the IP header

    auto ip = core::decodeIp(d + off, len - off);
    if (!ip || (ip->protocol != 17 && ip->protocol != 6)) {
        ++stats_.undecodable;
        return false;
    }
    const char* service = serviceFor(ip->srcPort, ip->dstPort);
    if (!service) return false;
    if (ip->fragment) {
        ++stats_.undecodable;
        return false;
    }
    const uint8_t* msg = ip->payload;
    size_t mlen = ip->payloadLen;
    if (ip->protocol == 6) {
        if (mlen == 0) return false;   // SYN / ACK / FIN without data
        if (mlen < 2 || size_t(be16(msg)) + 2 != mlen) {   // DNS over TCP spanning several segments is not reassembled
            ++stats_.undecodable;
            return false;
        }
        msg += 2;
        mlen -= 2;
    }
    auto parsed = core::parseDnsMessage(msg, mlen);
    if (!parsed) {
        ++stats_.undecodable;
        return false;
    }
    core::DnsEvent ev;
    ev.time = ts;
    ev.transport = ip->protocol == 17 ? "UDP" : "TCP";
    ev.service = service;
    ev.srcAddr = ip->src;
    ev.dstAddr = ip->dst;
    ev.srcPort = ip->srcPort;
    ev.dstPort = ip->dstPort;
    if (ifindex > 0) {
        char nm[IF_NAMESIZE];
        if (if_indextoname(unsigned(ifindex), nm)) ev.ifname = nm;
    }
    ev.msg = std::move(*parsed);
    attribute(ev, ev.msg.response);
    ++stats_.dnsDecoded;
    pending_.push_back(std::move(ev));
    return true;
}

// Finds the local process behind the client end of the exchange: the sender of a query, or the receiver of a response.
void LinuxDnsCapture::attribute(core::DnsEvent& ev, bool toClient) {
    if (ev.service == "mDNS" || ev.service == "LLMNR") {
        if (toClient) return;   // multicast answers do not target one socket
    }
    const std::string& addr = toClient ? ev.dstAddr : ev.srcAddr;
    const uint16_t port = toClient ? ev.dstPort : ev.srcPort;
    const core::SockProto proto = ev.transport == "UDP" ? core::SockProto::Udp : core::SockProto::Tcp;
    const std::string key = ev.transport + "|" + addr + ":" + std::to_string(port);
    const auto now = std::chrono::steady_clock::now();
    if (auto it = cache_.find(key); it != cache_.end()) {
        const auto age = now - it->second.at;
        // Found owners stay valid for a few seconds; failed lookups are retried soon (the socket may not exist yet).
        if (age < (it->second.pid ? std::chrono::seconds(5) : std::chrono::milliseconds(500))) {
            ev.pid = it->second.pid;
            ev.process = it->second.comm;
            return;
        }
    }
    Cached c;
    c.at = now;
    if (auto sk = owners_.findLocalSocket(proto, addr, port)) {
        if (auto o = owners_.find(sk->inode)) {
            c.pid = o->pid;
            c.comm = o->comm;
        }
    }
    if (cache_.size() > 512) cache_.clear();
    cache_[key] = c;
    ev.pid = c.pid;
    ev.process = c.comm;
}

}  // namespace psm::platform

namespace psm::core {
std::unique_ptr<IDnsCapture> createDnsCapture() { return std::make_unique<platform::LinuxDnsCapture>(); }
}  // namespace psm::core
