#include "platform/linux/linux_packet_capture.hpp"

#include <net/if.h>
#include <unistd.h>

#include <cstring>

namespace psm::platform {

namespace {
bool supportedLink(int dlt) {
    return dlt == core::LinkEthernet || dlt == core::LinkRaw || dlt == core::LinkLinuxSll || dlt == core::LinkLinuxSll2 || dlt == core::LinkIpv4 || dlt == core::LinkIpv6;
}
std::string selfExe() {
    char buf[4096];
    const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof buf - 1);
    return n > 0 ? std::string(buf, size_t(n)) : std::string("<path to gh0st>");
}
uint16_t be16(const u_char* p) { return uint16_t((p[0] << 8) | p[1]); }
uint32_t be32(const u_char* p) { return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3]; }
}  // namespace

std::vector<core::CaptureDevice> LinuxPacketCapture::devices(std::string& error) {
    std::vector<core::CaptureDevice> out;
    pcap_if_t* all = nullptr;
    char err[PCAP_ERRBUF_SIZE] = {0};
    if (pcap_findalldevs(&all, err) != 0) {
        error = err;
        return out;
    }
    for (pcap_if_t* d = all; d; d = d->next) {
        core::CaptureDevice c;
        c.name = d->name;
        if (d->description) c.description = d->description;
        c.up = d->flags & PCAP_IF_UP;
        c.loopback = d->flags & PCAP_IF_LOOPBACK;
        out.push_back(std::move(c));
    }
    pcap_freealldevs(all);
    return out;
}

bool LinuxPacketCapture::validateFilter(const std::string& filter, std::string& error) {
    error.clear();
    if (filter.empty()) return true;
    pcap_t* dead = pcap_open_dead(DLT_EN10MB, 65535);
    bpf_program prog{};
    const int rc = pcap_compile(dead, &prog, filter.c_str(), 1, PCAP_NETMASK_UNKNOWN);
    if (rc != 0) error = pcap_geterr(dead);
    else pcap_freecode(&prog);
    pcap_close(dead);
    return rc == 0;
}

bool LinuxPacketCapture::start(const std::string& iface, const std::string& filter, bool promisc, int snaplen, std::string& error) {
    if (handle_) return true;
    if (!validateFilter(filter, error)) {
        error = "Invalid capture filter: " + error;
        return false;
    }
    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    pcap_t* h = pcap_create(iface.c_str(), errbuf);
    if (!h) {
        error = errbuf;
        return false;
    }
    pcap_set_snaplen(h, snaplen > 0 ? snaplen : 65535);
    pcap_set_promisc(h, promisc ? 1 : 0);
    pcap_set_timeout(h, 50);
    pcap_set_immediate_mode(h, 1);
    pcap_set_buffer_size(h, 16 << 20);
    const int rc = pcap_activate(h);
    if (rc < 0) {
        error = pcap_statustostr(rc);
        if (const char* g = pcap_geterr(h); g && *g) error += std::string(": ") + g;
        if (rc == PCAP_ERROR_PERM_DENIED)
            error += "\nCapturing packets needs CAP_NET_RAW. Run Gh0st as root, or grant just that capability:\n  sudo setcap cap_net_raw+ep " + selfExe();
        pcap_close(h);
        return false;
    }
    // On the pseudo-device "any", ask for cooked-capture v2: it carries the interface index, so packets can be labelled.
    if (pcap_datalink(h) == core::LinkLinuxSll) pcap_set_datalink(h, core::LinkLinuxSll2);
    const int dlt = pcap_datalink(h);
    if (!supportedLink(dlt)) {
        const char* nm = pcap_datalink_val_to_name(dlt);
        error = std::string("The link type of '") + iface + "' (" + (nm ? nm : "unknown") + ") cannot be decoded by Gh0st yet.";
        pcap_close(h);
        return false;
    }
    if (!filter.empty()) {
        bpf_program prog{};
        if (pcap_compile(h, &prog, filter.c_str(), 1, PCAP_NETMASK_UNKNOWN) != 0 || pcap_setfilter(h, &prog) != 0) {
            error = std::string("Cannot install filter: ") + pcap_geterr(h);
            pcap_freecode(&prog);
            pcap_close(h);
            return false;
        }
        pcap_freecode(&prog);
    }
    pcap_setnonblock(h, 1, errbuf);
    handle_ = h;
    linktype_ = dlt;
    iface_ = iface;
    counter_ = 0;
    stats_ = {};
    return true;
}

void LinuxPacketCapture::stop() {
    if (!handle_) return;
    struct pcap_stat ps{};
    if (pcap_stats(handle_, &ps) == 0) stats_.droppedByKernel = ps.ps_drop;
    pcap_close(handle_);
    handle_ = nullptr;
}

core::PacketCaptureStats LinuxPacketCapture::stats() const {
    core::PacketCaptureStats s = stats_;
    if (handle_) {
        struct pcap_stat ps{};
        if (pcap_stats(handle_, &ps) == 0) s.droppedByKernel = ps.ps_drop;
    }
    return s;
}

bool LinuxPacketCapture::accept(core::PacketRecord& r, const u_char* b, uint32_t caplen) {
    r.linkType = linktype_;
    if (linktype_ == core::LinkLinuxSll && caplen >= 16) {
        if (be16(b + 2) == 772 && be16(b) == 4) return false;   // loopback frames arrive twice: keep the received copy
    } else if (linktype_ == core::LinkLinuxSll2 && caplen >= 20) {
        if (be16(b + 8) == 772 && b[10] == 4) return false;
        char nm[IF_NAMESIZE];
        if (if_indextoname(be32(b + 4), nm)) r.ifname = nm;
    } else if (iface_ != "any") {
        r.ifname = iface_;
    }
    r.data.assign(b, b + caplen);
    return true;
}

void LinuxPacketCapture::onPacket(u_char* user, const pcap_pkthdr* h, const u_char* bytes) {
    auto* batch = reinterpret_cast<Batch*>(user);
    core::PacketRecord r;
    r.time = double(h->ts.tv_sec) + double(h->ts.tv_usec) / 1e6;
    r.wireLen = h->len;
    if (!batch->self->accept(r, bytes, h->caplen)) return;
    r.no = ++batch->self->counter_;
    ++batch->self->stats_.captured;
    core::summarize(r);
    batch->out->push_back(std::move(r));
}

std::vector<core::PacketRecord> LinuxPacketCapture::poll(size_t maxPackets) {
    std::vector<core::PacketRecord> out;
    if (!handle_) return out;
    Batch b{this, &out};
    pcap_dispatch(handle_, int(maxPackets), &LinuxPacketCapture::onPacket, reinterpret_cast<u_char*>(&b));
    return out;
}

bool LinuxPacketCapture::save(const std::string& path, const std::vector<core::PacketRecord>& packets, std::string& error) {
    if (packets.empty()) {
        error = "There are no packets to save.";
        return false;
    }
    const int lt = packets.front().linkType;
    for (const auto& p : packets)
        if (p.linkType != lt) {
            error = "Packets with different link types cannot be saved in one file.";
            return false;
        }
    pcap_t* dead = pcap_open_dead(lt, 262144);
    pcap_dumper_t* d = pcap_dump_open(dead, path.c_str());
    if (!d) {
        error = std::string("Cannot write file: ") + pcap_geterr(dead);
        pcap_close(dead);
        return false;
    }
    for (const auto& p : packets) {
        pcap_pkthdr h{};
        h.ts.tv_sec = time_t(p.time);
        h.ts.tv_usec = suseconds_t((p.time - double(h.ts.tv_sec)) * 1e6);
        h.caplen = uint32_t(p.data.size());
        h.len = p.wireLen ? p.wireLen : h.caplen;
        pcap_dump(reinterpret_cast<u_char*>(d), &h, p.data.data());
    }
    const bool ok = pcap_dump_flush(d) == 0;
    pcap_dump_close(d);
    pcap_close(dead);
    if (!ok) error = "Writing the file failed (disk full?).";
    return ok;
}

bool LinuxPacketCapture::load(const std::string& path, std::vector<core::PacketRecord>& out, std::string& error, size_t maxPackets) {
    char err[PCAP_ERRBUF_SIZE] = {0};
    pcap_t* h = pcap_open_offline(path.c_str(), err);
    if (!h) {
        error = err;
        return false;
    }
    const int dlt = pcap_datalink(h);
    if (!supportedLink(dlt)) {
        const char* nm = pcap_datalink_val_to_name(dlt);
        error = std::string("Unsupported link type in file: ") + (nm ? nm : "unknown");
        pcap_close(h);
        return false;
    }
    pcap_pkthdr* hdr;
    const u_char* data;
    uint64_t n = 0;
    int rc;
    while (out.size() < maxPackets && (rc = pcap_next_ex(h, &hdr, &data)) == 1) {
        core::PacketRecord r;
        r.no = ++n;
        r.time = double(hdr->ts.tv_sec) + double(hdr->ts.tv_usec) / 1e6;
        r.wireLen = hdr->len;
        r.linkType = dlt;
        r.data.assign(data, data + hdr->caplen);
        core::summarize(r);
        out.push_back(std::move(r));
    }
    if (rc == PCAP_ERROR) error = std::string("Read error: ") + pcap_geterr(h);
    pcap_close(h);
    return rc != PCAP_ERROR;
}

}  // namespace psm::platform

namespace psm::core {
std::unique_ptr<IPacketCapture> createPacketCapture() { return std::make_unique<platform::LinuxPacketCapture>(); }
}  // namespace psm::core
