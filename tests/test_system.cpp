// Phase 4 tests: packet dissection, pcap files and live capture; memory maps/accounting/byte reader; disk statistics.
// Parsers run on fixtures; everything else runs against this machine's real kernel state.
#include <arpa/inet.h>
#include <fcntl.h>
#include <net/if.h>
#include <sched.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <thread>

#include "core/packet.hpp"
#include "platform/linux/linux_disk.hpp"
#include "platform/linux/linux_memory.hpp"
#include "platform/linux/linux_packet_capture.hpp"
#include "platform/linux/procfs.hpp"
#include "platform/linux/sys_parse.hpp"

using namespace psm;
using Bytes = std::vector<uint8_t>;

static int g_failed = 0, g_checks = 0, g_skipped = 0;
#define CHECK(cond)                                                              \
    do {                                                                         \
        ++g_checks;                                                              \
        if (!(cond)) {                                                           \
            ++g_failed;                                                          \
            std::fprintf(stderr, "FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); \
        }                                                                        \
    } while (0)

static void put16(Bytes& b, unsigned v) { b.push_back(uint8_t(v >> 8)); b.push_back(uint8_t(v)); }
static void put32(Bytes& b, uint32_t v) { put16(b, v >> 16); put16(b, v & 0xffff); }
static void putAddr(Bytes& b, const char* a) { uint8_t x[4]; inet_pton(AF_INET, a, x); b.insert(b.end(), x, x + 4); }
static Bytes eth(unsigned type, const Bytes& payload) {
    Bytes b = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    put16(b, type);
    b.insert(b.end(), payload.begin(), payload.end());
    return b;
}
static Bytes ipv4(uint8_t proto, const char* s, const char* d, const Bytes& l4) {
    Bytes b = {0x45, 0, uint8_t((20 + l4.size()) >> 8), uint8_t(20 + l4.size())};
    put16(b, 0x4321); put16(b, 0x4000);
    b.push_back(64); b.push_back(proto); put16(b, 0);
    putAddr(b, s); putAddr(b, d);
    b.insert(b.end(), l4.begin(), l4.end());
    return b;
}
static Bytes udp(unsigned sp, unsigned dp, const Bytes& pl) {
    Bytes b;
    put16(b, sp); put16(b, dp); put16(b, unsigned(8 + pl.size())); put16(b, 0);
    b.insert(b.end(), pl.begin(), pl.end());
    return b;
}
static Bytes tcp(unsigned sp, unsigned dp, uint32_t seq, uint32_t ack, uint8_t flags, const Bytes& opts, const Bytes& pl) {
    Bytes b;
    put16(b, sp); put16(b, dp); put32(b, seq); put32(b, ack);
    b.push_back(uint8_t(((20 + opts.size()) / 4) << 4)); b.push_back(flags); put16(b, 64240); put16(b, 0); put16(b, 0);
    b.insert(b.end(), opts.begin(), opts.end());
    b.insert(b.end(), pl.begin(), pl.end());
    return b;
}
static core::PacketRecord rec(const Bytes& frame, int lt = core::LinkEthernet, double t = 1000.5) {
    core::PacketRecord r;
    r.no = 1; r.time = t; r.wireLen = uint32_t(frame.size()); r.linkType = lt; r.data = frame;
    core::summarize(r);
    return r;
}
static const core::DissectNode* findNode(const core::DissectNode& n, const std::string& needle) {
    if (n.text.find(needle) != std::string::npos) return &n;
    for (auto& c : n.children)
        if (auto* f = findNode(c, needle)) return f;
    return nullptr;
}
static bool rangesValid(const core::DissectNode& n, size_t total) {
    if (n.length && (n.offset > total || n.offset + n.length > total)) return false;
    for (auto& c : n.children)
        if (!rangesValid(c, total)) return false;
    return true;
}

static Bytes clientHello(const std::string& host) {
    Bytes ext;
    put16(ext, 0); put16(ext, unsigned(host.size() + 5)); put16(ext, unsigned(host.size() + 3)); ext.push_back(0); put16(ext, unsigned(host.size()));
    ext.insert(ext.end(), host.begin(), host.end());
    Bytes hs;
    put16(hs, 0x0303);
    hs.insert(hs.end(), 32, 0xaa);
    hs.push_back(0);                  // session id
    put16(hs, 2); put16(hs, 0x1301);  // cipher suites
    hs.push_back(1); hs.push_back(0); // compression
    put16(hs, unsigned(ext.size()));
    hs.insert(hs.end(), ext.begin(), ext.end());
    Bytes rec = {0x16, 0x03, 0x01};
    put16(rec, unsigned(hs.size() + 4));
    rec.push_back(1);
    rec.push_back(0); put16(rec, unsigned(hs.size()));
    rec.insert(rec.end(), hs.begin(), hs.end());
    return rec;
}

static void testDissection() {
    // TCP SYN with MSS, SACK-permitted, timestamps, window scale
    Bytes opts = {2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7};
    Bytes syn = eth(0x0800, ipv4(6, "10.1.1.2", "93.184.216.34", tcp(51000, 443, 1000, 0, 0x02, opts, {})));
    auto r = rec(syn);
    CHECK(r.protocol == "TCP" && r.src == "10.1.1.2" && r.dst == "93.184.216.34" && r.srcPort == 51000 && r.dstPort == 443);
    CHECK(r.info.find("[SYN]") != std::string::npos && r.info.find("Seq=1000") != std::string::npos && r.info.find("Win=64240") != std::string::npos);
    auto tree = core::dissect(r);
    CHECK(rangesValid(tree, syn.size()));
    const auto* mss = findNode(tree, "Maximum segment size: 1460");
    CHECK(mss && mss->length == 4 && syn[mss->offset] == 2);
    CHECK(findNode(tree, "Window scale: 7") && findNode(tree, "SACK permitted") && findNode(tree, "Timestamps: val 1"));
    CHECK(findNode(tree, "Flags: SYN") && findNode(tree, "Internet Protocol Version 4, Src: 10.1.1.2") && findNode(tree, "Ethernet II"));

    // TLS ClientHello exposes the SNI
    Bytes tls = eth(0x0800, ipv4(6, "10.1.1.2", "93.184.216.34", tcp(51000, 443, 1001, 1, 0x18, {}, clientHello("www.example.org"))));
    auto rt = rec(tls);
    CHECK(rt.protocol == "TLS" && rt.info.find("SNI www.example.org") != std::string::npos && rt.info.find("TLS 1.0 Client Hello") != std::string::npos);
    CHECK(findNode(core::dissect(rt), "Server Name Indication: www.example.org"));

    // plain HTTP
    const std::string req = "GET /index.html HTTP/1.1\r\nHost: example.org\r\n\r\n";
    auto rh = rec(eth(0x0800, ipv4(6, "10.1.1.2", "10.1.1.9", tcp(40000, 80, 1, 1, 0x18, {}, Bytes(req.begin(), req.end())))));
    CHECK(rh.protocol == "HTTP" && rh.info == "GET /index.html HTTP/1.1");

    // ARP
    Bytes arp;
    put16(arp, 1); put16(arp, 0x0800); arp.push_back(6); arp.push_back(4); put16(arp, 1);
    arp.insert(arp.end(), {0x02, 0x11, 0x22, 0x33, 0x44, 0x55}); putAddr(arp, "10.1.1.2");
    arp.insert(arp.end(), 6, 0); putAddr(arp, "10.1.1.1");
    auto ra = rec(eth(0x0806, arp));
    CHECK(ra.protocol == "ARP" && ra.info == "Who has 10.1.1.1? Tell 10.1.1.2" && ra.src == "10.1.1.2");
    CHECK(findNode(core::dissect(ra), "Target IP: 10.1.1.1"));

    // ICMP echo request
    Bytes icmp = {8, 0, 0, 0, 0, 1, 0, 1};
    auto ri = rec(eth(0x0800, ipv4(1, "10.1.1.2", "10.1.1.1", icmp)));
    CHECK(ri.protocol == "ICMP" && ri.info.find("Echo request") != std::string::npos);

    // DNS query inside UDP
    Bytes dq;
    put16(dq, 0x1234); put16(dq, 0x0100); put16(dq, 1); put16(dq, 0); put16(dq, 0); put16(dq, 0);
    for (const char* l : {"example", "org"}) { dq.push_back(uint8_t(std::strlen(l))); dq.insert(dq.end(), l, l + std::strlen(l)); }
    dq.push_back(0); put16(dq, 1); put16(dq, 1);
    auto rd = rec(eth(0x0800, ipv4(17, "10.1.1.2", "10.1.1.1", udp(40000, 53, dq))));
    CHECK(rd.protocol == "DNS" && rd.info == "Query 0x1234 A example.org");
    auto dt = core::dissect(rd);
    CHECK(findNode(dt, "Domain Name System (query)") && findNode(dt, "example.org  type A") && findNode(dt, "User Datagram Protocol, Src Port: 40000"));

    // Linux cooked v2 and raw IP link types
    Bytes ipOnly = ipv4(17, "10.1.1.2", "10.1.1.1", udp(1234, 5678, Bytes{1, 2, 3}));
    auto rraw = rec(ipOnly, core::LinkRaw);
    CHECK(rraw.protocol == "UDP" && rraw.srcPort == 1234 && rraw.info == "1234 → 5678  Len=3");
    Bytes sll2;
    put16(sll2, 0x0800); put16(sll2, 0); put32(sll2, 2); put16(sll2, 1); sll2.push_back(0); sll2.push_back(6); sll2.insert(sll2.end(), 8, 0);
    sll2.insert(sll2.end(), ipOnly.begin(), ipOnly.end());
    auto r2 = rec(sll2, core::LinkLinuxSll2);
    CHECK(r2.protocol == "UDP" && r2.dstPort == 5678 && findNode(core::dissect(r2), "Linux cooked capture v2"));

    // Unknown ethertype, unsupported link type: described, never fatal
    auto ru = rec(eth(0x88cc, Bytes(20, 0)));
    CHECK(ru.protocol == "Ethernet" && ru.info.find("0x88cc") != std::string::npos);
    auto rl = rec(Bytes(40, 1), 999);
    CHECK(rl.protocol == "Unknown" && !rl.info.empty());

    // Robustness: every truncation and many mutations of every frame above summarize and dissect within bounds.
    unsigned seed = 7;
    auto rnd = [&] { seed = seed * 1103515245u + 12345u; return seed >> 16; };
    std::vector<Bytes> frames = {syn, tls, eth(0x0806, arp), eth(0x0800, ipv4(1, "1.1.1.1", "2.2.2.2", icmp)), sll2, ipOnly};
    for (size_t k = 0; k < frames.size(); ++k) {
        const int lt = k == 4 ? core::LinkLinuxSll2 : k == 5 ? core::LinkRaw : core::LinkEthernet;
        for (size_t n = 0; n <= frames[k].size(); ++n) {
            core::PacketRecord p;
            p.linkType = lt; p.wireLen = uint32_t(frames[k].size()); p.data.assign(frames[k].begin(), frames[k].begin() + long(n));
            core::summarize(p);
            if (!rangesValid(core::dissect(p), n)) { CHECK(false); }
        }
        for (int i = 0; i < 600; ++i) {
            Bytes m = frames[k];
            for (int j = 0, c = 1 + int(rnd() % 4); j < c; ++j) m[rnd() % m.size()] = uint8_t(rnd());
            core::PacketRecord p;
            p.linkType = lt; p.wireLen = uint32_t(m.size()); p.data = m;
            core::summarize(p);
            if (!rangesValid(core::dissect(p), m.size())) { CHECK(false); }
        }
    }
    CHECK(true);

    const uint8_t d[] = {'H', 'i', 0, 0xff, 'x'};
    CHECK(core::hexDump(d, 5) == "00000000  48 69 00 ff 78                                    |Hi..x|\n");
}

static void testPcapFiles() {
    platform::LinuxPacketCapture cap;
    std::string err;
    CHECK(cap.validateFilter("tcp port 80 and host 10.0.0.1", err) && err.empty());
    CHECK(cap.validateFilter("", err));
    CHECK(!cap.validateFilter("tcp port (", err) && !err.empty());
    auto devs = cap.devices(err);
    bool haveLo = false;
    for (auto& d : devs) haveLo |= d.name == "lo" && d.loopback;
    CHECK(haveLo);

    std::vector<core::PacketRecord> pk;
    for (int i = 0; i < 5; ++i) {
        Bytes f = eth(0x0800, ipv4(17, "10.0.0.1", "10.0.0.2", udp(1000 + unsigned(i), 2000, Bytes(size_t(10 + i), uint8_t(i)))));
        auto r = rec(f, core::LinkEthernet, 1700000000.25 + i * 0.5);
        r.no = uint64_t(i + 1);
        r.wireLen += 100;   // truncated capture: wire length larger than captured bytes
        pk.push_back(r);
    }
    char path[] = "/tmp/psm_test_XXXXXX.pcap";
    int fd = ::mkstemps(path, 5);
    ::close(fd);
    CHECK(cap.save(path, pk, err));
    std::vector<core::PacketRecord> back;
    CHECK(cap.load(path, back, err, 1000) && back.size() == 5);
    for (size_t i = 0; i < back.size() && i < 5; ++i) {
        CHECK(back[i].data == pk[i].data && back[i].wireLen == pk[i].wireLen && std::fabs(back[i].time - pk[i].time) < 1e-5);
        CHECK(back[i].protocol == "UDP" && back[i].srcPort == 1000 + i && back[i].no == i + 1);
    }
    std::vector<core::PacketRecord> two;
    CHECK(cap.load(path, two, err, 2) && two.size() == 2);   // limit respected
    // The file is a standard pcap: libpcap's magic number is at the start.
    FILE* f = std::fopen(path, "rb");
    uint32_t magic = 0;
    CHECK(f && std::fread(&magic, 4, 1, f) == 1 && (magic == 0xa1b2c3d4 || magic == 0xd4c3b2a1 || magic == 0xa1b23c4d || magic == 0x4d3cb2a1));
    if (f) std::fclose(f);
    ::unlink(path);

    CHECK(!cap.save("/nonexistent_dir/x.pcap", pk, err) && !err.empty());
    CHECK(!cap.save(path, {}, err));
    pk.back().linkType = core::LinkRaw;
    CHECK(!cap.save(path, pk, err));
    ::unlink(path);
    char junk[] = "/tmp/psm_junk_XXXXXX";
    fd = ::mkstemp(junk);
    CHECK(::write(fd, "this is not a pcap file at all", 30) == 30);
    ::close(fd);
    std::vector<core::PacketRecord> none;
    CHECK(!cap.load(junk, none, err, 10) && !err.empty());
    ::unlink(junk);
    CHECK(!cap.load("/nonexistent/file.pcap", none, err, 10));
}

static bool haveCapNetRaw() {
    auto st = platform::readFile("/proc/self/status");
    if (!st) return false;
    auto kv = platform::parseKeyValue(*st);
    auto it = kv.find("CapEff");
    return it != kv.end() && (std::strtoull(it->second.c_str(), nullptr, 16) >> 13 & 1);
}

static int captureInNamespace(int resultFd) {
    int failed = 0, checks = 0;
#define CCHECK(c)                                                                 \
    do {                                                                          \
        ++checks;                                                                 \
        if (!(c)) {                                                               \
            ++failed;                                                             \
            std::fprintf(stderr, "FAIL(ns) %s:%d  %s\n", __FILE__, __LINE__, #c); \
        }                                                                         \
    } while (0)
    const uid_t uid = getuid();
    const gid_t gid = getgid();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0) return 77;
    auto wf = [](const char* p, const std::string& s) {
        int fd = ::open(p, O_WRONLY);
        if (fd < 0) return false;
        bool ok = ::write(fd, s.data(), s.size()) == ssize_t(s.size());
        ::close(fd);
        return ok;
    };
    if (!wf("/proc/self/setgroups", "deny") || !wf("/proc/self/uid_map", "0 " + std::to_string(uid) + " 1") || !wf("/proc/self/gid_map", "0 " + std::to_string(gid) + " 1")) return 77;
    {
        int s = ::socket(AF_INET, SOCK_DGRAM, 0);
        ifreq ifr{};
        std::strncpy(ifr.ifr_name, "lo", IFNAMSIZ - 1);
        ifr.ifr_flags = IFF_UP;
        if (::ioctl(s, SIOCSIFFLAGS, &ifr) != 0) return 77;
        ::close(s);
    }
    platform::LinuxPacketCapture cap;
    std::string err;
    CCHECK(!cap.start("any", "tcp port (", true, 0, err) && err.find("Invalid capture filter") != std::string::npos);   // bad filter is rejected before capturing
    CCHECK(cap.start("any", "udp port 9999", false, 0, err));
    CCHECK(cap.running());

    int rx = ::socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(9999);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    CCHECK(::bind(rx, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0);
    int tx = ::socket(AF_INET, SOCK_DGRAM, 0);
    for (int i = 0; i < 3; ++i) {
        char msg[32];
        int n = std::snprintf(msg, sizeof msg, "payload-%d", i);
        ::sendto(tx, msg, size_t(n), 0, reinterpret_cast<sockaddr*>(&a), sizeof a);
    }
    int other = ::socket(AF_INET, SOCK_DGRAM, 0);   // traffic that the filter must exclude
    a.sin_port = htons(9998);
    ::sendto(other, "no", 2, 0, reinterpret_cast<sockaddr*>(&a), sizeof a);

    std::vector<core::PacketRecord> got;
    for (int i = 0; i < 40 && got.size() < 3; ++i) {
        auto p = cap.poll(100);
        got.insert(got.end(), std::make_move_iterator(p.begin()), std::make_move_iterator(p.end()));
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    {
        auto p = cap.poll(100);
        got.insert(got.end(), std::make_move_iterator(p.begin()), std::make_move_iterator(p.end()));
    }
    CCHECK(got.size() == 3);   // exactly the three datagrams: no loopback duplicates, nothing from port 9998
    for (size_t i = 0; i < got.size(); ++i) {
        const auto& p = got[i];
        CCHECK(p.no == i + 1 && p.protocol == "UDP" && p.dstPort == 9999 && p.src == "127.0.0.1" && p.ifname == "lo");
        const std::string want = "payload-" + std::to_string(i);
        CCHECK(p.data.size() >= want.size() && std::equal(want.begin(), want.end(), p.data.end() - long(want.size())));
    }
    CCHECK(cap.stats().captured == 3);
    cap.stop();
    CCHECK(!cap.running());

    // What was captured can be written and re-read.
    char path[] = "/tmp/psm_ns_XXXXXX.pcap";
    int fd = ::mkstemps(path, 5);
    ::close(fd);
    std::vector<core::PacketRecord> back;
    CCHECK(cap.save(path, got, err) && cap.load(path, back, err, 100) && back.size() == 3 && back[2].data == got[2].data);
    ::unlink(path);

    int out[2] = {checks, failed};
    ssize_t w = ::write(resultFd, out, sizeof out);
    (void)w;
    return failed ? 1 : 0;
#undef CCHECK
}

static void testLiveCapture() {
    if (!haveCapNetRaw()) {
        platform::LinuxPacketCapture cap;
        std::string err;
        CHECK(!cap.start("any", "", true, 0, err) && !cap.running());
        CHECK(err.find("CAP_NET_RAW") != std::string::npos && err.find("setcap") != std::string::npos);
    } else {
        std::printf("  (skipped permission-error check: this process may capture)\n");
        ++g_skipped;
    }
    int pfd[2];
    CHECK(::pipe(pfd) == 0);
    pid_t child = ::fork();
    if (child == 0) {
        ::close(pfd[0]);
        _exit(captureInNamespace(pfd[1]));
    }
    ::close(pfd[1]);
    int status = 0;
    ::waitpid(child, &status, 0);
    int res[2] = {0, 0};
    const ssize_t n = ::read(pfd[0], res, sizeof res);
    ::close(pfd[0]);
    const int code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    if (code == 77) {
        std::printf("  SKIPPED: unprivileged user/network namespaces are unavailable here, so live capture could not be exercised\n");
        ++g_skipped;
        return;
    }
    CHECK(n == ssize_t(sizeof res));
    g_checks += res[0];
    g_failed += res[1];
    std::printf("  (info) namespace child ran %d checks, %d failed\n", res[0], res[1]);
    CHECK(code == 0);
}

// ---- memory ---------------------------------------------------------------

static void testMemoryParsers() {
    const char* smaps =
        "55d0c0a00000-55d0c0a21000 r-xp 00001000 fd:01 1234567                    /usr/bin/foo bar\n"
        "Size:                132 kB\nRss:                 100 kB\nPss:                  60 kB\nShared_Clean:         80 kB\nShared_Dirty:          0 kB\n"
        "Private_Clean:        20 kB\nPrivate_Dirty:         0 kB\nAnonymous:             0 kB\nSwap:                  4 kB\nLocked:                0 kB\nVmFlags: rd ex mr mw me\n"
        "7ffc1a000000-7ffc1a021000 rw-p 00000000 00:00 0                          [stack]\n"
        "Size:                132 kB\nRss:                  12 kB\nPss:                  12 kB\nPrivate_Dirty:        12 kB\nAnonymous:            12 kB\n"
        "7f0000000000-7f0000001000 rwxp 00000000 00:00 0 \n"
        "Size:                  4 kB\nRss:                   4 kB\n"
        "7f0000100000-7f0000101000 r--p 00000000 08:01 99  /tmp/gone.so (deleted)\n"
        "Size: 4 kB\n"
        "7f0000200000-7f0000201000 rw-s 00000000 00:01 5  /memfd:shared (deleted)\n"
        "Size: 4 kB\n"
        "ffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0                  [vsyscall]\n"
        "Size: 4 kB\n";
    auto p = platform::parseMapsOrSmaps(smaps);
    CHECK(p.hasAccounting && p.regions.size() == 6);
    const auto& r0 = p.regions[0];
    CHECK(r0.start == 0x55d0c0a00000ull && r0.end == 0x55d0c0a21000ull && r0.perms == "r-xp" && r0.offset == 0x1000 && r0.inode == 1234567);
    CHECK(r0.path == "/usr/bin/foo bar" && r0.kind == "Code (file)" && r0.executable() && !r0.writable());
    CHECK(r0.sizeKb == 132 && r0.rssKb == 100 && r0.pssKb == 60 && r0.sharedCleanKb == 80 && r0.privateCleanKb == 20 && r0.swapKb == 4);
    CHECK(p.regions[1].kind == "Stack (main thread)" && p.regions[1].anonymousKb == 12 && p.regions[1].privateDirtyKb == 12);
    CHECK(p.regions[2].kind == "Anonymous" && p.regions[2].writable() && p.regions[2].executable() && p.regions[2].path.empty());
    CHECK(p.regions[3].deleted && p.regions[3].path == "/tmp/gone.so");
    CHECK(p.regions[4].kind == "memfd" && p.regions[4].shared());
    CHECK(p.regions[5].kind == "vsyscall");

    auto m = platform::parseMapsOrSmaps("00400000-00452000 r-xp 00000000 08:02 173521 /usr/bin/dbus-daemon\n");
    CHECK(!m.hasAccounting && m.regions.size() == 1 && m.regions[0].sizeKb == 328);   // size derived from the range
    CHECK(platform::parseMapsOrSmaps("garbage\nnot a region\n").regions.empty());

    auto mi = platform::parseMeminfoAll("MemTotal:       16000000 kB\nHugePages_Total:       0\nSwapFree:  1 kB\nbroken line\n");
    CHECK(mi.size() == 3 && mi[0].first == "MemTotal" && mi[0].second == 16000000 && mi[1].first == "HugePages_Total" && mi[2].second == 1);
    auto vm = platform::parseVmstatSelected("nr_free_pages 5\npgfault 1234\npswpin 7\nzzz 1\npgmajfault 99\n");
    CHECK(vm.size() == 3 && vm[0].first == "pgfault" && vm[1].first == "pgmajfault" && vm[2].first == "pswpin");
}

static int g_marker = 0;
static void markerFunction() { ++g_marker; }

static void testLiveMemory() {
    platform::LinuxMemoryInspector mi;
    const size_t mb = 1 << 20;
    // 1 MiB anonymous mapping with exactly half of it touched.
    auto* anon = static_cast<uint8_t*>(::mmap(nullptr, mb, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    CHECK(anon != MAP_FAILED);
    ::madvise(anon, mb, MADV_NOHUGEPAGE);
    for (size_t i = 0; i < mb / 2; i += 4096) anon[i] = 0x5a;
    // A writable + executable mapping and a memfd mapping.
    void* wx = ::mmap(nullptr, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(wx != MAP_FAILED);
    int mfd = ::memfd_create("psm-test", 0);
    CHECK(mfd >= 0 && ::ftruncate(mfd, 8192) == 0);
    void* mm = ::mmap(nullptr, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
    CHECK(mm != MAP_FAILED);
    markerFunction();

    auto pm = mi.inspect(getpid());
    CHECK(!pm->exited && pm->error.empty() && pm->haveSmaps && !pm->regions.empty());
    const core::MemRegion *ra = nullptr, *rw = nullptr, *rm = nullptr, *rc = nullptr, *rs = nullptr;
    for (const auto& r : pm->regions) {
        if (r.start == reinterpret_cast<uint64_t>(anon)) ra = &r;
        if (r.start == reinterpret_cast<uint64_t>(wx)) rw = &r;
        if (r.start == reinterpret_cast<uint64_t>(mm)) rm = &r;
        const uint64_t f = reinterpret_cast<uint64_t>(&markerFunction);
        if (f >= r.start && f < r.end) rc = &r;
        if (r.path == "[stack]") rs = &r;
    }
    CHECK(ra && ra->sizeKb == 1024 && ra->kind.rfind("Anonymous", 0) == 0);
    CHECK(ra && ra->rssKb >= 508 && ra->rssKb <= 520 && ra->anonymousKb == ra->rssKb && ra->privateDirtyKb == ra->rssKb);   // 128 touched pages
    CHECK(rw && rw->writable() && rw->executable() && pm->writableExecutable >= 1);
    CHECK(rm && rm->kind == "memfd" && rm->shared());
    CHECK(rc && rc->executable() && !rc->path.empty() && rc->kind == "Code (file)");
    CHECK(rs && rs->kind == "Stack (main thread)" && rs->writable());
    CHECK(pm->rssKb > 1000 && pm->pssKb > 0 && pm->pssKb <= pm->rssKb + 16 && pm->mappedKb > pm->rssKb);
    // Totals equal the sum of the regions.
    uint64_t rss = 0;
    for (const auto& r : pm->regions) rss += r.rssKb;
    CHECK(rss == pm->rssKb);
    // The kernel's own rollup agrees with our sum (it may differ slightly while pages move).
    if (auto roll = platform::readFile("/proc/self/smaps_rollup")) {
        auto kv = platform::parseKeyValue(*roll);
        const uint64_t kr = std::strtoull(kv["Rss"].c_str(), nullptr, 10);
        CHECK(kr > 0 && std::llabs(int64_t(kr) - int64_t(pm->rssKb)) < 2048);
    }

    // Read-only byte reader: our own memory, a child's memory, forbidden and unmapped ranges.
    auto b = mi.readBytes(getpid(), reinterpret_cast<uint64_t>(anon), 16);
    CHECK(b.ok && b.data.size() == 16 && b.data[0] == 0x5a && b.data[1] == 0);
    auto big = mi.readBytes(getpid(), reinterpret_cast<uint64_t>(anon), 65536);
    CHECK(big.ok && big.data.size() == 65536);
    CHECK(!mi.readBytes(getpid(), reinterpret_cast<uint64_t>(anon), 0).ok && !mi.readBytes(getpid(), reinterpret_cast<uint64_t>(anon), 65537).ok);
    auto bad = mi.readBytes(getpid(), 0x10, 16);
    CHECK(!bad.ok && bad.error.find("not mapped") != std::string::npos);
    auto none = mi.readBytes(2147483000, 0x1000, 16);
    CHECK(!none.ok && !none.error.empty());
    if (geteuid() != 0) {
        auto p1 = mi.readBytes(1, 0x400000, 16);
        CHECK(!p1.ok && p1.error.find("ptrace") != std::string::npos);
    }
    int pfd[2];
    CHECK(::pipe(pfd) == 0);
    pid_t child = ::fork();
    if (child == 0) {
        static char secret[64] = "child-private-pattern-0123456789";
        uint64_t addr = reinterpret_cast<uint64_t>(secret);
        ssize_t w = ::write(pfd[1], &addr, sizeof addr);
        (void)w;
        ::pause();
        _exit(0);
    }
    uint64_t caddr = 0;
    CHECK(::read(pfd[0], &caddr, sizeof caddr) == sizeof caddr);
    auto cb = mi.readBytes(child, caddr, 32);
    auto scope = platform::readFile("/proc/sys/kernel/yama/ptrace_scope");
    if (cb.ok) CHECK(std::memcmp(cb.data.data(), "child-private-pattern-0123456789", 32) == 0);
    else if (geteuid() != 0 && scope && std::atoi(scope->c_str()) >= 2) { std::printf("  (skipped child read: ptrace_scope >= 2)\n"); ++g_skipped; }
    else CHECK(cb.ok);
    auto cpm = mi.inspect(child);
    CHECK(cpm->haveSmaps && !cpm->regions.empty());
    ::kill(child, SIGKILL);
    ::waitpid(child, nullptr, 0);
    ::close(pfd[0]);
    ::close(pfd[1]);
    CHECK(mi.inspect(child)->exited);
    CHECK(mi.inspect(0)->exited && mi.inspect(-5)->exited);

    // Another user's process: maps are refused with an explanation, not silently empty.
    if (geteuid() != 0) {
        auto p1 = mi.inspect(1);
        CHECK(!p1->error.empty() && p1->error.find("CAP_SYS_PTRACE") != std::string::npos && p1->regions.empty());
    }

    auto sys = mi.system();
    CHECK(sys->get("MemTotal") > 0 && sys->get("MemAvailable") <= sys->get("MemTotal") && sys->get("MemFree") <= sys->get("MemTotal"));
    bool pgfault = false;
    for (auto& e : sys->vmstat) pgfault |= e.first == "pgfault" && e.second > 0;
    CHECK(pgfault);
    platform::LinuxMemoryInspector badRoot("/nonexistent");
    CHECK(badRoot.system()->meminfo.empty() && badRoot.inspect(1)->exited);

    ::munmap(anon, mb);
    ::munmap(wx, 4096);
    ::munmap(mm, 8192);
    ::close(mfd);
}

// ---- disk -----------------------------------------------------------------

static void testDiskParsers() {
    const char* ds =
        "   8       0 sda 1000 10 2000 300 500 5 4000 600 2 700 900 0 0 0 0 0 0\n"
        "   8       1 sda1 900 10 1800 250 400 5 3200 500 0 600 750\n"
        " 259       0 nvme0n1 5 0 8 1 0 0 0 0 0 1 1\n"
        "   7       0 loop0 1 0 2 0\n";   // too few fields: skipped
    auto d = platform::parseDiskstats(ds);
    CHECK(d.size() == 3 && d[0].name == "sda" && d[0].major == 8 && d[0].readsDone == 1000 && d[0].sectorsRead == 2000 && d[0].readMs == 300);
    CHECK(d[0].writesDone == 500 && d[0].sectorsWritten == 4000 && d[0].writeMs == 600 && d[0].inFlight == 2 && d[0].ioMs == 700);
    CHECK(d[2].name == "nvme0n1" && d[2].minor == 0);

    const char* mnt =
        "22 28 0:21 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw\n"
        "28 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw,errors=remount-ro\n"
        "40 28 8:1 / /mnt/my\\040disk ro,noatime - vfat /dev/sda1 ro\n"
        "41 28 0:40 / /mnt/nas rw - nfs4 server:/export rw\n"
        "42 28 0:41 / /run/user/1000 rw,nosuid shared:3 - tmpfs tmpfs rw,size=1000k\n"
        "bogus line\n";
    auto fs = platform::parseMountinfo(mnt);
    CHECK(fs.size() == 5);
    CHECK(fs[0].pseudo && fs[0].fsType == "sysfs");
    CHECK(fs[1].mountPoint == "/" && fs[1].fsType == "ext4" && fs[1].source == "/dev/nvme0n1p2" && !fs[1].readOnly && !fs[1].pseudo);
    CHECK(fs[2].mountPoint == "/mnt/my disk" && fs[2].readOnly && fs[2].fsType == "vfat");
    CHECK(fs[3].network && !fs[3].pseudo);
    CHECK(!fs[4].pseudo && fs[4].fsType == "tmpfs");

    CHECK(platform::activeScheduler("mq-deadline kyber [bfq] none\n") == "bfq");
    CHECK(platform::activeScheduler("none\n") == "none");
}

static void testLiveDisk() {
    platform::LinuxDiskSampler s;
    auto a = s.sample(core::DiskDevices | core::DiskFilesystems | core::DiskProcesses);
    CHECK(a->first && a->warnings.empty() && !a->devices.empty());
    std::printf("  (info) %zu block devices, %zu mounts, %d processes with readable I/O, %d denied, %.1f ms\n", a->devices.size(), a->filesystems.size(),
                a->processesScanned, a->processesDenied, a->sampleCostMs);
    bool rootFs = false;
    for (const auto& f : a->filesystems)
        if (f.mountPoint == "/") {
            rootFs = true;
            CHECK(f.haveUsage && f.totalBytes > 0 && f.availBytes <= f.freeBytes && f.freeBytes <= f.totalBytes && f.inodes > 0 && !f.pseudo);
        }
    CHECK(rootFs);
    for (const auto& d : a->devices) CHECK(d.readBps == 0 && d.writeBps == 0);   // no previous sample: nothing is invented
    const core::DiskDevice* disk = nullptr;
    for (const auto& d : a->devices)
        if (d.kind == "Disk" && d.sizeBytes > 0) disk = &d;
    CHECK(disk && !disk->type.empty());
    for (const auto& d : a->devices)
        if (d.kind == "Partition") CHECK(!d.parent.empty());

    // Real I/O: write 64 MiB of incompressible data to disk and flush it, between two samples.
    FILE* ur = std::fopen("/dev/urandom", "rb");
    Bytes block(1 << 20);
    CHECK(ur && std::fread(block.data(), 1, block.size(), ur) == block.size());
    if (ur) std::fclose(ur);
    const char* path = "psm_io_test.tmp";
    int fd = ::open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    CHECK(fd >= 0);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    auto before = s.sample(core::DiskDevices | core::DiskProcesses);
    for (int i = 0; i < 64; ++i)
        if (::write(fd, block.data(), block.size()) != ssize_t(block.size())) break;
    ::fsync(fd);
    ::close(fd);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    auto after = s.sample(core::DiskDevices | core::DiskProcesses);
    ::unlink(path);
    CHECK(!after->first && after->intervalSec > 0.05);

    // Is the working directory on a real block device? (tmpfs / overlay would not produce device I/O.)
    std::string fsType;
    char cwd[4096];
    if (::getcwd(cwd, sizeof cwd)) {
        size_t best = 0;
        for (const auto& f : a->filesystems)
            if (std::strncmp(cwd, f.mountPoint.c_str(), f.mountPoint.size()) == 0 && f.mountPoint.size() >= best && !f.pseudo) {
                best = f.mountPoint.size();
                fsType = f.fsType;
            }
    }
    if (fsType == "tmpfs" || fsType == "overlay" || fsType.empty()) {
        std::printf("  (skipped device I/O check: working directory is on '%s', not a block device)\n", fsType.c_str());
        ++g_skipped;
        return;
    }
    uint64_t wDelta = 0;
    double bestBps = 0, bestUtil = 0;
    for (const auto& d : after->devices) {
        if (d.kind != "Disk") continue;
        for (const auto& b : before->devices)
            if (b.name == d.name && d.writeBytes >= b.writeBytes) wDelta += d.writeBytes - b.writeBytes;
        bestBps = std::max(bestBps, d.writeBps);
        bestUtil = std::max(bestUtil, d.utilPercent);
    }
    std::printf("  (info) wrote 64 MiB on '%s': disks saw %.1f MiB, peak %.1f MiB/s, util %.0f%%\n", fsType.c_str(), double(wDelta) / 1048576.0, bestBps / 1048576.0, bestUtil);
    CHECK(wDelta >= (48ull << 20));   // allow for filesystems that account less than we wrote (e.g. cached metadata), never zero
    CHECK(bestBps > 1e6 && bestUtil > 0 && bestUtil <= 100.0);
    const core::ProcessIo* me = nullptr;
    for (const auto& p : after->processes)
        if (p.pid == getpid()) me = &p;
    uint64_t mine = 0, mineBefore = 0;
    if (me) mine = me->writeBytes;
    for (const auto& p : before->processes)
        if (p.pid == getpid()) mineBefore = p.writeBytes;
    CHECK(me && mine >= mineBefore + (48ull << 20) && me->writeBps > 1e6 && me->name.size() > 0);

    platform::LinuxDiskSampler bad("/nonexistent", "/nonexistent");
    auto bs = bad.sample(core::DiskDevices | core::DiskFilesystems | core::DiskProcesses);
    CHECK(!bs->warnings.empty() && bs->devices.empty() && bs->filesystems.empty() && bs->processes.empty());
}

int main() {
    std::printf("packet dissection..\n");
    testDissection();
    std::printf("pcap files, filters, devices..\n");
    testPcapFiles();
    std::printf("live packet capture (private network namespace)..\n");
    testLiveCapture();
    std::printf("memory parsers..\n");
    testMemoryParsers();
    std::printf("live memory inspection..\n");
    testLiveMemory();
    std::printf("disk parsers..\n");
    testDiskParsers();
    std::printf("live disk statistics..\n");
    testLiveDisk();
    std::printf("%d checks, %d failed, %d skipped\n", g_checks, g_failed, g_skipped);
    return g_failed == 0 ? 0 : 1;
}
