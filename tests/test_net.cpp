// Phase 3 tests: /proc/net parsers and DNS/IP decoders on fixtures; the live sampler,
// socket attribution and packet capture against this machine's real kernel state.
#include <arpa/inet.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cmath>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <thread>

#include "core/dns.hpp"
#include "core/ip.hpp"
#include "core/net.hpp"
#include "platform/linux/linux_dns_capture.hpp"
#include "platform/linux/linux_net.hpp"
#include "platform/linux/net_owner.hpp"
#include "platform/linux/net_parse.hpp"
#include "platform/linux/procfs.hpp"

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

// ---- packet builders ------------------------------------------------------

static void put16(Bytes& b, unsigned v) { b.push_back(uint8_t(v >> 8)); b.push_back(uint8_t(v)); }
static void put32(Bytes& b, uint32_t v) { put16(b, v >> 16); put16(b, v & 0xffff); }
static void putName(Bytes& b, const std::string& n) {
    size_t i = 0;
    while (i < n.size()) {
        size_t j = n.find('.', i);
        if (j == std::string::npos) j = n.size();
        b.push_back(uint8_t(j - i));
        b.insert(b.end(), n.begin() + long(i), n.begin() + long(j));
        i = j + 1;
    }
    b.push_back(0);
}
static Bytes dnsQuery(uint16_t id, const std::string& name, uint16_t type) {
    Bytes b;
    put16(b, id); put16(b, 0x0100); put16(b, 1); put16(b, 0); put16(b, 0); put16(b, 0);
    putName(b, name); put16(b, type); put16(b, 1);
    return b;
}
struct Rec { uint16_t type; uint32_t ttl; Bytes rdata; };
static Bytes dnsResponse(uint16_t id, const std::string& name, uint16_t type, unsigned rcode, const std::vector<Rec>& recs) {
    Bytes b;
    put16(b, id); put16(b, 0x8180 | rcode); put16(b, 1); put16(b, unsigned(recs.size())); put16(b, 0); put16(b, 0);
    putName(b, name); put16(b, type); put16(b, 1);
    for (const Rec& r : recs) {
        put16(b, 0xC00C); put16(b, r.type); put16(b, 1); put32(b, r.ttl); put16(b, unsigned(r.rdata.size()));
        b.insert(b.end(), r.rdata.begin(), r.rdata.end());
    }
    return b;
}
static Bytes ipv4(uint8_t proto, const char* src, const char* dst, const Bytes& l4) {
    Bytes b = {0x45, 0, 0, 0};
    b[2] = uint8_t((20 + l4.size()) >> 8); b[3] = uint8_t(20 + l4.size());
    put16(b, 0x1234); put16(b, 0x4000);
    b.push_back(64); b.push_back(proto); put16(b, 0);
    uint8_t a[4];
    inet_pton(AF_INET, src, a); b.insert(b.end(), a, a + 4);
    inet_pton(AF_INET, dst, a); b.insert(b.end(), a, a + 4);
    b.insert(b.end(), l4.begin(), l4.end());
    return b;
}
static Bytes udp(uint16_t sp, uint16_t dp, const Bytes& payload) {
    Bytes b;
    put16(b, sp); put16(b, dp); put16(b, unsigned(8 + payload.size())); put16(b, 0);
    b.insert(b.end(), payload.begin(), payload.end());
    return b;
}
static Bytes tcp(uint16_t sp, uint16_t dp, const Bytes& payload) {
    Bytes b;
    put16(b, sp); put16(b, dp); put32(b, 1); put32(b, 1);
    b.push_back(0x50); b.push_back(0x18); put16(b, 0xffff); put16(b, 0); put16(b, 0);
    b.insert(b.end(), payload.begin(), payload.end());
    return b;
}
static Bytes ipv6udp(const char* src, const char* dst, uint16_t sp, uint16_t dp, const Bytes& payload) {
    Bytes u = udp(sp, dp, payload);
    Bytes b = {0x60, 0, 0, 0};
    put16(b, unsigned(u.size())); b.push_back(17); b.push_back(64);
    uint8_t a[16];
    inet_pton(AF_INET6, src, a); b.insert(b.end(), a, a + 16);
    inet_pton(AF_INET6, dst, a); b.insert(b.end(), a, a + 16);
    b.insert(b.end(), u.begin(), u.end());
    return b;
}

// ---- parsers --------------------------------------------------------------

static void testAddressParsing() {
    CHECK(platform::procHexToAddress("0100007F") == "127.0.0.1");
    CHECK(platform::procHexToAddress("00000000") == "0.0.0.0");
    CHECK(platform::procHexToAddress("0201A8C0") == "192.168.1.2");
    CHECK(platform::procHexToAddress("00000000000000000000000001000000") == "::1");
    CHECK(platform::procHexToAddress("00000000000000000000000000000000") == "::");
    CHECK(platform::procHexToAddress("0000000000000000FFFF00000100007F") == "::ffff:127.0.0.1");
    CHECK(platform::procHexToAddress("zzzzzzzz").empty());
    CHECK(platform::procHexToAddress("0100").empty());
    CHECK(platform::procHexToAddress("").empty());

    using core::BindScope;
    CHECK(platform::classifyBind("127.0.0.53") == BindScope::Loopback);
    CHECK(platform::classifyBind("::1") == BindScope::Loopback);
    CHECK(platform::classifyBind("0.0.0.0") == BindScope::AllInterfaces);
    CHECK(platform::classifyBind("::") == BindScope::AllInterfaces);
    CHECK(platform::classifyBind("224.0.0.251") == BindScope::Multicast);
    CHECK(platform::classifyBind("239.255.255.250") == BindScope::Multicast);
    CHECK(platform::classifyBind("ff02::fb") == BindScope::Multicast);
    CHECK(platform::classifyBind("192.168.1.2") == BindScope::Specific);
    CHECK(platform::classifyBind("fe80::1") == BindScope::Specific);
    CHECK(platform::classifyBind("223.1.1.1") == BindScope::Specific);
    CHECK(platform::classifyBind("fe80::1") == BindScope::Specific);
}

static void testProcNetParsers() {
    const char* tcpTxt =
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0\n"
        "   1: 0201A8C0:C350 5DB8D822:01BB 01 00000010:00000020 02:000A1B2C 00000000  1000        0 23456 2 0000000000000000 20 4 30 10 -1\n"
        "   2: 0201A8C0:C351 5DB8D822:01BB 06 00000000:00000000 03:00000A00 00000000     0        0 0 3 0000000000000000\n"
        "   garbage line that must be skipped\n"
        "   3: XXXXXXXX:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 5 1\n";
    auto t = platform::parseProcNetInet(tcpTxt, core::SockProto::Tcp, false);
    CHECK(t.size() == 3);
    CHECK(t[0].localAddr == "127.0.0.1" && t[0].localPort == 631 && t[0].listening && t[0].state == "LISTEN");
    CHECK(t[0].scope == core::BindScope::Loopback && t[0].inode == 12345 && t[0].uid == 0);
    CHECK(t[1].remoteAddr == "34.216.184.93" && t[1].remotePort == 443 && t[1].localPort == 50000);
    CHECK(t[1].state == "ESTABLISHED" && !t[1].listening && t[1].uid == 1000);
    CHECK(t[1].txQueue == 0x10 && t[1].rxQueue == 0x20);
    CHECK(t[2].state == "TIME_WAIT" && t[2].inode == 0);
    CHECK(std::string(core::sockProtoName(t[0].proto, false)) == "TCP");

    const char* tcp6 =
        "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 777 1 0\n"
        "   1: 00000000000000000000000001000000:0050 0000000000000000FFFF00000100007F:C000 01 00000000:00000000 00:00000000 00000000     0        0 778 1 0\n";
    auto t6 = platform::parseProcNetInet(tcp6, core::SockProto::Tcp, true);
    CHECK(t6.size() == 2 && t6[0].localAddr == "::" && t6[0].localPort == 22 && t6[0].scope == core::BindScope::AllInterfaces);
    CHECK(t6[1].localAddr == "::1" && t6[1].remoteAddr == "::ffff:127.0.0.1" && t6[1].remotePort == 0xC000);
    CHECK(std::string(core::sockProtoName(t6[0].proto, true)) == "TCP6");

    const char* udpTxt =
        "   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
        "  100: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 9001 2 0000000000000000 0\n"
        "  101: 0201A8C0:D431 0101A8C0:0035 01 00000000:00000005 00:00000000 00000000  1000        0 9002 2 0000000000000000 0\n"
        "  102: 00000000:0000 00000000:0000 07 00000000:00000000 00:00000000 00000000  1000        0 9003 2 0000000000000000 0\n";
    auto u = platform::parseProcNetInet(udpTxt, core::SockProto::Udp, false);
    CHECK(u.size() == 3);
    CHECK(u[0].localAddr == "127.0.0.53" && u[0].localPort == 53 && u[0].bound && u[0].state == "UNCONNECTED");
    CHECK(u[1].state == "CONNECTED" && !u[1].bound && u[1].remotePort == 53 && u[1].rxQueue == 5);
    CHECK(!u[2].bound);   // port 0: not bound to a port

    const char* unixTxt =
        "Num       RefCount Protocol Flags    Type St Inode Path\n"
        "ffff0001: 00000002 00000000 00010000 0001 01 20001 /run/user/1000/bus\n"
        "ffff0002: 00000003 00000000 00000000 0001 03 20002\n"
        "ffff0003: 00000002 00000000 00000000 0002 01 20003 @abstract name with space\n"
        "short\n";
    auto un = platform::parseProcNetUnix(unixTxt);
    CHECK(un.size() == 3);
    CHECK(un[0].proto == core::SockProto::Unix && un[0].listening && un[0].state == "LISTENING" && un[0].localAddr == "/run/user/1000/bus");
    CHECK(un[0].sockType == "stream" && un[0].inode == 20001);
    CHECK(un[1].state == "CONNECTED" && un[1].localAddr.empty());
    CHECK(un[2].sockType == "dgram" && un[2].localAddr == "@abstract name with space");

    const char* dev =
        "Inter-|   Receive                                                |  Transmit\n"
        " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
        "    lo: 1000 10 0 0 0 0 0 0 2000 20 1 2 0 0 0 0\n"
        "  eth0: 123456789 1000 3 4 0 0 0 5 987654321 2000 6 7 0 0 0 0\n";
    auto nd = platform::parseNetDev(dev);
    CHECK(nd.size() == 2 && nd[0].name == "lo" && nd[0].rxBytes == 1000 && nd[0].txBytes == 2000 && nd[0].txErrors == 1 && nd[0].txDropped == 2);
    CHECK(nd[1].name == "eth0" && nd[1].rxBytes == 123456789 && nd[1].rxErrors == 3 && nd[1].rxDropped == 4 && nd[1].txPackets == 2000);

    core::DnsConfig c;
    platform::parseResolvConf("# comment\nnameserver 127.0.0.53\nnameserver 2001:4860:4860::8888 # google\nsearch lan corp.example\noptions edns0 trust-ad\n", c);
    CHECK(c.nameservers.size() == 2 && c.nameservers[1] == "2001:4860:4860::8888");
    CHECK(c.searchDomains.size() == 2 && c.options.size() == 2 && c.options[0] == "edns0");
    CHECK(platform::parseNsswitchHosts("passwd: files\nhosts: mymachines resolve [!UNAVAIL=return] files # c\n") == "mymachines resolve [!UNAVAIL=return] files");
    CHECK(platform::parseNsswitchHosts("passwd: files\n").empty());
}

// ---- IP + DNS decoding ----------------------------------------------------

static void testIpDecode() {
    Bytes q = dnsQuery(1, "example.com", 1);
    Bytes pk = ipv4(17, "10.0.0.2", "10.0.0.1", udp(40000, 53, q));
    auto d = core::decodeIp(pk.data(), pk.size());
    CHECK(d && !d->ipv6 && d->protocol == 17 && d->src == "10.0.0.2" && d->dst == "10.0.0.1");
    CHECK(d && d->srcPort == 40000 && d->dstPort == 53 && d->payloadLen == q.size() && !d->fragment);

    Bytes pk6 = ipv6udp("fe80::1", "ff02::fb", 5353, 5353, q);
    auto d6 = core::decodeIp(pk6.data(), pk6.size());
    CHECK(d6 && d6->ipv6 && d6->src == "fe80::1" && d6->dstPort == 5353 && d6->payloadLen == q.size());

    Bytes t = ipv4(6, "10.0.0.2", "10.0.0.1", tcp(41000, 53, q));
    auto dt = core::decodeIp(t.data(), t.size());
    CHECK(dt && dt->protocol == 6 && dt->dstPort == 53 && dt->payloadLen == q.size());

    // Every truncation of every packet must be rejected or decoded within bounds; never read past the end.
    for (const Bytes* b : {&pk, &pk6, &t})
        for (size_t n = 0; n <= b->size(); ++n) {
            auto r = core::decodeIp(b->data(), n);
            if (r && r->payload) CHECK(r->payload + r->payloadLen <= b->data() + n);
        }
    CHECK(!core::decodeIp(nullptr, 0));
    uint8_t junk[] = {0x10, 0, 0, 0};
    CHECK(!core::decodeIp(junk, sizeof junk));

    Bytes frag = pk;
    frag[6] = 0x20;   // more-fragments set
    auto df = core::decodeIp(frag.data(), frag.size());
    CHECK(df && df->fragment);
}

static void testDnsParse() {
    Bytes q = dnsQuery(0xBEEF, "www.Example.com", 28);
    auto m = core::parseDnsMessage(q.data(), q.size());
    CHECK(m && !m->response && m->id == 0xBEEF && m->recursionDesired && m->questions.size() == 1);
    CHECK(m && m->questions[0].name == "www.Example.com" && m->questions[0].type == "AAAA" && m->rcode == "NOERROR");

    Bytes cname;
    putName(cname, "web.example.net");
    Bytes r = dnsResponse(7, "www.example.com", 1, 0,
                          {{5, 300, cname}, {1, 60, {93, 184, 216, 34}}, {28, 61, {0x26, 0x06, 0x28, 0, 0x02, 0x20, 0, 1, 0x02, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46}},
                           {15, 62, {0, 10, 4, 'm', 'a', 'i', 'l', 0xC0, 0x0C}}, {16, 63, {5, 'h', 'e', 'l', 'l', 'o', 2, 'o', 'k'}}});
    auto rm = core::parseDnsMessage(r.data(), r.size());
    CHECK(rm && rm->response && rm->recursionAvailable && rm->answers.size() == 5 && !rm->partial);
    CHECK(rm && rm->answers[0].type == "CNAME" && rm->answers[0].data == "web.example.net" && rm->answers[0].name == "www.example.com");
    CHECK(rm && rm->answers[1].type == "A" && rm->answers[1].data == "93.184.216.34" && rm->answers[1].ttl == 60);
    CHECK(rm && rm->answers[2].type == "AAAA" && rm->answers[2].data == "2606:2800:220:1:248:1893:25c8:1946");
    CHECK(rm && rm->answers[3].type == "MX" && rm->answers[3].data == "10 mail.www.example.com");   // compression pointer into the question
    CHECK(rm && rm->answers[4].type == "TXT" && rm->answers[4].data == "\"hello\" \"ok\"");

    Bytes nx = dnsResponse(8, "nope.example.com", 1, 3, {});
    auto nm = core::parseDnsMessage(nx.data(), nx.size());
    CHECK(nm && nm->rcode == "NXDOMAIN" && nm->answers.empty());

    // Compression loop: a name that points at itself must be rejected, not spin.
    Bytes loop;
    put16(loop, 1); put16(loop, 0x0100); put16(loop, 1); put16(loop, 0); put16(loop, 0); put16(loop, 0);
    loop.push_back(0xC0); loop.push_back(12);   // pointer to offset 12 == itself
    put16(loop, 1); put16(loop, 1);
    CHECK(!core::parseDnsMessage(loop.data(), loop.size()));
    CHECK(!core::parseDnsMessage(q.data(), 11));
    CHECK(!core::parseDnsMessage(nullptr, 0));

    // Truncated answer sections yield a partial message, never a crash.
    Bytes cut(r.begin(), r.end() - 5);
    auto pm = core::parseDnsMessage(cut.data(), cut.size());
    CHECK(pm && pm->partial && pm->answers.size() < 5);

    // Robustness: every truncation and 3000 pseudo-random byte mutations are handled without crashing.
    unsigned seed = 12345;
    auto rnd = [&] { seed = seed * 1103515245u + 12345u; return seed >> 16; };
    for (const Bytes* b : {&q, &r, &nx})
        for (size_t n = 0; n <= b->size(); ++n) (void)core::parseDnsMessage(b->data(), n);
    for (int i = 0; i < 3000; ++i) {
        Bytes mut = (i % 2) ? r : q;
        for (int k = 0, n = 1 + int(rnd() % 4); k < n; ++k) mut[rnd() % mut.size()] = uint8_t(rnd());
        (void)core::parseDnsMessage(mut.data(), mut.size());
    }
    CHECK(true);
}

static core::DnsEvent mkEvent(bool resp, double t, uint16_t id, const char* client, uint16_t cport, const char* server, uint16_t sport,
                              const char* service = "DNS") {
    core::DnsEvent e;
    e.time = t;
    e.transport = "UDP";
    e.service = service;
    e.srcAddr = resp ? server : client;
    e.dstAddr = resp ? client : server;
    e.srcPort = resp ? sport : cport;
    e.dstPort = resp ? cport : sport;
    Bytes b = resp ? dnsResponse(id, "a.example", 1, 0, {{1, 5, {1, 2, 3, 4}}}) : dnsQuery(id, "a.example", 1);
    e.msg = *core::parseDnsMessage(b.data(), b.size());
    return e;
}

static void testTransactions() {
    core::DnsTransactionTable tb(100);
    auto q = mkEvent(false, 100.000, 5, "10.0.0.2", 4000, "10.0.0.1", 53);
    q.pid = 42;
    q.process = "curl";
    const auto& t1 = tb.apply(q);
    CHECK(tb.rows().size() == 1 && t1.haveQuery && !t1.haveResponse && t1.qname == "a.example" && t1.pid == 42);
    tb.apply(q);   // retransmission
    CHECK(tb.rows().size() == 1 && tb.rows()[0].retries == 1);
    const auto& t2 = tb.apply(mkEvent(true, 100.0125, 5, "10.0.0.2", 4000, "10.0.0.1", 53));
    CHECK(tb.rows().size() == 1 && t2.haveResponse && t2.rcode == "NOERROR" && t2.answers.size() == 1);
    CHECK(std::fabs(t2.latencyMs - 12.5) < 0.01 && t2.process == "curl");
    // Same id from a different client port is a different transaction; a response with no query stands alone.
    tb.apply(mkEvent(false, 101, 5, "10.0.0.2", 4001, "10.0.0.1", 53));
    tb.apply(mkEvent(true, 102, 9, "10.0.0.2", 4002, "10.0.0.1", 53));
    CHECK(tb.rows().size() == 3 && !tb.rows()[2].haveQuery && tb.rows()[2].haveResponse && tb.rows()[2].latencyMs < 0);
    // mDNS answers are never paired with a query.
    tb.apply(mkEvent(false, 103, 0, "10.0.0.2", 5353, "224.0.0.251", 5353, "mDNS"));
    tb.apply(mkEvent(true, 103.1, 0, "10.0.0.2", 5353, "224.0.0.251", 5353, "mDNS"));
    CHECK(tb.rows().size() == 5);
    // Eviction keeps the table bounded and pairing still works for survivors.
    core::DnsTransactionTable small(3);
    for (int i = 0; i < 10; ++i) small.apply(mkEvent(false, i, uint16_t(i), "10.0.0.2", uint16_t(5000 + i), "10.0.0.1", 53));
    CHECK(small.rows().size() == 3 && small.evicted() == 7);
    const auto& late = small.apply(mkEvent(true, 20, 9, "10.0.0.2", 5009, "10.0.0.1", 53));
    CHECK(small.rows().size() == 3 && late.haveQuery && late.haveResponse && late.seq == 9);
    small.apply(mkEvent(true, 21, 0, "10.0.0.2", 5000, "10.0.0.1", 53));   // its query was evicted
    CHECK(small.rows().back().haveQuery == false);
}

static void testFrameDecoding() {
    platform::LinuxDnsCapture cap;
    Bytes q = dnsQuery(0x1111, "frame.test", 1);
    Bytes ip = ipv4(17, "10.9.9.2", "10.9.9.1", udp(45000, 53, q));

    // Ethernet
    Bytes eth(12, 0);
    put16(eth, 0x0800);
    eth.insert(eth.end(), ip.begin(), ip.end());
    CHECK(cap.handleFrame(1, eth.data(), eth.size(), 5.0));
    // Ethernet + VLAN tag
    Bytes vl(12, 0);
    put16(vl, 0x8100); put16(vl, 5); put16(vl, 0x0800);
    vl.insert(vl.end(), ip.begin(), ip.end());
    CHECK(cap.handleFrame(1, vl.data(), vl.size(), 5.1));
    // Linux cooked v1: received copy accepted, outgoing copy on loopback ignored.
    auto sll = [&](unsigned pkttype, unsigned hatype) {
        Bytes b;
        put16(b, pkttype); put16(b, hatype); put16(b, 6);
        b.insert(b.end(), 8, 0);
        put16(b, 0x0800);
        b.insert(b.end(), ip.begin(), ip.end());
        return b;
    };
    Bytes sIn = sll(0, 772), sOut = sll(4, 772), sOutEth = sll(4, 1);
    CHECK(cap.handleFrame(113, sIn.data(), sIn.size(), 5.2));
    CHECK(!cap.handleFrame(113, sOut.data(), sOut.size(), 5.3));
    CHECK(cap.handleFrame(113, sOutEth.data(), sOutEth.size(), 5.4));   // outgoing on a real NIC is kept
    // Linux cooked v2 carries the interface index.
    Bytes s2;
    put16(s2, 0x0800); put16(s2, 0); put32(s2, 1); put16(s2, 772); s2.push_back(0); s2.push_back(6); s2.insert(s2.end(), 8, 0);
    s2.insert(s2.end(), ip.begin(), ip.end());
    CHECK(cap.handleFrame(276, s2.data(), s2.size(), 5.5));
    auto evs = cap.poll();
    CHECK(evs.size() == 5);
    CHECK(!evs.empty() && evs[0].transport == "UDP" && evs[0].service == "DNS" && evs[0].srcAddr == "10.9.9.2" && evs[0].dstPort == 53);
    CHECK(!evs.empty() && evs[0].msg.questions[0].name == "frame.test" && evs[0].time == 5.0);
    CHECK(evs.size() == 5 && evs[4].ifname == "lo");

    // TCP: length-prefixed single-segment message is decoded; a bare ACK is ignored; a split message is counted, not guessed.
    Bytes withLen;
    put16(withLen, unsigned(q.size()));
    withLen.insert(withLen.end(), q.begin(), q.end());
    Bytes tp = ipv4(6, "10.9.9.2", "10.9.9.1", tcp(45001, 53, withLen));
    CHECK(cap.handleFrame(228, tp.data(), tp.size(), 6.0));
    Bytes ack = ipv4(6, "10.9.9.2", "10.9.9.1", tcp(45001, 53, {}));
    CHECK(!cap.handleFrame(228, ack.data(), ack.size(), 6.1));
    Bytes partialTcp = withLen;
    partialTcp.resize(partialTcp.size() - 3);
    Bytes sp = ipv4(6, "10.9.9.2", "10.9.9.1", tcp(45001, 53, partialTcp));
    const auto before = cap.stats().undecodable;
    CHECK(!cap.handleFrame(228, sp.data(), sp.size(), 6.2));
    CHECK(cap.stats().undecodable == before + 1);

    // Non-DNS traffic on the capture filter's ports and non-IP frames are rejected.
    Bytes notDns = ipv4(17, "10.9.9.2", "10.9.9.1", udp(45000, 53, Bytes{1, 2, 3}));
    CHECK(!cap.handleFrame(228, notDns.data(), notDns.size(), 7.0));
    Bytes arp(14, 0);
    put16(arp, 0);
    arp[12] = 0x08; arp[13] = 0x06;
    CHECK(!cap.handleFrame(1, arp.data(), arp.size(), 7.1));
    CHECK(!cap.handleFrame(1, arp.data(), 3, 7.2));
    cap.poll();

    // mDNS over IPv6 is recognised by service.
    Bytes m6 = ipv6udp("fe80::2", "ff02::fb", 5353, 5353, q);
    CHECK(cap.handleFrame(229, m6.data(), m6.size(), 8.0));
    auto mev = cap.poll();
    CHECK(mev.size() == 1 && mev[0].service == "mDNS" && mev[0].dstAddr == "ff02::fb");
}

// ---- live kernel state ----------------------------------------------------

static const core::SocketInfo* findSock(const core::NetSnapshot& s, core::SockProto p, uint16_t localPort, const char* state = nullptr) {
    for (auto& k : s.sockets)
        if (k.proto == p && k.localPort == localPort && (!state || k.state == state)) return &k;
    return nullptr;
}

static int listenTcp(uint16_t& port) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a);
    ::listen(fd, 4);
    socklen_t l = sizeof a;
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &l);
    port = ntohs(a.sin_port);
    return fd;
}

static void testLiveSockets() {
    uint16_t lport = 0;
    int lfd = listenTcp(lport);
    CHECK(lfd >= 0 && lport != 0);
    int cfd = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(lport);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(::connect(cfd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0);
    int sfd = ::accept(lfd, nullptr, nullptr);

    int ufd = ::socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in ua{};
    ua.sin_family = AF_INET;
    ua.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ::bind(ufd, reinterpret_cast<sockaddr*>(&ua), sizeof ua);
    socklen_t ul = sizeof ua;
    ::getsockname(ufd, reinterpret_cast<sockaddr*>(&ua), &ul);
    const uint16_t uport = ntohs(ua.sin_port);

    int u6 = ::socket(AF_INET6, SOCK_STREAM, 0);
    sockaddr_in6 a6{};
    a6.sin6_family = AF_INET6;
    a6.sin6_addr = in6addr_any;
    ::bind(u6, reinterpret_cast<sockaddr*>(&a6), sizeof a6);
    ::listen(u6, 1);
    socklen_t l6 = sizeof a6;
    ::getsockname(u6, reinterpret_cast<sockaddr*>(&a6), &l6);
    const uint16_t port6 = ntohs(a6.sin6_port);

    char path[] = "/tmp/psm_net_test_XXXXXX";
    int tmpfd = ::mkstemp(path);
    ::close(tmpfd);
    ::unlink(path);
    int unx = ::socket(AF_UNIX, SOCK_STREAM, 0);
    sockaddr_un sa{};
    sa.sun_family = AF_UNIX;
    std::strncpy(sa.sun_path, path, sizeof sa.sun_path - 1);
    ::bind(unx, reinterpret_cast<sockaddr*>(&sa), sizeof sa);
    ::listen(unx, 1);

    // Bring bytes across loopback so the interface counters move between two samples.
    platform::LinuxNetSampler s;
    auto first = s.sample(core::NetSockets | core::NetIfaces);
    CHECK(first->first && first->warnings.empty());
    std::string blob(1 << 20, 'x');
    std::thread rx([&] {
        char buf[65536];
        size_t got = 0;
        while (got < blob.size()) {
            ssize_t n = ::recv(sfd, buf, sizeof buf, 0);
            if (n <= 0) break;
            got += size_t(n);
        }
    });
    size_t sent = 0;
    while (sent < blob.size()) {
        ssize_t n = ::send(cfd, blob.data() + sent, blob.size() - sent, 0);
        if (n <= 0) break;
        sent += size_t(n);
    }
    rx.join();
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    auto snap = s.sample(core::NetSockets | core::NetIfaces);
    CHECK(!snap->first && snap->intervalSec > 0);
    std::printf("  (info) full sample: %zu sockets, %d processes scanned, %d denied, %.1f ms\n", snap->sockets.size(), snap->processesScanned, snap->processesDenied, snap->sampleCostMs);

    const char* myComm = nullptr;
    char comm[32] = {0};
    prctl(PR_GET_NAME, comm);
    myComm = comm;

    const auto* l = findSock(*snap, core::SockProto::Tcp, lport, "LISTEN");
    CHECK(l && l->listening && l->scope == core::BindScope::Loopback && l->localAddr == "127.0.0.1");
    CHECK(l && l->pid == getpid() && l->process == myComm && l->uid == getuid());
    const auto* est = findSock(*snap, core::SockProto::Tcp, lport, "ESTABLISHED");   // the accepted end
    CHECK(est && est->pid == getpid() && est->remoteAddr == "127.0.0.1" && !est->listening);
    bool clientEnd = false;
    for (auto& k : snap->sockets)
        if (k.proto == core::SockProto::Tcp && k.remotePort == lport && k.state == "ESTABLISHED" && k.pid == getpid()) clientEnd = true;
    CHECK(clientEnd);
    const auto* up = findSock(*snap, core::SockProto::Udp, uport);
    CHECK(up && up->bound && up->pid == getpid() && up->scope == core::BindScope::Loopback);
    const auto* l6s = findSock(*snap, core::SockProto::Tcp, port6, "LISTEN");
    CHECK(l6s && l6s->ipv6 && l6s->localAddr == "::" && l6s->scope == core::BindScope::AllInterfaces && l6s->pid == getpid());
    const core::SocketInfo* us = nullptr;
    for (auto& k : snap->sockets)
        if (k.proto == core::SockProto::Unix && k.localAddr == path) us = &k;
    CHECK(us && us->listening && us->pid == getpid() && us->sockType == "stream");

    // Interfaces: loopback is always present; its counters and rate reflect the 1 MiB we just pushed through it.
    const core::InterfaceInfo* lo = nullptr;
    for (auto& i : snap->ifaces)
        if (i.name == "lo") lo = &i;
    CHECK(lo && lo->loopback && lo->type == "Loopback" && lo->index == 1 && lo->mtu > 0);
    bool has127 = false;
    if (lo)
        for (auto& ad : lo->addrs)
            if (ad.addr == "127.0.0.1" && ad.prefix == 8) has127 = true;
    CHECK(has127);
    const core::InterfaceInfo* lo0 = nullptr;
    for (auto& i : first->ifaces)
        if (i.name == "lo") lo0 = &i;
    CHECK(lo && lo0 && lo->rxBytes >= lo0->rxBytes + (1u << 20) && lo->txBytes >= lo0->txBytes + (1u << 20));
    CHECK(lo && lo->rxRate > 100000.0 && lo->txRate > 100000.0 && first->ifaces.size() == snap->ifaces.size());
    CHECK(lo0 && lo0->rxRate == 0.0);   // no previous sample: no rate is invented

    // Owner lookup by endpoint, as the DNS capture does it.
    platform::SocketOwners owners;
    auto sk = owners.findLocalSocket(core::SockProto::Udp, "127.0.0.1", uport);
    CHECK(sk && sk->inode == up->inode);
    auto ow = owners.find(sk ? sk->inode : 0);
    CHECK(ow && ow->pid == getpid());
    CHECK(!owners.findLocalSocket(core::SockProto::Udp, "127.0.0.1", 1) );
    CHECK(!owners.find(0xFFFFFFFFFFull));
    auto wild = owners.findLocalSocket(core::SockProto::Tcp, "192.0.2.9", port6);   // [::] listener matches any address
    CHECK(wild && wild->localAddr == "::");

    for (int fd : {lfd, cfd, sfd, ufd, u6, unx}) ::close(fd);

    // Closed sockets disappear from the next sample.
    auto after = s.sample(core::NetSockets);
    CHECK(!findSock(*after, core::SockProto::Tcp, lport, "LISTEN") && !findSock(*after, core::SockProto::Udp, uport));
    CHECK(!(after->parts & core::NetIfaces) && after->ifaces.empty());
}

static void testOtherProcessAttribution() {
    int pfd[2];
    CHECK(::pipe(pfd) == 0);
    pid_t child = ::fork();
    if (child == 0) {
        prctl(PR_SET_NAME, "psmsockchild");
        uint16_t port = 0;
        int fd = listenTcp(port);
        (void)fd;
        ssize_t w = ::write(pfd[1], &port, sizeof port);
        (void)w;
        ::pause();
        _exit(0);
    }
    uint16_t port = 0;
    CHECK(::read(pfd[0], &port, sizeof port) == sizeof port);
    platform::LinuxNetSampler s;
    auto snap = s.sample(core::NetSockets);
    const auto* l = findSock(*snap, core::SockProto::Tcp, port, "LISTEN");
    CHECK(l && l->pid == child && l->process == "psmsockchild" && l->ownerCount == 1);
    ::kill(child, SIGKILL);
    ::waitpid(child, nullptr, 0);
    ::close(pfd[0]);
    ::close(pfd[1]);

    // Honest limits: sockets of other users' processes cannot be attributed without privilege, and the sampler says so.
    if (geteuid() != 0) {
        CHECK(snap->processesDenied > 0 && snap->processesScanned > 0);
        int unknownListeners = 0;
        for (auto& k : snap->sockets)
            if (k.listening && k.inode != 0 && k.pid == 0) ++unknownListeners;
        std::printf("  (info) %d listening sockets belong to processes this user cannot inspect; %d processes denied\n", unknownListeners, snap->processesDenied);
    } else {
        std::printf("  (skipped: running as root, nothing is denied)\n");
        ++g_skipped;
    }
}

static void testBadRoots() {
    platform::LinuxNetSampler bad("/nonexistent_proc", "/nonexistent_sys");
    auto s = bad.sample(core::NetSockets | core::NetIfaces);
    CHECK(!s->warnings.empty() && s->sockets.empty() && s->ifaces.empty());
    platform::SocketOwners none("/nonexistent_proc");
    CHECK(none.scanAll().byInode.empty() && !none.find(1));
}

static void testDnsConfigLive() {
    platform::LinuxNetSampler s;
    auto c = s.dnsConfig();
    if (c.resolvConfReadable) {
        std::printf("  (info) resolv.conf: %zu nameserver(s), first '%s'%s\n", c.nameservers.size(),
                    c.nameservers.empty() ? "-" : c.nameservers[0].c_str(), c.localStub ? " (local stub)" : "");
        CHECK(c.localStub == (!c.nameservers.empty() && std::all_of(c.nameservers.begin(), c.nameservers.end(), [](auto& n) {
                  return platform::classifyBind(n) == core::BindScope::Loopback;
              })));
    } else {
        CHECK(c.nameservers.empty());
    }
}

// ---- live packet capture --------------------------------------------------

static bool haveCapNetRaw() {
    auto st = platform::readFile("/proc/self/status");
    if (!st) return false;
    auto kv = platform::parseKeyValue(*st);
    auto it = kv.find("CapEff");
    return it != kv.end() && (std::strtoull(it->second.c_str(), nullptr, 16) >> 13 & 1);
}

static void testCapturePermissionError() {
    if (haveCapNetRaw()) {
        std::printf("  (skipped: this process may capture)\n");
        ++g_skipped;
        return;
    }
    platform::LinuxDnsCapture cap;
    std::string err;
    CHECK(!cap.start("any", err));
    CHECK(!cap.running());
    CHECK(err.find("CAP_NET_RAW") != std::string::npos && err.find("setcap") != std::string::npos);
    std::printf("  (info) unprivileged capture is refused with: %.70s...\n", err.c_str());
}

// Runs in a forked child that has its own user + network namespace, where it is root and may capture
// on its private loopback. Exits 0 on success, 77 if namespaces are unavailable, otherwise 1.
static int captureInNamespace(int resultFd) {
    int failed = 0, checks = 0;
#define CCHECK(c)                                                                  \
    do {                                                                           \
        ++checks;                                                                  \
        if (!(c)) {                                                                \
            ++failed;                                                              \
            std::fprintf(stderr, "FAIL(ns) %s:%d  %s\n", __FILE__, __LINE__, #c);  \
        }                                                                          \
    } while (0)
    const uid_t uid = getuid();
    const gid_t gid = getgid();
    if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0) return 77;
    auto writeFile = [](const char* p, const std::string& s) {
        int fd = ::open(p, O_WRONLY);
        if (fd < 0) return false;
        bool ok = ::write(fd, s.data(), s.size()) == ssize_t(s.size());
        ::close(fd);
        return ok;
    };
    if (!writeFile("/proc/self/setgroups", "deny") || !writeFile("/proc/self/uid_map", "0 " + std::to_string(uid) + " 1") ||
        !writeFile("/proc/self/gid_map", "0 " + std::to_string(gid) + " 1"))
        return 77;
    {   // loopback is down in a fresh namespace
        int s = ::socket(AF_INET, SOCK_DGRAM, 0);
        ifreq ifr{};
        std::strncpy(ifr.ifr_name, "lo", IFNAMSIZ - 1);
        ifr.ifr_flags = IFF_UP;
        if (::ioctl(s, SIOCSIFFLAGS, &ifr) != 0) return 77;
        ::close(s);
    }
    prctl(PR_SET_NAME, "psmdnsclient");

    platform::LinuxDnsCapture cap;
    std::string err;
    if (!cap.start("any", err)) {
        std::fprintf(stderr, "capture start failed in namespace: %s\n", err.c_str());
        return 1;
    }
    CCHECK(cap.running());

    int server = ::socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_port = htons(53);
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    CCHECK(::bind(server, reinterpret_cast<sockaddr*>(&sa), sizeof sa) == 0);
    int client = ::socket(AF_INET, SOCK_DGRAM, 0);
    timeval tv{2, 0};
    ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    ::setsockopt(server, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    Bytes q = dnsQuery(0xBEEF, "psm-test.example", 1);
    CCHECK(::sendto(client, q.data(), q.size(), 0, reinterpret_cast<sockaddr*>(&sa), sizeof sa) == ssize_t(q.size()));
    uint8_t buf[512];
    sockaddr_in from{};
    socklen_t fl = sizeof from;
    ssize_t n = ::recvfrom(server, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&from), &fl);
    CCHECK(n == ssize_t(q.size()));
    std::this_thread::sleep_for(std::chrono::milliseconds(20));   // a measurable latency
    Bytes r = dnsResponse(0xBEEF, "psm-test.example", 1, 0, {{1, 300, {192, 0, 2, 7}}});
    CCHECK(::sendto(server, r.data(), r.size(), 0, reinterpret_cast<sockaddr*>(&from), fl) == ssize_t(r.size()));
    CCHECK(::recv(client, buf, sizeof buf, 0) == ssize_t(r.size()));

    std::vector<core::DnsEvent> evs;
    for (int i = 0; i < 40 && evs.size() < 2; ++i) {
        auto got = cap.poll();
        evs.insert(evs.end(), got.begin(), got.end());
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(200));   // any duplicate deliveries would arrive by now
    {
        auto more = cap.poll();
        evs.insert(evs.end(), more.begin(), more.end());
    }
    CCHECK(evs.size() == 2);   // exactly one query and one response: loopback duplicates are suppressed
    if (evs.size() == 2) {
        const auto& qe = evs[0];
        const auto& re = evs[1];
        CCHECK(!qe.msg.response && re.msg.response);
        CCHECK(qe.transport == "UDP" && qe.service == "DNS" && qe.dstAddr == "127.0.0.1" && qe.dstPort == 53);
        CCHECK(qe.msg.id == 0xBEEF && qe.msg.questions.size() == 1 && qe.msg.questions[0].name == "psm-test.example");
        CCHECK(qe.pid == getpid() && qe.process == "psmdnsclient");   // attributed to the sending socket's owner
        CCHECK(re.msg.answers.size() == 1 && re.msg.answers[0].data == "192.0.2.7" && re.msg.answers[0].ttl == 300);
        CCHECK(re.time >= qe.time);
        core::DnsTransactionTable tb;
        tb.apply(qe);
        const auto& t = tb.apply(re);
        CCHECK(tb.rows().size() == 1 && t.haveQuery && t.haveResponse && t.rcode == "NOERROR");
        CCHECK(t.latencyMs >= 15.0 && t.latencyMs < 1000.0);   // we delayed the answer by ~20 ms
        CCHECK(t.pid == getpid());
    }
    const auto st = cap.stats();
    CCHECK(st.dnsDecoded == 2 && st.packetsSeen >= 2);
    cap.stop();
    CCHECK(!cap.running());

    int out[2] = {checks, failed};
    ssize_t w = ::write(resultFd, out, sizeof out);
    (void)w;
    return failed ? 1 : 0;
#undef CCHECK
}

static void testLiveCapture() {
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
    CHECK(n == ssize_t(sizeof res));   // the child must report its own check counts: no silent early exit
    g_checks += res[0];
    g_failed += res[1];
    std::printf("  (info) namespace child ran %d checks, %d failed\n", res[0], res[1]);
    CHECK(code == 0);
}

int main() {
    std::printf("addresses..\n");
    testAddressParsing();
    std::printf("/proc/net parsers..\n");
    testProcNetParsers();
    std::printf("IP decode..\n");
    testIpDecode();
    std::printf("DNS parse..\n");
    testDnsParse();
    std::printf("DNS transactions..\n");
    testTransactions();
    std::printf("capture frame decoding..\n");
    testFrameDecoding();
    std::printf("live sockets / interfaces..\n");
    testLiveSockets();
    std::printf("attribution to another process..\n");
    testOtherProcessAttribution();
    testBadRoots();
    testDnsConfigLive();
    std::printf("capture permission error..\n");
    testCapturePermissionError();
    std::printf("live DNS capture (private network namespace)..\n");
    testLiveCapture();
    std::printf("%d checks, %d failed, %d skipped\n", g_checks, g_failed, g_skipped);
    return g_failed == 0 ? 0 : 1;
}
