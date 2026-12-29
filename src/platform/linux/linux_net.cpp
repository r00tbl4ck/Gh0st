#include "platform/linux/linux_net.hpp"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <map>

#include "platform/linux/net_parse.hpp"
#include "platform/linux/procfs.hpp"

namespace psm::core {

const char* sockProtoName(SockProto p, bool v6) {
    switch (p) {
        case SockProto::Tcp: return v6 ? "TCP6" : "TCP";
        case SockProto::Udp: return v6 ? "UDP6" : "UDP";
        case SockProto::UdpLite: return v6 ? "UDPLite6" : "UDPLite";
        case SockProto::Raw: return v6 ? "RAW6" : "RAW";
        case SockProto::Unix: return "UNIX";
    }
    return "?";
}

const char* bindScopeName(BindScope s) {
    switch (s) {
        case BindScope::Loopback: return "Loopback only";
        case BindScope::AllInterfaces: return "All interfaces";
        case BindScope::Multicast: return "Multicast group";
        case BindScope::Specific: return "Specific address";
        default: return "";
    }
}

std::unique_ptr<INetworkSampler> createNetworkSampler() { return std::make_unique<platform::LinuxNetSampler>(); }

}  // namespace psm::core

namespace psm::platform {

namespace {

std::string readTrim(const std::string& path) {
    auto t = readFile(path, 4096);
    if (!t) return "";
    while (!t->empty() && (t->back() == '\n' || t->back() == ' ' || t->back() == '\0')) t->pop_back();
    return *t;
}

std::string uevent(const std::string& text, const char* key) {
    const std::string k = std::string(key) + "=";
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string::npos) eol = text.size();
        if (text.compare(pos, k.size(), k) == 0) return text.substr(pos + k.size(), eol - pos - k.size());
        pos = eol + 1;
    }
    return "";
}

bool exists(const std::string& p) {
    struct stat st{};
    return ::stat(p.c_str(), &st) == 0;
}

std::string classify(const std::string& name, const std::string& dir, bool loopback) {
    if (loopback) return "Loopback";
    const std::string ue = [&] { auto t = readFile(dir + "/uevent", 4096); return t ? *t : std::string(); }();
    const std::string devtype = uevent(ue, "DEVTYPE");
    if (devtype == "wlan" || exists(dir + "/wireless") || exists(dir + "/phy80211")) return "Wi-Fi";
    if (devtype == "bridge") return "Bridge";
    if (devtype == "vlan") return "VLAN";
    if (devtype == "bond") return "Bond";
    if (devtype == "wwan") return "Mobile broadband";
    const int arphrd = std::atoi(readTrim(dir + "/type").c_str());
    switch (arphrd) {
        case 768: case 769: case 776: case 778: case 823: return "Tunnel";
        case 65534: return "Tunnel (tun / WireGuard)";
        default: break;
    }
    if (name.rfind("veth", 0) == 0) return "Virtual Ethernet (veth)";
    if (exists(dir + "/tun_flags")) return "Tunnel (tun/tap)";
    char link[512];
    const ssize_t n = ::readlink(dir.c_str(), link, sizeof link - 1);   // /sys/class/net/<n> -> .../devices/virtual/net/<n>
    if (n > 0) {
        link[n] = 0;
        if (std::strstr(link, "/virtual/")) return "Virtual";
    }
    if (arphrd == 1) return "Ethernet";
    return "Other (ARPHRD " + std::to_string(arphrd) + ")";
}

double nowEpoch() {
    timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    return double(ts.tv_sec) + double(ts.tv_nsec) / 1e9;
}

}  // namespace

LinuxNetSampler::LinuxNetSampler(std::string procRoot, std::string sysRoot)
    : proc_(std::move(procRoot)), sys_(std::move(sysRoot)), owners_(proc_) {}

core::NetSnapshotPtr LinuxNetSampler::sample(unsigned parts) {
    auto t0 = std::chrono::steady_clock::now();
    auto out = std::make_shared<core::NetSnapshot>();
    out->parts = parts;
    out->timestamp = nowEpoch();
    if (parts & core::NetIfaces) sampleInterfaces(*out);
    if (parts & core::NetSockets) sampleSockets(*out);
    out->sampleCostMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    return out;
}

void LinuxNetSampler::sampleInterfaces(core::NetSnapshot& out) {
    const auto now = std::chrono::steady_clock::now();
    const double dt = havePrev_ ? std::chrono::duration<double>(now - prevTime_).count() : 0.0;
    out.first = !havePrev_;
    out.intervalSec = dt;

    auto dev = readFile(proc_ + "/net/dev");
    if (!dev) {
        out.warnings.push_back("cannot read " + proc_ + "/net/dev: " + std::strerror(errno));
        return;
    }
    std::map<std::string, core::InterfaceInfo> byName;
    for (const NetDevEntry& e : parseNetDev(*dev)) {
        core::InterfaceInfo i;
        i.name = e.name;
        i.rxBytes = e.rxBytes; i.txBytes = e.txBytes;
        i.rxPackets = e.rxPackets; i.txPackets = e.txPackets;
        i.rxErrors = e.rxErrors; i.txErrors = e.txErrors;
        i.rxDropped = e.rxDropped; i.txDropped = e.txDropped;
        byName[e.name] = std::move(i);
    }

    // Flags and addresses.
    ifaddrs* ifa = nullptr;
    if (getifaddrs(&ifa) == 0) {
        for (ifaddrs* a = ifa; a; a = a->ifa_next) {
            auto it = byName.find(a->ifa_name);
            if (it == byName.end()) continue;
            core::InterfaceInfo& i = it->second;
            i.up = a->ifa_flags & IFF_UP;
            i.running = a->ifa_flags & IFF_RUNNING;
            i.loopback = a->ifa_flags & IFF_LOOPBACK;
            if (!a->ifa_addr) continue;
            const int fam = a->ifa_addr->sa_family;
            if (fam != AF_INET && fam != AF_INET6) continue;
            core::IfAddress ad;
            char buf[INET6_ADDRSTRLEN];
            auto prefixOf = [](const uint8_t* m, int n) {
                int bits = 0;
                for (int k = 0; k < n; ++k)
                    for (int b = 7; b >= 0 && (m[k] >> b & 1); --b) ++bits;
                return bits;
            };
            if (fam == AF_INET) {
                auto* sa = reinterpret_cast<sockaddr_in*>(a->ifa_addr);
                inet_ntop(AF_INET, &sa->sin_addr, buf, sizeof buf);
                ad.addr = buf;
                if (a->ifa_netmask) ad.prefix = prefixOf(reinterpret_cast<const uint8_t*>(&reinterpret_cast<sockaddr_in*>(a->ifa_netmask)->sin_addr), 4);
            } else {
                auto* sa = reinterpret_cast<sockaddr_in6*>(a->ifa_addr);
                inet_ntop(AF_INET6, &sa->sin6_addr, buf, sizeof buf);
                ad.addr = buf;
                ad.ipv6 = true;
                if (a->ifa_netmask) ad.prefix = prefixOf(reinterpret_cast<const uint8_t*>(&reinterpret_cast<sockaddr_in6*>(a->ifa_netmask)->sin6_addr), 16);
                ad.scope = IN6_IS_ADDR_LINKLOCAL(&sa->sin6_addr) ? "link" : IN6_IS_ADDR_LOOPBACK(&sa->sin6_addr) ? "host" : "global";
            }
            i.addrs.push_back(std::move(ad));
        }
        freeifaddrs(ifa);
    } else {
        out.warnings.push_back(std::string("getifaddrs failed: ") + std::strerror(errno));
    }

    for (auto& [name, i] : byName) {
        const std::string dir = sys_ + "/class/net/" + name;
        i.index = int(if_nametoindex(name.c_str()));
        i.operState = readTrim(dir + "/operstate");
        if (i.operState.empty()) i.operState = i.up ? "unknown" : "down";
        i.mtu = std::atoi(readTrim(dir + "/mtu").c_str());
        i.mac = readTrim(dir + "/address");
        if (i.mac == "00:00:00:00:00:00" && !i.loopback) i.mac.clear();
        const std::string sp = readTrim(dir + "/speed");   // reading it on a down link fails with EINVAL: stays -1
        if (!sp.empty()) {
            const long long v = std::atoll(sp.c_str());
            if (v > 0) i.speedMbps = v;
        }
        i.duplex = readTrim(dir + "/duplex");
        if (i.duplex == "unknown") i.duplex.clear();
        i.type = classify(name, dir, i.loopback);

        auto p = prev_.find(name);
        if (p != prev_.end() && dt > 0) {
            if (i.rxBytes >= p->second.rx) i.rxRate = double(i.rxBytes - p->second.rx) / dt;   // counter reset -> 0
            if (i.txBytes >= p->second.tx) i.txRate = double(i.txBytes - p->second.tx) / dt;
        }
    }
    prev_.clear();
    for (auto& [name, i] : byName) {
        prev_[name] = {i.rxBytes, i.txBytes};
        out.ifaces.push_back(std::move(i));
    }
    prevTime_ = now;
    havePrev_ = true;
}

void LinuxNetSampler::sampleSockets(core::NetSnapshot& out) {
    struct Src { const char* file; core::SockProto proto; bool v6; bool optional; };
    const Src srcs[] = {
        {"/net/tcp", core::SockProto::Tcp, false, false},       {"/net/tcp6", core::SockProto::Tcp, true, true},
        {"/net/udp", core::SockProto::Udp, false, false},       {"/net/udp6", core::SockProto::Udp, true, true},
        {"/net/udplite", core::SockProto::UdpLite, false, true}, {"/net/udplite6", core::SockProto::UdpLite, true, true},
        {"/net/raw", core::SockProto::Raw, false, true},         {"/net/raw6", core::SockProto::Raw, true, true},
    };
    for (const Src& s : srcs) {
        auto txt = readFile(proc_ + s.file, 16u << 20);
        if (!txt) {
            // IPv6 / UDP-Lite / raw tables are legitimately absent on kernels without them.
            if (!(s.optional && errno == ENOENT)) out.warnings.push_back("cannot read " + proc_ + s.file + ": " + std::strerror(errno));
            continue;
        }
        auto v = parseProcNetInet(*txt, s.proto, s.v6);
        out.sockets.insert(out.sockets.end(), std::make_move_iterator(v.begin()), std::make_move_iterator(v.end()));
    }
    if (auto txt = readFile(proc_ + "/net/unix", 16u << 20)) {
        auto v = parseProcNetUnix(*txt);
        out.sockets.insert(out.sockets.end(), std::make_move_iterator(v.begin()), std::make_move_iterator(v.end()));
    } else if (errno != ENOENT) {
        out.warnings.push_back("cannot read " + proc_ + "/net/unix: " + std::strerror(errno));
    }

    auto scan = owners_.scanAll();
    out.processesScanned = scan.scanned;
    out.processesDenied = scan.denied;
    for (auto& s : out.sockets) {
        if (s.inode == 0) continue;
        auto it = scan.byInode.find(s.inode);
        if (it == scan.byInode.end()) continue;
        s.pid = it->second.pid;
        s.process = it->second.comm;
        s.ownerCount = it->second.count;
    }
}

core::DnsConfig LinuxNetSampler::dnsConfig() {
    core::DnsConfig c;
    c.resolvConfPath = "/etc/resolv.conf";
    int err = 0;
    if (auto l = readLink(c.resolvConfPath, &err)) c.resolvConfTarget = *l;
    if (auto t = readFile(c.resolvConfPath, 1u << 16)) {
        c.resolvConfReadable = true;
        parseResolvConf(*t, c);
    }
    c.localStub = !c.nameservers.empty() &&
                  std::all_of(c.nameservers.begin(), c.nameservers.end(), [](const std::string& n) {
                      return classifyBind(n) == core::BindScope::Loopback;
                  });
    // systemd-resolved keeps the real upstream servers here while resolv.conf points at its 127.0.0.53 stub.
    for (const char* up : {"/run/systemd/resolve/resolv.conf"}) {
        if (auto t = readFile(up, 1u << 16)) {
            core::DnsConfig u;
            parseResolvConf(*t, u);
            if (!u.nameservers.empty()) {
                c.upstreamServers = u.nameservers;
                c.upstreamSource = up;
                break;
            }
        }
    }
    if (auto t = readFile("/etc/nsswitch.conf", 1u << 16)) c.hostsOrder = parseNsswitchHosts(*t);
    return c;
}

}  // namespace psm::platform
