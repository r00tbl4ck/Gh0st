#include "platform/linux/net_parse.hpp"

#include <arpa/inet.h>

#include <cstdlib>
#include <cstring>
#include <sstream>

namespace psm::platform {

namespace {

bool parseHex32(std::string_view s, uint32_t& out) {
    if (s.size() != 8) return false;
    uint32_t v = 0;
    for (char c : s) {
        int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return false;
        v = (v << 4) | uint32_t(d);
    }
    out = v;
    return true;
}

bool parseHexU64(std::string_view s, uint64_t& out) {
    if (s.empty() || s.size() > 16) return false;
    uint64_t v = 0;
    for (char c : s) {
        int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return false;
        v = (v << 4) | uint64_t(d);
    }
    out = v;
    return true;
}

std::vector<std::string_view> splitWs(std::string_view line) {
    std::vector<std::string_view> f;
    size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
        size_t j = i;
        while (j < line.size() && line[j] != ' ' && line[j] != '\t') ++j;
        if (j > i) f.push_back(line.substr(i, j - i));
        i = j;
    }
    return f;
}

// "ADDR:PORT"
bool parseEndpoint(std::string_view s, std::string& addr, uint16_t& port) {
    const size_t colon = s.rfind(':');
    if (colon == std::string_view::npos) return false;
    uint64_t p;
    if (!parseHexU64(s.substr(colon + 1), p) || p > 0xffff) return false;
    addr = procHexToAddress(s.substr(0, colon));
    if (addr.empty()) return false;
    port = uint16_t(p);
    return true;
}

uint64_t dec(std::string_view s) { return std::strtoull(std::string(s).c_str(), nullptr, 10); }

std::string trim(std::string s) {
    const char* ws = " \t\r\n";
    const size_t a = s.find_first_not_of(ws);
    if (a == std::string::npos) return "";
    return s.substr(a, s.find_last_not_of(ws) - a + 1);
}

}  // namespace

std::string procHexToAddress(std::string_view hex) {
    uint8_t bytes[16];
    char buf[INET6_ADDRSTRLEN];
    if (hex.size() == 8) {
        uint32_t w;
        if (!parseHex32(hex, w)) return "";
        std::memcpy(bytes, &w, 4);   // the kernel prints the in-memory word: copying it back restores network order
        return inet_ntop(AF_INET, bytes, buf, sizeof buf) ? buf : "";
    }
    if (hex.size() == 32) {
        for (int i = 0; i < 4; ++i) {
            uint32_t w;
            if (!parseHex32(hex.substr(size_t(i) * 8, 8), w)) return "";
            std::memcpy(bytes + i * 4, &w, 4);
        }
        return inet_ntop(AF_INET6, bytes, buf, sizeof buf) ? buf : "";
    }
    return "";
}

core::BindScope classifyBind(const std::string& a) {
    if (a.empty()) return core::BindScope::NotApplicable;
    if (a == "0.0.0.0" || a == "::" || a == "::ffff:0.0.0.0") return core::BindScope::AllInterfaces;
    if (a == "::1" || a.rfind("127.", 0) == 0 || a.rfind("::ffff:127.", 0) == 0) return core::BindScope::Loopback;
    // 224.0.0.0/4 and ff00::/8 (also as IPv4-mapped).
    if (a.size() >= 2 && (a.compare(0, 2, "ff") == 0 || a.compare(0, 2, "FF") == 0) && a.find(':') != std::string::npos) return core::BindScope::Multicast;
    if (a.find(':') == std::string::npos) {
        const int first = std::atoi(a.c_str());
        if (first >= 224 && first <= 239) return core::BindScope::Multicast;
    }
    return core::BindScope::Specific;
}

const char* tcpStateName(unsigned st) {
    switch (st) {
        case 0x01: return "ESTABLISHED";
        case 0x02: return "SYN_SENT";
        case 0x03: return "SYN_RECV";
        case 0x04: return "FIN_WAIT1";
        case 0x05: return "FIN_WAIT2";
        case 0x06: return "TIME_WAIT";
        case 0x07: return "CLOSE";
        case 0x08: return "CLOSE_WAIT";
        case 0x09: return "LAST_ACK";
        case 0x0A: return "LISTEN";
        case 0x0B: return "CLOSING";
        case 0x0C: return "NEW_SYN_RECV";
        default: return "UNKNOWN";
    }
}

std::vector<core::SocketInfo> parseProcNetInet(std::string_view text, core::SockProto proto, bool ipv6) {
    std::vector<core::SocketInfo> out;
    size_t pos = 0;
    bool header = true;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string_view::npos) eol = text.size();
        std::string_view line = text.substr(pos, eol - pos);
        pos = eol + 1;
        if (header) {   // first line is the column titles
            header = false;
            continue;
        }
        auto f = splitWs(line);
        if (f.size() < 10) continue;
        core::SocketInfo s;
        s.proto = proto;
        s.ipv6 = ipv6;
        if (!parseEndpoint(f[1], s.localAddr, s.localPort)) continue;
        if (!parseEndpoint(f[2], s.remoteAddr, s.remotePort)) continue;
        uint64_t st;
        if (!parseHexU64(f[3], st)) continue;
        const size_t q = f[4].find(':');
        if (q != std::string_view::npos) {
            uint64_t tx = 0, rx = 0;
            parseHexU64(f[4].substr(0, q), tx);
            parseHexU64(f[4].substr(q + 1), rx);
            s.txQueue = uint32_t(tx);
            s.rxQueue = uint32_t(rx);
        }
        s.uid = uint32_t(dec(f[7]));
        s.inode = dec(f[9]);

        if (proto == core::SockProto::Tcp) {
            s.state = tcpStateName(unsigned(st));
            s.listening = st == 0x0A;
            if (s.listening) s.scope = classifyBind(s.localAddr);
        } else if (proto == core::SockProto::Raw) {
            s.state = st == 0x01 ? "CONNECTED" : "UNCONNECTED";   // localPort holds the IP protocol number
        } else {   // UDP, UDP-Lite
            const bool connected = st == 0x01;
            s.state = connected ? "CONNECTED" : "UNCONNECTED";
            s.bound = !connected && s.localPort != 0;
            if (s.bound) s.scope = classifyBind(s.localAddr);
        }
        out.push_back(std::move(s));
    }
    return out;
}

std::vector<core::SocketInfo> parseProcNetUnix(std::string_view text) {
    std::vector<core::SocketInfo> out;
    size_t pos = 0;
    bool header = true;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string_view::npos) eol = text.size();
        std::string_view line = text.substr(pos, eol - pos);
        pos = eol + 1;
        if (header) {
            header = false;
            continue;
        }
        // Num RefCount Protocol Flags Type St Inode [Path] -- the path may contain spaces, so keep the tail whole.
        std::string_view rest = line;
        std::vector<std::string_view> f;
        for (int i = 0; i < 7; ++i) {
            size_t a = rest.find_first_not_of(" \t");
            if (a == std::string_view::npos) break;
            rest.remove_prefix(a);
            size_t b = rest.find_first_of(" \t");
            f.push_back(rest.substr(0, b));
            rest = b == std::string_view::npos ? std::string_view{} : rest.substr(b);
        }
        if (f.size() < 7) continue;
        uint64_t flags, type, st;
        if (!parseHexU64(f[3], flags) || !parseHexU64(f[4], type) || !parseHexU64(f[5], st)) continue;
        core::SocketInfo s;
        s.proto = core::SockProto::Unix;
        s.inode = dec(f[6]);
        switch (type) {
            case 1: s.sockType = "stream"; break;
            case 2: s.sockType = "dgram"; break;
            case 5: s.sockType = "seqpacket"; break;
            default: s.sockType = "type " + std::to_string(type);
        }
        s.listening = (flags & 0x10000) != 0;   // __SO_ACCEPTCON
        if (s.listening) s.state = "LISTENING";
        else if (st == 3) s.state = "CONNECTED";
        else if (st == 2) s.state = "CONNECTING";
        else if (st == 4) s.state = "DISCONNECTING";
        else s.state = "UNCONNECTED";
        size_t a = rest.find_first_not_of(" \t");
        if (a != std::string_view::npos) {
            std::string path(rest.substr(a));
            while (!path.empty() && (path.back() == '\r' || path.back() == ' ')) path.pop_back();
            for (char& c : path)
                if (c == '\0') c = '@';
            s.localAddr = std::move(path);
        }
        out.push_back(std::move(s));
    }
    return out;
}

std::vector<NetDevEntry> parseNetDev(std::string_view text) {
    std::vector<NetDevEntry> out;
    size_t pos = 0;
    int lineNo = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string_view::npos) eol = text.size();
        std::string_view line = text.substr(pos, eol - pos);
        pos = eol + 1;
        if (++lineNo <= 2) continue;   // two header lines
        const size_t colon = line.find(':');
        if (colon == std::string_view::npos) continue;
        NetDevEntry e;
        e.name = trim(std::string(line.substr(0, colon)));
        auto f = splitWs(line.substr(colon + 1));
        if (e.name.empty() || f.size() < 16) continue;
        e.rxBytes = dec(f[0]);
        e.rxPackets = dec(f[1]);
        e.rxErrors = dec(f[2]);
        e.rxDropped = dec(f[3]);
        e.txBytes = dec(f[8]);
        e.txPackets = dec(f[9]);
        e.txErrors = dec(f[10]);
        e.txDropped = dec(f[11]);
        out.push_back(std::move(e));
    }
    return out;
}

void parseResolvConf(std::string_view text, core::DnsConfig& out) {
    std::istringstream in{std::string(text)};
    std::string line;
    while (std::getline(in, line)) {
        const size_t c = line.find_first_of("#;");
        if (c != std::string::npos) line.erase(c);
        std::istringstream ls(line);
        std::string key;
        if (!(ls >> key)) continue;
        std::string v;
        if (key == "nameserver") {
            if (ls >> v) out.nameservers.push_back(v);
        } else if (key == "search" || key == "domain") {
            if (key == "domain") out.searchDomains.clear();   // the last of search/domain wins, per resolv.conf(5)
            while (ls >> v) out.searchDomains.push_back(v);
        } else if (key == "options") {
            while (ls >> v) out.options.push_back(v);
        }
    }
}

std::string parseNsswitchHosts(std::string_view text) {
    std::istringstream in{std::string(text)};
    std::string line;
    while (std::getline(in, line)) {
        const size_t c = line.find('#');
        if (c != std::string::npos) line.erase(c);
        line = trim(line);
        if (line.rfind("hosts:", 0) == 0) return trim(line.substr(6));
    }
    return "";
}

}  // namespace psm::platform
