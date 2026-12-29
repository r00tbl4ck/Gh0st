#include "ui/net_util.hpp"

#include <netdb.h>
#include <pwd.h>

#include "core/format.hpp"

namespace psm::ui {

QString formatRate(double bps) {
    if (bps < 1) return "0 B/s";
    return QString::fromStdString(core::formatBytes(uint64_t(bps))) + "/s";
}

QString formatEndpoint(const core::SocketInfo& s, bool remote) {
    if (s.proto == core::SockProto::Unix) return remote ? QString() : QString::fromStdString(s.localAddr);
    const std::string& a = remote ? s.remoteAddr : s.localAddr;
    const uint16_t p = remote ? s.remotePort : s.localPort;
    if (s.proto == core::SockProto::Raw) return remote ? QString::fromStdString(a) : QString("%1 (IP protocol %2)").arg(QString::fromStdString(a)).arg(p);
    const QString addr = QString::fromStdString(a);
    const bool v6 = a.find(':') != std::string::npos;
    return (v6 ? "[" + addr + "]" : addr) + ":" + QString::number(p);
}

QString userNameFor(uint32_t uid) {
    static QHash<uint32_t, QString> cache;
    auto it = cache.find(uid);
    if (it != cache.end()) return *it;
    QString n = QString::number(uid);
    if (const passwd* pw = getpwuid(uid)) n = QString::fromLocal8Bit(pw->pw_name);
    cache.insert(uid, n);
    return n;
}

QString serviceHint(uint16_t port, bool udp) {
    static QHash<quint32, QString> cache;
    const quint32 key = quint32(port) | (udp ? 0x10000u : 0u);
    auto it = cache.find(key);
    if (it != cache.end()) return *it;
    QString out;
    servent se{}, *res = nullptr;
    char buf[1024];
    if (getservbyport_r(htons(port), udp ? "udp" : "tcp", &se, buf, sizeof buf, &res) == 0 && res) out = QString::fromLocal8Bit(se.s_name);
    cache.insert(key, out);
    return out;
}

QString dnsPortPurpose(uint16_t port) {
    switch (port) {
        case 53: return "DNS";
        case 853: return "DNS over TLS";
        case 5353: return "mDNS";
        case 5355: return "LLMNR";
        default: return {};
    }
}

void DnsNameCache::learn(const core::DnsEvent& e) {
    if (!e.msg.response || e.msg.rcode != "NOERROR") return;
    const QString asked = e.msg.questions.empty() ? QString() : QString::fromStdString(e.msg.questions[0].name);
    for (const auto& r : e.msg.answers) {
        if (r.type != "A" && r.type != "AAAA") continue;
        const QString name = asked.isEmpty() ? QString::fromStdString(r.name) : asked;   // prefer what the application asked for
        if (names_.size() > 8192) names_.clear();
        names_.insert(QString::fromStdString(r.data), name);
    }
}

QString DnsNameCache::lookup(const std::string& ip) const { return names_.value(QString::fromStdString(ip)); }

}  // namespace psm::ui
