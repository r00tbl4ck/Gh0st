#pragma once
#include <QHash>
#include <QString>
#include <string>

#include "core/dns.hpp"
#include "core/net.hpp"

namespace psm::ui {

QString formatRate(double bytesPerSecond);            // "1.5 MiB/s"
QString formatEndpoint(const core::SocketInfo& s, bool remote);   // "127.0.0.1:631", "[::1]:22", UNIX path
QString userNameFor(uint32_t uid);                    // passwd name, or the number
QString serviceHint(uint16_t port, bool udp);         // registered service name from the services database ("" if none)
QString dnsPortPurpose(uint16_t port);                // "DNS", "DNS over TLS", "mDNS", "LLMNR" or ""

// IP address -> the name an application asked for, learned only from DNS answers we have observed
// (no lookups of our own are ever made). Lives in the GUI thread.
class DnsNameCache {
public:
    void learn(const core::DnsEvent& response);
    QString lookup(const std::string& ip) const;
    int size() const { return names_.size(); }
    void clear() { names_.clear(); }

private:
    QHash<QString, QString> names_;
};

}  // namespace psm::ui
