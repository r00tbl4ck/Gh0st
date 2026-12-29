#include "core/dns.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <cstdio>

namespace psm::core {

namespace {

uint16_t be16(const uint8_t* p) { return uint16_t((p[0] << 8) | p[1]); }
uint32_t be32(const uint8_t* p) { return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3]; }

// Reads a (possibly compressed) domain name starting at `off`; on success `off` points past the
// name's in-place encoding. Loops and out-of-range pointers are rejected.
bool readName(const uint8_t* m, size_t len, size_t& off, std::string& out) {
    out.clear();
    size_t pos = off, after = 0, total = 0;
    bool jumped = false;
    int jumps = 0;
    for (;;) {
        if (pos >= len) return false;
        const uint8_t c = m[pos];
        if (c == 0) {
            ++pos;
            break;
        }
        if ((c & 0xC0) == 0xC0) {
            if (pos + 1 >= len) return false;
            const size_t ptr = (size_t(c & 0x3f) << 8) | m[pos + 1];
            if (!jumped) {
                after = pos + 2;
                jumped = true;
            }
            if (++jumps > 32 || ptr >= len) return false;
            pos = ptr;
            continue;
        }
        if (c & 0xC0) return false;   // reserved label types
        const size_t l = c;
        if (pos + 1 + l > len) return false;
        total += l + 1;
        if (total > 255) return false;
        for (size_t i = 0; i < l; ++i) {
            const uint8_t b = m[pos + 1 + i];
            if (b == '.' || b == '\\') {
                out.push_back('\\');
                out.push_back(char(b));
            } else if (b < 0x20 || b == 0x7f) {
                char tmp[8];
                std::snprintf(tmp, sizeof tmp, "\\%03u", unsigned(b));
                out += tmp;
            } else {
                out.push_back(char(b));   // bytes >= 0x80 pass through (UTF-8 names in mDNS)
            }
        }
        out.push_back('.');
        pos += 1 + l;
    }
    if (out.empty()) out = ".";
    else out.pop_back();
    off = jumped ? after : pos;
    return true;
}

std::string quoteTxt(const uint8_t* d, size_t len) {
    std::string out;
    size_t pos = 0;
    while (pos < len) {
        const size_t l = d[pos++];
        if (pos + l > len) break;
        if (!out.empty()) out += ' ';
        out += '"';
        for (size_t i = 0; i < l; ++i) {
            const char ch = char(d[pos + i]);
            out += (ch >= 0x20 && ch != 0x7f) ? ch : '?';
        }
        out += '"';
        pos += l;
        if (out.size() > 160) {
            out += "…";
            break;
        }
    }
    return out;
}

std::string rdataText(uint16_t type, const uint8_t* m, size_t len, size_t rdOff, size_t rdLen) {
    const uint8_t* rd = m + rdOff;
    char buf[INET6_ADDRSTRLEN];
    std::string s;
    size_t o;
    switch (type) {
        case 1:
            if (rdLen == 4 && inet_ntop(AF_INET, rd, buf, sizeof buf)) return buf;
            break;
        case 28:
            if (rdLen == 16 && inet_ntop(AF_INET6, rd, buf, sizeof buf)) return buf;
            break;
        case 2: case 5: case 12: case 39:   // NS CNAME PTR DNAME
            o = rdOff;
            if (readName(m, len, o, s)) return s;
            break;
        case 15: {  // MX
            if (rdLen < 3) break;
            o = rdOff + 2;
            if (readName(m, len, o, s)) return std::to_string(be16(rd)) + " " + s;
            break;
        }
        case 33: {  // SRV
            if (rdLen < 7) break;
            o = rdOff + 6;
            if (readName(m, len, o, s))
                return std::to_string(be16(rd)) + " " + std::to_string(be16(rd + 2)) + " " + std::to_string(be16(rd + 4)) + " " + s;
            break;
        }
        case 16:
            return quoteTxt(rd, rdLen);
        case 6: {   // SOA: mname rname serial
            o = rdOff;
            std::string rn;
            if (readName(m, len, o, s) && readName(m, len, o, rn) && o + 4 <= len) return s + " " + rn + " serial " + std::to_string(be32(m + o));
            break;
        }
        default: break;
    }
    return "<" + std::to_string(rdLen) + " bytes>";
}

}  // namespace

const char* dnsTypeName(uint16_t t, std::string& scratch) {
    switch (t) {
        case 1: return "A";
        case 2: return "NS";
        case 5: return "CNAME";
        case 6: return "SOA";
        case 12: return "PTR";
        case 15: return "MX";
        case 16: return "TXT";
        case 28: return "AAAA";
        case 33: return "SRV";
        case 35: return "NAPTR";
        case 39: return "DNAME";
        case 41: return "OPT";
        case 43: return "DS";
        case 46: return "RRSIG";
        case 47: return "NSEC";
        case 48: return "DNSKEY";
        case 64: return "SVCB";
        case 65: return "HTTPS";
        case 250: return "TSIG";
        case 251: return "IXFR";
        case 252: return "AXFR";
        case 255: return "ANY";
        case 257: return "CAA";
        default: scratch = "TYPE" + std::to_string(t); return scratch.c_str();
    }
}

const char* dnsRcodeName(unsigned r, std::string& scratch) {
    switch (r) {
        case 0: return "NOERROR";
        case 1: return "FORMERR";
        case 2: return "SERVFAIL";
        case 3: return "NXDOMAIN";
        case 4: return "NOTIMP";
        case 5: return "REFUSED";
        case 9: return "NOTAUTH";
        default: scratch = "RCODE" + std::to_string(r); return scratch.c_str();
    }
}

std::optional<DnsMessage> parseDnsMessage(const uint8_t* m, size_t len) {
    if (!m || len < 12) return std::nullopt;
    DnsMessage out;
    out.id = be16(m);
    const uint16_t flags = be16(m + 2);
    out.response = (flags & 0x8000) != 0;
    out.opcode = uint8_t((flags >> 11) & 0x0f);
    out.authoritative = (flags & 0x0400) != 0;
    out.truncated = (flags & 0x0200) != 0;
    out.recursionDesired = (flags & 0x0100) != 0;
    out.recursionAvailable = (flags & 0x0080) != 0;
    std::string scratch;
    out.rcode = dnsRcodeName(flags & 0x0f, scratch);
    const unsigned qd = be16(m + 4), an = be16(m + 6);
    out.authorityCount = be16(m + 8);
    out.additionalCount = be16(m + 10);
    if (out.opcode > 5) return std::nullopt;   // not a DNS opcode: very likely not DNS at all
    if (qd > 32) return std::nullopt;

    size_t off = 12;
    for (unsigned i = 0; i < qd; ++i) {
        DnsQuestion q;
        if (!readName(m, len, off, q.name) || off + 4 > len) return std::nullopt;
        q.type = dnsTypeName(be16(m + off), scratch);
        off += 4;   // type + class
        out.questions.push_back(std::move(q));
    }
    if (qd == 0 && an == 0 && out.authorityCount == 0 && out.additionalCount == 0 && len <= 12) return std::nullopt;

    for (unsigned i = 0; i < an && i < 256; ++i) {
        DnsRecord r;
        if (!readName(m, len, off, r.name) || off + 10 > len) {
            out.partial = true;
            break;
        }
        const uint16_t type = be16(m + off);
        r.ttl = be32(m + off + 4);
        const size_t rdLen = be16(m + off + 8);
        off += 10;
        if (off + rdLen > len) {
            out.partial = true;
            break;
        }
        r.type = dnsTypeName(type, scratch);
        r.data = rdataText(type, m, len, off, rdLen);
        off += rdLen;
        if (type != 41) out.answers.push_back(std::move(r));
    }
    if (out.answers.size() < an && !out.partial && an <= 256) out.partial = true;
    return out;
}

// ---- transactions ---------------------------------------------------------

namespace {
std::string pairKey(const std::string& transport, uint16_t id, const std::string& client, uint16_t cport,
                    const std::string& server, uint16_t sport) {
    return transport + '|' + std::to_string(id) + '|' + client + ':' + std::to_string(cport) + '|' + server + ':' +
           std::to_string(sport);
}
}  // namespace

void DnsTransactionTable::clear() {
    rows_.clear();
    latest_.clear();
    firstSeq_ = nextSeq_ = 0;
}

const DnsTransaction& DnsTransactionTable::apply(const DnsEvent& e) {
    const bool resp = e.msg.response;
    const std::string& client = resp ? e.dstAddr : e.srcAddr;
    const std::string& server = resp ? e.srcAddr : e.dstAddr;
    const uint16_t cport = resp ? e.dstPort : e.srcPort;
    const uint16_t sport = resp ? e.srcPort : e.dstPort;
    const bool matchable = e.service != "mDNS";   // multicast answers do not belong to a single query
    const std::string key = pairKey(e.transport, e.msg.id, client, cport, server, sport);

    DnsTransaction* t = nullptr;
    if (matchable) {
        auto it = latest_.find(key);
        if (it != latest_.end() && it->second >= firstSeq_) {
            DnsTransaction& cand = rows_[size_t(it->second - firstSeq_)];
            if (!resp && cand.haveQuery && !cand.haveResponse) {
                ++cand.retries;   // retransmission of a still-unanswered query
                return cand;
            }
            if (resp && cand.haveQuery && !cand.haveResponse) t = &cand;
        }
    }

    if (!t) {
        DnsTransaction n;
        n.seq = nextSeq_++;
        n.transport = e.transport;
        n.service = e.service;
        n.client = client;
        n.server = server;
        n.clientPort = cport;
        n.serverPort = sport;
        n.dnsId = e.msg.id;
        n.ifname = e.ifname;
        if (!e.msg.questions.empty()) {
            n.qname = e.msg.questions[0].name;
            n.qtype = e.msg.questions[0].type;
        } else if (!e.msg.answers.empty()) {
            n.qname = e.msg.answers[0].name;
            n.qtype = e.msg.answers[0].type;
        }
        rows_.push_back(std::move(n));
        t = &rows_.back();
        latest_[key] = t->seq;
    }

    if (resp) {
        t->haveResponse = true;
        t->responseTime = e.time;
        t->rcode = e.msg.rcode;
        t->answers = e.msg.answers;
        t->truncated = e.msg.truncated;
        if (t->haveQuery) t->latencyMs = std::max(0.0, (t->responseTime - t->queryTime) * 1000.0);
        if (t->pid == 0 && e.pid != 0) {
            t->pid = e.pid;
            t->process = e.process;
        }
    } else {
        t->haveQuery = true;
        t->queryTime = e.time;
        t->pid = e.pid;
        t->process = e.process;
    }

    while (rows_.size() > max_) {
        const DnsTransaction& f = rows_.front();
        const std::string k = pairKey(f.transport, f.dnsId, f.client, f.clientPort, f.server, f.serverPort);
        auto it = latest_.find(k);
        if (it != latest_.end() && it->second == f.seq) latest_.erase(it);
        rows_.pop_front();
        ++firstSeq_;
    }
    return *t;
}

}  // namespace psm::core
