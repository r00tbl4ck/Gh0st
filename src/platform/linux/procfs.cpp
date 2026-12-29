#include "platform/linux/procfs.hpp"

#include <unistd.h>

#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <algorithm>

namespace psm::platform {

namespace {

std::vector<std::string_view> splitWs(std::string_view s) {
    std::vector<std::string_view> out;
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n')) ++i;
        size_t j = i;
        while (j < s.size() && s[j] != ' ' && s[j] != '\t' && s[j] != '\n') ++j;
        if (j > i) out.push_back(s.substr(i, j - i));
        i = j;
    }
    return out;
}

template <class T>
bool toNum(std::string_view s, T& out) {
    auto r = std::from_chars(s.data(), s.data() + s.size(), out);
    return r.ec == std::errc() && r.ptr == s.data() + s.size();
}

bool toDouble(std::string_view s, double& out) {
    // std::from_chars<double> is available in GCC 11+, but strtod keeps older toolchains happy.
    std::string tmp(s);
    char* end = nullptr;
    out = std::strtod(tmp.c_str(), &end);
    return end != tmp.c_str();
}

}  // namespace

std::optional<std::string> readFile(const std::string& path, std::size_t maxBytes) {
    FILE* f = std::fopen(path.c_str(), "re");
    if (!f) return std::nullopt;
    std::string out;
    char buf[8192];
    while (out.size() < maxBytes) {
        size_t n = std::fread(buf, 1, sizeof buf, f);
        if (n == 0) break;
        out.append(buf, n);
    }
    bool err = std::ferror(f) != 0;
    std::fclose(f);
    if (err) return std::nullopt;
    return out;
}

std::optional<std::string> readLink(const std::string& path, int* errOut) {
    char buf[4096];
    ssize_t n = ::readlink(path.c_str(), buf, sizeof buf);
    if (n < 0) {
        if (errOut) *errOut = errno;
        return std::nullopt;
    }
    return std::string(buf, static_cast<size_t>(n));
}

std::optional<CpuSnapshot> parseProcStat(std::string_view text) {
    CpuSnapshot snap;
    bool haveTotal = false;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string_view::npos) eol = text.size();
        std::string_view line = text.substr(pos, eol - pos);
        pos = eol + 1;
        auto tok = splitWs(line);
        if (tok.empty()) continue;
        if (tok[0].substr(0, 3) == "cpu") {
            if (tok.size() < 5) continue;
            CpuTimes t;
            uint64_t* f[] = {&t.user, &t.nice, &t.system, &t.idle, &t.iowait, &t.irq, &t.softirq, &t.steal};
            for (size_t i = 0; i < 8 && i + 1 < tok.size(); ++i) toNum(tok[i + 1], *f[i]);
            if (tok[0] == "cpu") {
                snap.total = t;
                haveTotal = true;
            } else {
                snap.cores.push_back(t);
            }
        } else if (tok[0] == "btime" && tok.size() >= 2) {
            toNum(tok[1], snap.bootTime);
        }
    }
    if (!haveTotal) return std::nullopt;
    return snap;
}

double cpuUsagePercent(const CpuTimes& prev, const CpuTimes& cur) {
    uint64_t dt = cur.total() >= prev.total() ? cur.total() - prev.total() : 0;
    if (dt == 0) return 0;
    uint64_t di = cur.idleAll() >= prev.idleAll() ? cur.idleAll() - prev.idleAll() : 0;
    if (di > dt) di = dt;
    return 100.0 * static_cast<double>(dt - di) / static_cast<double>(dt);
}

std::optional<core::MemInfo> parseMemInfo(std::string_view text) {
    core::MemInfo m;
    bool haveTotal = false, haveAvail = false;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string_view::npos) eol = text.size();
        std::string_view line = text.substr(pos, eol - pos);
        pos = eol + 1;
        size_t colon = line.find(':');
        if (colon == std::string_view::npos) continue;
        std::string_view key = line.substr(0, colon);
        auto tok = splitWs(line.substr(colon + 1));
        if (tok.empty()) continue;
        uint64_t v = 0;
        if (!toNum(tok[0], v)) continue;
        if (key == "MemTotal") { m.totalKb = v; haveTotal = true; }
        else if (key == "MemFree") m.freeKb = v;
        else if (key == "MemAvailable") { m.availableKb = v; haveAvail = true; }
        else if (key == "Buffers") m.buffersKb = v;
        else if (key == "Cached") m.cachedKb = v;
        else if (key == "SReclaimable") m.sreclaimableKb = v;
        else if (key == "Shmem") m.shmemKb = v;
        else if (key == "SwapTotal") m.swapTotalKb = v;
        else if (key == "SwapFree") m.swapFreeKb = v;
    }
    if (!haveTotal) return std::nullopt;
    if (!haveAvail) m.availableKb = m.freeKb + m.buffersKb + m.cachedKb;  // pre-3.14 kernels
    return m;
}

std::optional<core::LoadAvg> parseLoadAvg(std::string_view text) {
    auto tok = splitWs(text);
    if (tok.size() < 4) return std::nullopt;
    core::LoadAvg l;
    if (!toDouble(tok[0], l.one) || !toDouble(tok[1], l.five) || !toDouble(tok[2], l.fifteen)) return std::nullopt;
    size_t slash = tok[3].find('/');
    if (slash != std::string_view::npos) {
        toNum(tok[3].substr(0, slash), l.runnable);
        toNum(tok[3].substr(slash + 1), l.totalTasks);
    }
    return l;
}

std::optional<double> parseUptime(std::string_view text) {
    auto tok = splitWs(text);
    double v;
    if (tok.empty() || !toDouble(tok[0], v)) return std::nullopt;
    return v;
}

std::optional<ProcStat> parseProcPidStat(std::string_view s) {
    size_t lp = s.find('(');
    size_t rp = s.rfind(')');
    if (lp == std::string_view::npos || rp == std::string_view::npos || rp < lp) return std::nullopt;
    ProcStat p;
    if (!toNum(std::string_view(s.data(), lp > 0 ? lp - 1 : 0), p.pid)) return std::nullopt;
    p.comm = std::string(s.substr(lp + 1, rp - lp - 1));
    auto f = splitWs(s.substr(rp + 1));
    // f[0] is field 3 (state); field n is f[n-3].
    if (f.size() < 22) return std::nullopt;
    p.state = f[0].empty() ? '?' : f[0][0];
    bool ok = toNum(f[1], p.ppid) && toNum(f[11], p.utime) && toNum(f[12], p.stime) &&
              toNum(f[15], p.priority) && toNum(f[16], p.nice) && toNum(f[17], p.threads) &&
              toNum(f[19], p.startTicks) && toNum(f[20], p.vsize) && toNum(f[21], p.rssPages);
    if (!ok) return std::nullopt;
    if (f.size() > 38) {  // fields 39..41: processor, rt_priority, policy
        toNum(f[36], p.processor);
        toNum(f[37], p.rtPriority);
        toNum(f[38], p.policy);
    }
    return p;
}

std::optional<StatM> parseStatM(std::string_view text) {
    auto t = splitWs(text);
    StatM m;
    if (t.size() < 3 || !toNum(t[0], m.sizePages) || !toNum(t[1], m.residentPages) || !toNum(t[2], m.sharedPages))
        return std::nullopt;
    return m;
}

std::string cmdlineToString(std::string_view raw) {
    std::string out(raw);
    while (!out.empty() && out.back() == '\0') out.pop_back();
    for (char& c : out)
        if (c == '\0') c = ' ';
    return out;
}

std::map<std::string, std::string> parseKeyValue(std::string_view text) {
    std::map<std::string, std::string> out;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string_view::npos) eol = text.size();
        std::string_view line = text.substr(pos, eol - pos);
        pos = eol + 1;
        size_t colon = line.find(':');
        if (colon == std::string_view::npos) continue;
        std::string_view v = line.substr(colon + 1);
        while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
        while (!v.empty() && (v.back() == ' ' || v.back() == '\t' || v.back() == '\r')) v.remove_suffix(1);
        out[std::string(line.substr(0, colon))] = std::string(v);
    }
    return out;
}

std::vector<std::string> capabilityNames(uint64_t mask) {
    static const char* names[] = {
        "chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid", "setpcap",
        "linux_immutable", "net_bind_service", "net_broadcast", "net_admin", "net_raw", "ipc_lock", "ipc_owner",
        "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct", "sys_admin", "sys_boot", "sys_nice",
        "sys_resource", "sys_time", "sys_tty_config", "mknod", "lease", "audit_write", "audit_control",
        "setfcap", "mac_override", "mac_admin", "syslog", "wake_alarm", "block_suspend", "audit_read", "perfmon",
        "bpf", "checkpoint_restore"};
    std::vector<std::string> out;
    for (int i = 0; i < 64; ++i)
        if (mask & (1ull << i))
            out.push_back(i < int(sizeof names / sizeof *names) ? std::string("cap_") + names[i]
                                                                  : "cap_" + std::to_string(i));
    return out;
}

void applyStatus(std::string_view text, core::ProcessDetails& d) {
    auto kv = parseKeyValue(text);
    auto u64 = [&](const char* k, uint64_t& out, int base = 10) {
        auto it = kv.find(k);
        if (it != kv.end()) out = std::strtoull(it->second.c_str(), nullptr, base);
    };
    auto ids = [&](const char* k, unsigned& a, unsigned& b, unsigned& c, unsigned& e) {
        auto it = kv.find(k);
        if (it == kv.end()) return;
        unsigned long v[4] = {0, 0, 0, 0};
        std::sscanf(it->second.c_str(), "%lu %lu %lu %lu", &v[0], &v[1], &v[2], &v[3]);
        a = unsigned(v[0]); b = unsigned(v[1]); c = unsigned(v[2]); e = unsigned(v[3]);
    };
    ids("Uid", d.ruid, d.euid, d.suid, d.fsuid);
    ids("Gid", d.rgid, d.egid, d.sgid, d.fsgid);
    if (auto it = kv.find("Groups"); it != kv.end())
        for (auto t : splitWs(it->second)) {
            unsigned g;
            if (toNum(t, g)) d.groups.push_back(g);
        }
    u64("CapInh", d.caps.inheritable, 16);
    u64("CapPrm", d.caps.permitted, 16);
    u64("CapEff", d.caps.effective, 16);
    u64("CapBnd", d.caps.bounding, 16);
    u64("CapAmb", d.caps.ambient, 16);
    uint64_t t = 0;
    if (auto it = kv.find("NoNewPrivs"); it != kv.end()) d.noNewPrivs = it->second == "1";
    if (auto it = kv.find("Seccomp"); it != kv.end()) d.seccomp = std::atoi(it->second.c_str());
    if (auto it = kv.find("TracerPid"); it != kv.end()) d.tracerPid = std::atoi(it->second.c_str());
    u64("VmPeak", d.vmPeakKb); u64("VmSize", d.vmSizeKb); u64("VmRSS", d.vmRssKb);
    u64("RssAnon", d.rssAnonKb); u64("RssFile", d.rssFileKb); u64("RssShmem", d.rssShmemKb);
    u64("VmData", d.vmDataKb); u64("VmStk", d.vmStkKb); u64("VmExe", d.vmExeKb);
    u64("VmLib", d.vmLibKb); u64("VmSwap", d.vmSwapKb);
    u64("voluntary_ctxt_switches", d.voluntaryCtxt);
    u64("nonvoluntary_ctxt_switches", d.nonvoluntaryCtxt);
    (void)t;
}

std::vector<core::LibInfo> parseMapsLibraries(std::string_view text) {
    std::map<std::string, core::LibInfo> agg;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string_view::npos) eol = text.size();
        std::string_view line = text.substr(pos, eol - pos);
        pos = eol + 1;
        // addr perms offset dev inode [path]
        auto tok = splitWs(line.substr(0, std::min<size_t>(line.size(), 73)));
        if (tok.size() < 5) continue;
        size_t pathPos = line.find('/');
        if (pathPos == std::string_view::npos) continue;
        std::string path(line.substr(pathPos));
        bool deleted = false;
        if (path.size() > 10 && path.compare(path.size() - 10, 10, " (deleted)") == 0) {
            deleted = true;
            path.resize(path.size() - 10);
        }
        if (path.find(".so") == std::string::npos) continue;
        size_t dash = tok[0].find('-');
        if (dash == std::string_view::npos) continue;
        uint64_t lo = 0, hi = 0;
        std::from_chars(tok[0].data(), tok[0].data() + dash, lo, 16);
        std::from_chars(tok[0].data() + dash + 1, tok[0].data() + tok[0].size(), hi, 16);
        auto& e = agg[path];
        e.path = path;
        e.deleted = e.deleted || deleted;
        if (hi > lo) e.mappedBytes += hi - lo;
    }
    std::vector<core::LibInfo> out;
    for (auto& [k, v] : agg) out.push_back(std::move(v));
    return out;
}

std::vector<core::EnvVar> parseEnviron(std::string_view raw) {
    std::vector<core::EnvVar> out;
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t end = raw.find('\0', pos);
        if (end == std::string_view::npos) end = raw.size();
        std::string_view item = raw.substr(pos, end - pos);
        pos = end + 1;
        if (item.empty()) continue;
        size_t eq = item.find('=');
        if (eq == std::string_view::npos) out.push_back({std::string(item), ""});
        else out.push_back({std::string(item.substr(0, eq)), std::string(item.substr(eq + 1))});
    }
    return out;
}

bool parseOpenFilesLimit(std::string_view text, int64_t& soft, int64_t& hard) {
    size_t at = text.find("Max open files");
    if (at == std::string_view::npos) return false;
    size_t eol = text.find('\n', at);
    auto tok = splitWs(text.substr(at + 14, eol == std::string_view::npos ? std::string_view::npos : eol - at - 14));
    if (tok.size() < 2) return false;
    auto conv = [](std::string_view s, int64_t& out) {
        if (s == "unlimited") { out = INT64_MAX; return true; }
        return toNum(s, out);
    };
    return conv(tok[0], soft) && conv(tok[1], hard);
}

std::string fdModeString(unsigned long flags) {
    std::string m;
    switch (flags & 3) { case 0: m = "r"; break; case 1: m = "w"; break; default: m = "rw"; }
    if (flags & 02000) m += ", append";
    if (flags & 04000) m += ", nonblock";
    if (flags & 02000000) m += ", cloexec";
    return m;
}

const char* schedPolicyName(long p) {
    switch (p) {
        case 0: return "SCHED_OTHER";
        case 1: return "SCHED_FIFO";
        case 2: return "SCHED_RR";
        case 3: return "SCHED_BATCH";
        case 5: return "SCHED_IDLE";
        case 6: return "SCHED_DEADLINE";
        default: return "unknown";
    }
}

}  // namespace psm::platform
