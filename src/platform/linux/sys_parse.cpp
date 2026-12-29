#include "platform/linux/sys_parse.hpp"

#include <algorithm>
#include <cstdlib>
#include <set>
#include <sstream>

namespace psm::platform {

namespace {

bool isHex(std::string_view s) {
    if (s.empty()) return false;
    for (char c : s)
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
    return true;
}

uint64_t hex(std::string_view s) { return std::strtoull(std::string(s).c_str(), nullptr, 16); }
uint64_t dec(std::string_view s) { return std::strtoull(std::string(s).c_str(), nullptr, 10); }

std::string_view nextToken(std::string_view& s) {
    size_t a = s.find_first_not_of(" \t");
    if (a == std::string_view::npos) {
        s = {};
        return {};
    }
    s.remove_prefix(a);
    size_t b = s.find_first_of(" \t");
    std::string_view t = s.substr(0, b);
    s = b == std::string_view::npos ? std::string_view{} : s.substr(b);
    return t;
}

bool parseHeader(std::string_view line, core::MemRegion& r) {
    std::string_view rest = line;
    std::string_view range = nextToken(rest);
    const size_t dash = range.find('-');
    if (dash == std::string_view::npos || !isHex(range.substr(0, dash)) || !isHex(range.substr(dash + 1))) return false;
    std::string_view perms = nextToken(rest);
    if (perms.size() != 4) return false;
    std::string_view off = nextToken(rest), dev = nextToken(rest), ino = nextToken(rest);
    if (!isHex(off) || ino.empty()) return false;
    r.start = hex(range.substr(0, dash));
    r.end = hex(range.substr(dash + 1));
    r.perms = std::string(perms);
    r.offset = hex(off);
    r.dev = std::string(dev);
    r.inode = dec(ino);
    size_t a = rest.find_first_not_of(" \t");
    if (a != std::string_view::npos) {
        r.path = std::string(rest.substr(a));
        while (!r.path.empty() && (r.path.back() == '\r' || r.path.back() == ' ')) r.path.pop_back();
    }
    return true;
}

void classify(core::MemRegion& r) {
    const std::string suffix = " (deleted)";
    if (r.path.size() > suffix.size() && r.path.compare(r.path.size() - suffix.size(), suffix.size(), suffix) == 0 && r.path[0] == '/') {
        r.deleted = true;
        r.path.resize(r.path.size() - suffix.size());
    }
    const std::string& p = r.path;
    if (p == "[heap]") r.kind = "Heap";
    else if (p == "[stack]") r.kind = "Stack (main thread)";
    else if (p.rfind("[stack:", 0) == 0) r.kind = "Stack (thread)";
    else if (p == "[vdso]") r.kind = "vDSO";
    else if (p == "[vvar]" || p == "[vvar_vclock]") r.kind = "vvar";
    else if (p == "[vsyscall]") r.kind = "vsyscall";
    else if (p.rfind("[anon:", 0) == 0 || p.rfind("[anon_shmem:", 0) == 0) r.kind = "Named anonymous";
    else if (p.rfind("/memfd:", 0) == 0) r.kind = "memfd";
    else if (p.rfind("/dev/shm/", 0) == 0 || (r.shared() && !p.empty() && p[0] == '/' && p.rfind("/dev/", 0) == 0)) r.kind = "Shared memory / device";
    else if (!p.empty() && p[0] == '/') r.kind = r.executable() ? "Code (file)" : (r.writable() ? "Data (file, writable)" : "Data (file, read-only)");
    else if (!p.empty()) r.kind = "Special";
    else r.kind = r.shared() ? "Anonymous shared" : "Anonymous";
}

}  // namespace

ParsedMaps parseMapsOrSmaps(std::string_view text) {
    ParsedMaps out;
    size_t pos = 0;
    core::MemRegion* cur = nullptr;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string_view::npos) eol = text.size();
        std::string_view line = text.substr(pos, eol - pos);
        pos = eol + 1;
        core::MemRegion r;
        if (parseHeader(line, r)) {
            classify(r);
            out.regions.push_back(std::move(r));
            cur = &out.regions.back();
            continue;
        }
        if (!cur) continue;
        const size_t colon = line.find(':');
        if (colon == std::string_view::npos) continue;
        const std::string_view key = line.substr(0, colon);
        std::string_view val = line.substr(colon + 1);
        const uint64_t v = dec(nextToken(val));
        if (key == "Size") { cur->sizeKb = v; out.hasAccounting = true; }
        else if (key == "Rss") cur->rssKb = v;
        else if (key == "Pss") cur->pssKb = v;
        else if (key == "Shared_Clean") cur->sharedCleanKb = v;
        else if (key == "Shared_Dirty") cur->sharedDirtyKb = v;
        else if (key == "Private_Clean") cur->privateCleanKb = v;
        else if (key == "Private_Dirty") cur->privateDirtyKb = v;
        else if (key == "Anonymous") cur->anonymousKb = v;
        else if (key == "Swap") cur->swapKb = v;
        else if (key == "Locked") cur->lockedKb = v;
    }
    if (!out.hasAccounting)
        for (auto& r : out.regions) r.sizeKb = (r.end - r.start) / 1024;
    return out;
}

std::vector<std::pair<std::string, uint64_t>> parseMeminfoAll(std::string_view text) {
    std::vector<std::pair<std::string, uint64_t>> out;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string_view::npos) eol = text.size();
        std::string_view line = text.substr(pos, eol - pos);
        pos = eol + 1;
        const size_t colon = line.find(':');
        if (colon == std::string_view::npos) continue;
        std::string_view val = line.substr(colon + 1);
        std::string_view num = nextToken(val);
        if (num.empty()) continue;
        out.emplace_back(std::string(line.substr(0, colon)), dec(num));
    }
    return out;
}

std::vector<std::pair<std::string, uint64_t>> parseVmstatSelected(std::string_view text) {
    static const char* wanted[] = {"pgfault", "pgmajfault", "pswpin", "pswpout", "pgscan_kswapd", "pgscan_direct", "pgsteal_kswapd", "pgsteal_direct", "oom_kill", "allocstall_normal"};
    std::vector<std::pair<std::string, uint64_t>> all;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string_view::npos) eol = text.size();
        std::string_view line = text.substr(pos, eol - pos);
        pos = eol + 1;
        const size_t sp = line.find(' ');
        if (sp == std::string_view::npos) continue;
        all.emplace_back(std::string(line.substr(0, sp)), dec(line.substr(sp + 1)));
    }
    std::vector<std::pair<std::string, uint64_t>> out;
    for (const char* w : wanted)
        for (auto& e : all)
            if (e.first == w) out.push_back(e);
    return out;
}

std::vector<DiskstatsEntry> parseDiskstats(std::string_view text) {
    std::vector<DiskstatsEntry> out;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string_view::npos) eol = text.size();
        std::string_view line = text.substr(pos, eol - pos);
        pos = eol + 1;
        std::vector<std::string_view> f;
        for (std::string_view t = nextToken(line); !t.empty(); t = nextToken(line)) f.push_back(t);
        if (f.size() < 14) continue;   // major minor name + 11 counters
        DiskstatsEntry e;
        e.major = int(dec(f[0]));
        e.minor = int(dec(f[1]));
        e.name = std::string(f[2]);
        e.readsDone = dec(f[3]);
        e.sectorsRead = dec(f[5]);
        e.readMs = dec(f[6]);
        e.writesDone = dec(f[7]);
        e.sectorsWritten = dec(f[9]);
        e.writeMs = dec(f[10]);
        e.inFlight = dec(f[11]);
        e.ioMs = dec(f[12]);
        out.push_back(std::move(e));
    }
    return out;
}

namespace {
std::string unescapeOctal(std::string_view s) {
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 3 < s.size() + 0 && s[i + 1] >= '0' && s[i + 1] <= '7' && s[i + 2] >= '0' && s[i + 2] <= '7' && s[i + 3] >= '0' && s[i + 3] <= '7') {
            out.push_back(char(((s[i + 1] - '0') << 6) | ((s[i + 2] - '0') << 3) | (s[i + 3] - '0')));
            i += 3;
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}
}  // namespace

std::vector<core::Filesystem> parseMountinfo(std::string_view text) {
    static const std::set<std::string> pseudo = {"proc", "sysfs", "devpts", "cgroup", "cgroup2", "securityfs", "debugfs", "tracefs", "configfs", "fusectl",
                                                 "bpf", "pstore", "mqueue", "hugetlbfs", "autofs", "binfmt_misc", "efivarfs", "rpc_pipefs", "nsfs",
                                                 "devtmpfs", "selinuxfs", "ramfs", "fuse.gvfsd-fuse", "fuse.portal", "squashfs"};
    static const std::set<std::string> network = {"nfs", "nfs4", "cifs", "smb3", "smbfs", "9p", "ceph", "glusterfs", "fuse.sshfs", "afs", "lustre"};
    std::vector<core::Filesystem> out;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string_view::npos) eol = text.size();
        std::string_view line = text.substr(pos, eol - pos);
        pos = eol + 1;
        std::vector<std::string_view> f;
        for (std::string_view t = nextToken(line); !t.empty(); t = nextToken(line)) f.push_back(t);
        size_t sep = 0;
        for (size_t i = 6; i < f.size(); ++i)
            if (f[i] == "-") { sep = i; break; }
        if (sep == 0 || f.size() < sep + 3) continue;
        core::Filesystem fs;
        fs.mountPoint = unescapeOctal(f[4]);
        fs.options = std::string(f[5]);
        fs.fsType = std::string(f[sep + 1]);
        fs.source = unescapeOctal(f[sep + 2]);
        fs.readOnly = fs.options.rfind("ro", 0) == 0 && (fs.options.size() == 2 || fs.options[2] == ',');
        fs.pseudo = pseudo.count(fs.fsType) > 0;
        fs.network = network.count(fs.fsType) > 0;
        out.push_back(std::move(fs));
    }
    return out;
}

std::string activeScheduler(std::string_view text) {
    const size_t a = text.find('[');
    const size_t b = text.find(']');
    if (a != std::string_view::npos && b != std::string_view::npos && b > a) return std::string(text.substr(a + 1, b - a - 1));
    std::string t(text);
    while (!t.empty() && (t.back() == '\n' || t.back() == ' ')) t.pop_back();
    return t;
}

}  // namespace psm::platform
