#include "platform/linux/service_parse.hpp"

#include <algorithm>
#include <cstdint>
#include <cctype>
#include <cstdlib>
#include <sstream>

namespace psm::platform {

namespace {

std::string trim(std::string s) {
    const char* ws = " \t\r\n";
    const size_t a = s.find_first_not_of(ws);
    if (a == std::string::npos) return "";
    return s.substr(a, s.find_last_not_of(ws) - a + 1);
}

std::vector<std::string_view> lines(std::string_view t) {
    std::vector<std::string_view> out;
    size_t pos = 0;
    while (pos <= t.size()) {
        size_t e = t.find('\n', pos);
        if (e == std::string_view::npos) e = t.size();
        out.push_back(t.substr(pos, e - pos));
        pos = e + 1;
    }
    return out;
}

// Takes the next whitespace-delimited token off the front of s.
std::string next(std::string_view& s) {
    size_t a = s.find_first_not_of(" \t");
    if (a == std::string_view::npos) { s = {}; return ""; }
    s.remove_prefix(a);
    size_t b = s.find_first_of(" \t");
    std::string tok(s.substr(0, b));
    s = b == std::string_view::npos ? std::string_view{} : s.substr(b);
    return tok;
}

int64_t counter(const std::map<std::string, std::string>& b, const char* key) {
    auto it = b.find(key);
    if (it == b.end() || it->second.empty() || it->second[0] == '[') return -1;
    char* end = nullptr;
    const unsigned long long v = std::strtoull(it->second.c_str(), &end, 10);
    if (end == it->second.c_str() || v == UINT64_MAX || v > uint64_t(INT64_MAX)) return -1;
    return int64_t(v);
}

}  // namespace

std::vector<core::ServiceUnit> parseListUnits(std::string_view text) {
    std::vector<core::ServiceUnit> out;
    for (std::string_view l : lines(text)) {
        std::string_view rest = l;
        if (!rest.empty() && (rest.substr(0, 3) == "\xE2\x97\x8F" || rest[0] == '*')) rest.remove_prefix(rest[0] == '*' ? 1 : 3);   // "●" marker if --plain was not honoured
        core::ServiceUnit u;
        u.name = next(rest);
        u.loadState = next(rest);
        u.activeState = next(rest);
        u.subState = next(rest);
        if (u.name.empty() || u.subState.empty()) continue;
        if (u.name.size() < 8 || u.name.compare(u.name.size() - 8, 8, ".service") != 0) continue;
        u.description = trim(std::string(rest));
        out.push_back(std::move(u));
    }
    return out;
}

std::map<std::string, std::string> parseUnitFiles(std::string_view text) {
    std::map<std::string, std::string> m;
    for (std::string_view l : lines(text)) {
        std::string_view rest = l;
        std::string name = next(rest), state = next(rest);
        if (!name.empty() && !state.empty()) m[name] = state;
    }
    return m;
}

std::vector<std::map<std::string, std::string>> parseShowBlocks(std::string_view text) {
    std::vector<std::map<std::string, std::string>> out;
    std::map<std::string, std::string> cur;
    for (std::string_view l : lines(text)) {
        if (l.empty()) {
            if (!cur.empty()) out.push_back(std::move(cur));
            cur.clear();
            continue;
        }
        const size_t eq = l.find('=');
        if (eq == std::string_view::npos) continue;
        cur[std::string(l.substr(0, eq))] = std::string(l.substr(eq + 1));
    }
    if (!cur.empty()) out.push_back(std::move(cur));
    return out;
}

void applyShowCounters(const std::map<std::string, std::string>& b, core::ServiceUnit& u) {
    auto it = b.find("MainPID");
    u.mainPid = it == b.end() ? 0 : std::atoi(it->second.c_str());
    u.memoryBytes = counter(b, "MemoryCurrent");
    u.tasks = counter(b, "TasksCurrent");
    u.cpuNsec = counter(b, "CPUUsageNSec");
}

std::string execStartToCommand(std::string_view v) {
    const size_t a = v.find("argv[]=");
    if (a == std::string_view::npos) {
        const size_t p = v.find("path=");
        if (p == std::string_view::npos) return std::string(v);
        std::string_view r = v.substr(p + 5);
        return trim(std::string(r.substr(0, r.find(" ;"))));
    }
    std::string_view r = v.substr(a + 7);
    return trim(std::string(r.substr(0, r.find(" ;"))));
}

std::vector<std::pair<std::string, std::string>> curatedProps(const std::map<std::string, std::string>& s) {
    std::vector<std::pair<std::string, std::string>> out;
    auto get = [&](const char* k) -> std::string {
        auto it = s.find(k);
        return it == s.end() ? std::string() : it->second;
    };
    auto add = [&](const char* label, std::string v) {
        if (!v.empty() && v != "[not set]" && v != "n/a") out.emplace_back(label, std::move(v));
    };
    add("Description", get("Description"));
    add("Loaded", get("LoadState") + (get("FragmentPath").empty() ? "" : "  (" + get("FragmentPath") + ")"));
    add("Unit file state", get("UnitFileState"));
    add("Active", get("ActiveState") + (get("SubState").empty() ? "" : " (" + get("SubState") + ")"));
    add("Since", get("ActiveEnterTimestamp"));
    add("Result", get("Result"));
    const std::string pid = get("MainPID");
    if (pid != "0") add("Main PID", pid);
    add("Control group", get("ControlGroup"));
    add("Runs as", get("User").empty() ? std::string() : get("User"));
    // ExecStart can hold several commands; show each on its own entry.
    const std::string es = get("ExecStart");
    if (!es.empty()) {
        size_t pos = 0;
        int n = 0;
        while (pos < es.size()) {
            const size_t e = es.find("} ", pos);
            const std::string one = es.substr(pos, e == std::string::npos ? std::string::npos : e + 1 - pos);
            add(n++ == 0 ? "Command" : "Command (more)", execStartToCommand(one));
            if (e == std::string::npos) break;
            pos = e + 2;
        }
    }
    add("Restart policy", get("Restart"));
    add("Restarts so far", get("NRestarts") == "0" ? std::string() : get("NRestarts"));
    const std::string mem = get("MemoryCurrent");
    if (!mem.empty() && mem[0] != '[' && mem != "18446744073709551615") add("Memory (bytes)", mem);
    add("Tasks", get("TasksCurrent") == "18446744073709551615" ? std::string() : get("TasksCurrent"));
    add("Requires", get("Requires"));
    add("Wants", get("Wants"));
    add("Wanted by", get("WantedBy"));
    add("After", get("After"));
    add("Before", get("Before"));
    add("Conflicts", get("Conflicts"));
    add("Drop-in files", get("DropInPaths"));
    return out;
}

bool validUnitName(const std::string& n) {
    if (n.size() < 9 || n.size() > 255 || n[0] == '-' || n[0] == '.') return false;
    if (n.compare(n.size() - 8, 8, ".service") != 0) return false;
    for (char c : n)
        if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '.' || c == '-' || c == '@' || c == ':' || c == '\\')) return false;
    return true;
}

bool validUnitNameAny(const std::string& n) {
    for (const char* suf : {".service", ".timer", ".socket"}) {
        const std::string sf = suf;
        if (n.size() > sf.size() && n.compare(n.size() - sf.size(), sf.size(), sf) == 0) {
            if (n.size() > 255 || n[0] == '-' || n[0] == '.') return false;
            for (char c : n)
                if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '.' || c == '-' || c == '@' || c == ':' || c == '\\')) return false;
            return true;
        }
    }
    return false;
}

}  // namespace psm::platform
