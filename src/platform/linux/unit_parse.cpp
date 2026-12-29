#include "platform/linux/unit_parse.hpp"

#include <cstdlib>

namespace psm::platform {

namespace {

struct Cur {
    std::string_view s;
    size_t i = 0;
    void ws() { while (i < s.size() && (s[i] == ' ' || s[i] == '\n' || s[i] == '\t' || s[i] == '\r')) ++i; }
    bool eat(char c) { ws(); if (i < s.size() && s[i] == c) { ++i; return true; } return false; }
};

bool parseString(Cur& c, std::string& out) {
    c.ws();
    if (c.i >= c.s.size() || c.s[c.i] != '"') return false;
    ++c.i;
    out.clear();
    while (c.i < c.s.size() && c.s[c.i] != '"') {
        char ch = c.s[c.i++];
        if (ch == '\\' && c.i < c.s.size()) {
            const char e = c.s[c.i++];
            switch (e) {
                case 'n': out += '\n'; break;
                case 't': out += '\t'; break;
                case 'r': out += '\r'; break;
                case 'b': out += '\b'; break;
                case 'f': out += '\f'; break;
                case 'u': {
                    if (c.i + 4 > c.s.size()) return false;
                    const unsigned cp = unsigned(std::strtoul(std::string(c.s.substr(c.i, 4)).c_str(), nullptr, 16));
                    c.i += 4;
                    if (cp < 0x80) out += char(cp);
                    else if (cp < 0x800) { out += char(0xC0 | (cp >> 6)); out += char(0x80 | (cp & 0x3F)); }
                    else { out += char(0xE0 | (cp >> 12)); out += char(0x80 | ((cp >> 6) & 0x3F)); out += char(0x80 | (cp & 0x3F)); }
                    break;
                }
                default: out += e;
            }
        } else {
            out += ch;
        }
    }
    if (c.i >= c.s.size()) return false;
    ++c.i;
    return true;
}

}  // namespace

bool parseTimersJson(std::string_view text, std::vector<core::TimerUnit>& out) {
    out.clear();
    Cur c{text};
    if (!c.eat('[')) return false;
    if (c.eat(']')) return true;
    for (;;) {
        if (!c.eat('{')) return false;
        core::TimerUnit t;
        if (!c.eat('}')) {
            for (;;) {
                std::string key;
                if (!parseString(c, key) || !c.eat(':')) return false;
                c.ws();
                if (c.i < c.s.size() && c.s[c.i] == '"') {
                    std::string v;
                    if (!parseString(c, v)) return false;
                    if (key == "unit") t.name = v;
                    else if (key == "activates") t.activates = v;
                } else {   // number or null (or a nested value we do not need: skipped to the next , or })
                    const size_t st = c.i;
                    while (c.i < c.s.size() && c.s[c.i] != ',' && c.s[c.i] != '}') ++c.i;
                    const std::string tok(c.s.substr(st, c.i - st));
                    double v = -1;
                    if (!tok.empty() && tok.find("null") == std::string::npos) v = std::strtod(tok.c_str(), nullptr) / 1e6;
                    if (key == "next") t.nextEpoch = v > 0 ? v : -1;
                    else if (key == "last") t.lastEpoch = v > 0 ? v : -1;
                }
                if (c.eat(',')) continue;
                if (c.eat('}')) break;
                return false;
            }
        }
        out.push_back(std::move(t));
        if (c.eat(',')) continue;
        return c.eat(']');
    }
}

std::vector<ShowBlock> parseShowMulti(std::string_view text) {
    std::vector<ShowBlock> out;
    ShowBlock cur;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string_view::npos) eol = text.size();
        const std::string_view line = text.substr(pos, eol - pos);
        pos = eol + 1;
        if (line.empty()) {
            if (!cur.empty()) out.push_back(std::move(cur));
            cur.clear();
            if (eol >= text.size()) break;
            continue;
        }
        const size_t eq = line.find('=');
        if (eq == std::string_view::npos) continue;
        cur.emplace_back(std::string(line.substr(0, eq)), std::string(line.substr(eq + 1)));
    }
    if (!cur.empty()) out.push_back(std::move(cur));
    return out;
}

std::vector<std::string> parseUnitNames(std::string_view text) {
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find('\n', pos);
        if (eol == std::string_view::npos) eol = text.size();
        std::string_view line = text.substr(pos, eol - pos);
        pos = eol + 1;
        size_t a = line.find_first_not_of(" \t");
        if (a == std::string_view::npos) continue;
        if (line.substr(a, 3) == "\xE2\x97\x8F") {   // "●" marker printed for failed units when not --plain
            a = line.find_first_not_of(" \t", a + 3);
            if (a == std::string_view::npos) continue;
        }
        const size_t e = line.find_first_of(" \t", a);
        out.emplace_back(line.substr(a, e == std::string_view::npos ? std::string_view::npos : e - a));
    }
    return out;
}

std::string scheduleFromProp(std::string_view v) {
    const size_t a = v.find("{ ");
    if (a == std::string_view::npos) return std::string(v);
    const size_t b = v.find(" ;", a);
    return std::string(v.substr(a + 2, b == std::string_view::npos ? std::string_view::npos : b - a - 2));
}

namespace {
std::string get(const ShowBlock& b, const char* k) {
    for (auto& p : b)
        if (p.first == k) return p.second;
    return {};
}
std::vector<std::string> splitWords(const std::string& s) {
    std::vector<std::string> v;
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && s[i] == ' ') ++i;
        size_t j = i;
        while (j < s.size() && s[j] != ' ') ++j;
        if (j > i) v.push_back(s.substr(i, j - i));
        i = j;
    }
    return v;
}
int64_t num(const std::string& s) { return s.empty() || s[0] < '0' || s[0] > '9' ? -1 : int64_t(std::strtoll(s.c_str(), nullptr, 10)); }
}  // namespace

void applyTimerShow(const ShowBlock& b, core::TimerUnit& t) {
    t.description = get(b, "Description");
    t.activeState = get(b, "ActiveState");
    t.subState = get(b, "SubState");
    t.fileState = get(b, "UnitFileState");
    t.result = get(b, "Result");
    if (t.activates.empty()) t.activates = get(b, "Unit");
    for (auto& p : b)
        if ((p.first == "TimersCalendar" || p.first == "TimersMonotonic") && !p.second.empty()) t.schedule.push_back(scheduleFromProp(p.second));
}

void applySocketShow(const ShowBlock& b, core::SocketUnit& s) {
    s.description = get(b, "Description");
    s.activeState = get(b, "ActiveState");
    s.subState = get(b, "SubState");
    s.fileState = get(b, "UnitFileState");
    s.triggers = splitWords(get(b, "Triggers"));
    s.accept = get(b, "Accept") == "yes";
    s.accepted = num(get(b, "NAccepted"));
    s.connections = num(get(b, "NConnections"));
    for (auto& p : b)
        if (p.first == "Listen" && !p.second.empty()) s.listen.push_back(p.second);
}

}  // namespace psm::platform
