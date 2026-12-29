#include "core/export.hpp"

#include <cmath>
#include <cstdio>
#include <ctime>

namespace psm::core {

std::string sanitizeUtf8(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    size_t i = 0;
    while (i < s.size()) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        size_t n = 0;
        uint32_t cp = 0;
        if (c < 0x80) { out += char(c); ++i; continue; }
        if ((c & 0xE0) == 0xC0) { n = 2; cp = c & 0x1F; }
        else if ((c & 0xF0) == 0xE0) { n = 3; cp = c & 0x0F; }
        else if ((c & 0xF8) == 0xF0) { n = 4; cp = c & 0x07; }
        bool ok = n > 0 && i + n <= s.size();
        for (size_t k = 1; ok && k < n; ++k) {
            const unsigned char cc = static_cast<unsigned char>(s[i + k]);
            if ((cc & 0xC0) != 0x80) ok = false;
            else cp = (cp << 6) | (cc & 0x3F);
        }
        if (ok) {   // reject overlong forms, surrogates and out-of-range code points
            const uint32_t minCp[] = {0, 0, 0x80, 0x800, 0x10000};
            if (cp < minCp[n] || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) ok = false;
        }
        if (ok) {
            out.append(s, i, n);
            i += n;
        } else {
            out += "\xEF\xBF\xBD";
            ++i;
        }
    }
    return out;
}

namespace {

bool formulaLike(const std::string& s) {
    if (s.empty()) return false;
    const char c = s[0];
    if (c == '=' || c == '+' || c == '@' || c == '\t' || c == '\r') return true;
    if (c == '-') return s.size() > 1 && !(s[1] >= '0' && s[1] <= '9') && s[1] != '.' && s[1] != ' ';
    return false;
}

std::string csvField(const std::string& raw) {
    std::string s = sanitizeUtf8(raw);
    if (formulaLike(s)) s = "'" + s;
    if (s.find_first_of(",\"\r\n") == std::string::npos) return s;
    std::string q = "\"";
    for (char c : s) {
        if (c == '"') q += '"';
        q += c;
    }
    return q + "\"";
}

std::string numberText(const ExportCell& c) {
    char b[48];
    if (c.integral) {
        std::snprintf(b, sizeof b, "%lld", static_cast<long long>(c.integer));
    } else if (std::isfinite(c.number)) {
        std::snprintf(b, sizeof b, "%.15g", c.number);
    } else {
        return "";
    }
    return b;
}

std::string jsonString(const std::string& raw) {
    const std::string s = sanitizeUtf8(raw);
    std::string o = "\"";
    for (unsigned char c : s) {
        switch (c) {
            case '"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            case '\b': o += "\\b"; break;
            case '\f': o += "\\f"; break;
            default:
                if (c < 0x20 || c == 0x7f) {
                    char b[8];
                    std::snprintf(b, sizeof b, "\\u%04x", c);
                    o += b;
                } else {
                    o += char(c);
                }
        }
    }
    return o + "\"";
}

}  // namespace

std::string toCsv(const ExportTable& t, bool raw) {
    std::string out;
    for (size_t i = 0; i < t.headers.size(); ++i) out += (i ? "," : "") + csvField(t.headers[i]);
    out += "\r\n";
    for (const auto& row : t.rows) {
        for (size_t i = 0; i < t.headers.size(); ++i) {
            const ExportCell* c = i < row.size() ? &row[i] : nullptr;
            std::string f;
            if (c) f = raw && c->numeric ? numberText(*c) : csvField(c->text);
            out += (i ? "," : "") + f;
        }
        out += "\r\n";
    }
    return out;
}

std::string toJson(const ExportTable& t, bool raw, const std::string& viewName, const std::string& exportedAt) {
    // Unique keys even when two columns share a header.
    std::vector<std::string> keys;
    for (const auto& h : t.headers) {
        std::string k = h.empty() ? "column" : h;
        int n = 1;
        std::string cand = k;
        auto taken = [&](const std::string& s) {
            for (auto& x : keys)
                if (x == s) return true;
            return false;
        };
        while (taken(cand)) cand = k + "_" + std::to_string(++n);
        keys.push_back(cand);
    }
    std::string o = "{\n  \"application\": \"Gh0st\",\n  \"exported_at\": " + jsonString(exportedAt) + ",\n  \"view\": " + jsonString(viewName) + ",\n  \"values\": " +
                    jsonString(raw ? "raw numbers where available" : "as displayed") + ",\n  \"row_count\": " + std::to_string(t.rows.size()) + ",\n  \"columns\": [";
    for (size_t i = 0; i < keys.size(); ++i) o += (i ? ", " : "") + jsonString(keys[i]);
    o += "],\n  \"rows\": [";
    for (size_t r = 0; r < t.rows.size(); ++r) {
        o += r ? ",\n    {" : "\n    {";
        for (size_t i = 0; i < keys.size(); ++i) {
            o += (i ? ", " : "") + jsonString(keys[i]) + ": ";
            const ExportCell* c = i < t.rows[r].size() ? &t.rows[r][i] : nullptr;
            if (!c) o += "null";
            else if (raw && c->numeric && (c->integral || std::isfinite(c->number))) o += numberText(*c);
            else o += jsonString(c->text);
        }
        o += "}";
    }
    o += t.rows.empty() ? "]\n}\n" : "\n  ]\n}\n";
    return o;
}

std::string securityReportToJson(const SecurityReport& r, const std::string& exportedAt) {
    auto num = [](double v) {
        char b[48];
        std::snprintf(b, sizeof b, "%.15g", v);
        return std::string(b);
    };
    std::string o = "{\n  \"application\": \"Gh0st\",\n  \"report\": \"security intelligence\",\n  \"exported_at\": " + jsonString(exportedAt) +
                    ",\n  \"scan_time_epoch\": " + num(r.timestamp) + ",\n  \"scan_cost_ms\": " + num(r.costMs) + ",\n  \"ran_as_root\": " + (r.isRoot ? "true" : "false") +
                    ",\n  \"processes_scanned\": " + std::to_string(r.processesScanned) + ",\n  \"processes_not_examinable\": " + std::to_string(r.processesRestricted) +
                    ",\n  \"note\": \"Findings are observations with evidence, not verdicts.\",\n  \"checks\": [";
    for (size_t i = 0; i < r.checks.size(); ++i) {
        const auto& c = r.checks[i];
        o += (i ? ",\n    " : "\n    ") + std::string("{\"id\": ") + jsonString(c.id) + ", \"title\": " + jsonString(c.title) + ", \"ran\": " + (c.ran ? "true" : "false") +
             ", \"findings\": " + std::to_string(c.findings) + ", \"coverage\": " + jsonString(c.note) + "}";
    }
    o += "\n  ],\n  \"findings\": [";
    for (size_t i = 0; i < r.findings.size(); ++i) {
        const auto& f = r.findings[i];
        o += i ? ",\n    {" : "\n    {";
        o += "\"id\": " + jsonString(f.id) + ", \"check\": " + jsonString(f.check) + ", \"severity\": " + jsonString(severityName(f.severity)) + ", \"correlated\": " +
             (f.correlated ? "true" : "false") + ", \"pid\": " + std::to_string(f.pid) + ", \"process\": " + jsonString(f.process) + ", \"title\": " + jsonString(f.title) +
             ", \"summary\": " + jsonString(f.summary) + ", \"evidence\": [";
        for (size_t k = 0; k < f.evidence.size(); ++k)
            o += (k ? ", " : "") + std::string("{\"label\": ") + jsonString(f.evidence[k].first) + ", \"value\": " + jsonString(f.evidence[k].second) + "}";
        o += "], \"context\": " + jsonString(f.context) + "}";
    }
    o += r.findings.empty() ? "]\n}\n" : "\n  ]\n}\n";
    return o;
}

std::string isoTimeNow() {
    const std::time_t t = std::time(nullptr);
    std::tm tm{};
    localtime_r(&t, &tm);
    char b[32];
    std::strftime(b, sizeof b, "%Y-%m-%dT%H:%M:%S", &tm);
    return b;
}

}  // namespace psm::core
