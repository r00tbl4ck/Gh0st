#pragma once
// CSV / JSON serialisation of tables and reports (Phase 6). Pure functions, no Qt.
#include <cstdint>
#include <string>
#include <vector>

#include "core/security.hpp"

namespace psm::core {

struct ExportCell {
    std::string text;          // as displayed ("4.49 GiB")
    bool numeric = false;      // raw numeric value available
    double number = 0;         // raw value ("4821123072" bytes, 12.5 percent, ...)
    bool integral = false;     // number holds an integer exactly (printed without a decimal point)
    int64_t integer = 0;
};

struct ExportTable {
    std::vector<std::string> headers;
    std::vector<std::vector<ExportCell>> rows;   // each row has headers.size() cells
};

// Replaces invalid UTF-8 sequences with U+FFFD (process names and command lines can hold arbitrary bytes).
std::string sanitizeUtf8(const std::string& s);

// RFC 4180: comma separated, CRLF line ends, quotes doubled. `raw` uses numeric values where a cell has one.
// Text that a spreadsheet would execute as a formula (starts with = + @, tab, CR, or '-' not followed by a digit) is
// prefixed with an apostrophe so opening the file cannot run anything.
std::string toCsv(const ExportTable& t, bool raw);

// {"application","exported_at","view","columns":[...],"rows":[{column: value,...}]}; numbers stay numbers when `raw`.
std::string toJson(const ExportTable& t, bool raw, const std::string& viewName, const std::string& exportedAt);

// Complete security report with evidence and context, for archiving or sharing.
std::string securityReportToJson(const SecurityReport& r, const std::string& exportedAt);

std::string isoTimeNow();   // local time, "2026-12-28T20:15:00"

}  // namespace psm::core
