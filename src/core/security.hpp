#pragma once
// Security intelligence (Phase 5). Every finding states evidence (exact paths, values, counters) and the
// ordinary reasons it can be benign. Nothing is ever called "malicious": a finding means "worth a look".
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace psm::core {

enum class Severity : uint8_t { Info, Notable, Review };
const char* severityName(Severity s);   // "Info", "Notable", "Review"

struct Finding {
    std::string id;                   // stable key: "<check>:<pid or path>"
    std::string check;                // check id, e.g. "exe-deleted"
    Severity severity = Severity::Info;
    std::string title;                // short, factual
    std::string summary;              // one sentence
    std::vector<std::pair<std::string, std::string>> evidence;   // (label, value)
    std::string context;              // why it can be legitimate / what to check next
    int pid = 0;                      // 0 = not process specific
    std::string process;
    bool correlated = false;          // several independent checks fired for this process
};

struct CheckStatus {
    std::string id, title;
    bool ran = false;
    std::string note;                 // what was covered, or why it could not run / was partial
    int findings = 0;
};

struct SecurityReport {
    double timestamp = 0;
    double costMs = 0;
    int processesScanned = 0, processesRestricted = 0;   // restricted = other users' data not readable without root
    std::vector<Finding> findings;    // most severe first
    std::vector<CheckStatus> checks;  // every check, including those that could not run
    bool isRoot = false;
};
using SecurityReportPtr = std::shared_ptr<const SecurityReport>;

class ISecurityScanner {
public:
    virtual ~ISecurityScanner() = default;
    virtual SecurityReportPtr scan() = 0;
};
std::unique_ptr<ISecurityScanner> createSecurityScanner();

}  // namespace psm::core
