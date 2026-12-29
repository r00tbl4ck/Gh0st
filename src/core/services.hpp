#pragma once
// systemd service model (Phase 5). The Linux backend talks to systemctl/journalctl; nothing here depends on it.
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace psm::core {

enum class ServiceScope : uint8_t { System, User };

struct ServiceUnit {
    std::string name;                 // "sshd.service"
    std::string description;
    std::string loadState;            // loaded, not-found, masked, error
    std::string activeState;          // active, inactive, failed, activating, deactivating
    std::string subState;             // running, exited, dead, failed, waiting ...
    std::string fileState;            // enabled, disabled, static, masked, generated, transient, indirect, "" = unknown
    int mainPid = 0;
    int64_t memoryBytes = -1;         // -1 = not reported (accounting off or unit not running)
    int64_t tasks = -1;
    int64_t cpuNsec = -1;             // cumulative; the UI derives a rate
};

struct ServiceList {
    ServiceScope scope = ServiceScope::System;
    double timestamp = 0;
    double costMs = 0;
    std::vector<ServiceUnit> units;   // sorted by name
    std::string error;                // non-empty: the list could not be produced (systemd absent, user manager not running, ...)
};
using ServiceListPtr = std::shared_ptr<const ServiceList>;

struct ServiceDetail {
    ServiceScope scope = ServiceScope::System;
    std::string name;
    std::string error;                                          // why detail could not be read
    std::vector<std::pair<std::string, std::string>> props;     // curated, human labelled (label, value)
    std::vector<std::string> journal;                           // newest last
    std::string journalError;                                   // empty when the journal was read
};
using ServiceDetailPtr = std::shared_ptr<const ServiceDetail>;

enum class ServiceAction : uint8_t { Start, Stop, Restart, Enable, Disable };
const char* serviceActionName(ServiceAction a);   // "start", "stop", ...

struct ActionResult {
    bool ok = false;
    std::string message;              // systemctl's own output or the reason it was not run
};

class IServiceManager {
public:
    virtual ~IServiceManager() = default;
    virtual ServiceListPtr list(ServiceScope scope) = 0;
    virtual ServiceDetailPtr detail(ServiceScope scope, const std::string& unit, int journalLines) = 0;
    // Runs `systemctl [--user] <action> <unit>`. System scope relies on polkit (your desktop's authentication
    // prompt); it never escalates privileges by itself.
    virtual ActionResult act(ServiceScope scope, const std::string& unit, ServiceAction action) = 0;
};
std::unique_ptr<IServiceManager> createServiceManager();

// Units whose stopping or disabling can take the session or the machine down; the UI asks for stronger confirmation.
bool isCriticalService(const std::string& unit);

}  // namespace psm::core
