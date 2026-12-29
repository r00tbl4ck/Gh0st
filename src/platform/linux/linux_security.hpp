#pragma once
#include <string>

#include "core/security.hpp"

namespace psm::platform {

class LinuxSecurityScanner : public core::ISecurityScanner {
public:
    // Roots are injectable so tests can point the scanner at fixtures; defaults are the live system.
    explicit LinuxSecurityScanner(std::string procRoot = "/proc", std::string etcRoot = "/etc", std::string home = {}, bool useLiveSockets = true);
    core::SecurityReportPtr scan() override;

private:
    std::string proc_, etc_, home_;
    bool sockets_;
};

}  // namespace psm::platform
