#pragma once
#include <chrono>
#include <map>
#include <string>

#include "core/services.hpp"

namespace psm::platform {

class LinuxServiceManager : public core::IServiceManager {
public:
    core::ServiceListPtr list(core::ServiceScope scope) override;
    core::ServiceDetailPtr detail(core::ServiceScope scope, const std::string& unit, int journalLines) override;
    core::ActionResult act(core::ServiceScope scope, const std::string& unit, core::ServiceAction action) override;

private:
    // `systemctl list-unit-files` is slow (about 0.8 s here) and changes rarely: cached per scope, refreshed every minute and after any action.
    struct FileCache {
        std::map<std::string, std::string> files;
        std::chrono::steady_clock::time_point at{};
        bool valid = false;
    };
    FileCache cache_[2];
};

}  // namespace psm::platform
