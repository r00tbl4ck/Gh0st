#pragma once
// Pure parsers for systemctl output (tested on fixtures).
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "core/services.hpp"

namespace psm::platform {

// `systemctl list-units --type=service --all --plain --no-legend`
std::vector<core::ServiceUnit> parseListUnits(std::string_view text);
// `systemctl list-unit-files --type=service --plain --no-legend` -> unit name -> state
std::map<std::string, std::string> parseUnitFiles(std::string_view text);
// `systemctl show a b c`: blocks of Key=Value separated by blank lines
std::vector<std::map<std::string, std::string>> parseShowBlocks(std::string_view text);
// Applies MainPID / MemoryCurrent / TasksCurrent / CPUUsageNSec from a show block ("[not set]" and UINT64_MAX -> -1).
void applyShowCounters(const std::map<std::string, std::string>& block, core::ServiceUnit& u);
// "{ path=/usr/bin/x ; argv[]=/usr/bin/x -a ; ignore_errors=no ; ... }" -> "/usr/bin/x -a"
std::string execStartToCommand(std::string_view value);
// Curated, labelled properties for the detail pane.
std::vector<std::pair<std::string, std::string>> curatedProps(const std::map<std::string, std::string>& show);
bool validUnitName(const std::string& n);
// Same character rules, accepting .service, .timer and .socket (read-only queries).
bool validUnitNameAny(const std::string& n);

}  // namespace psm::platform
