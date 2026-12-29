#pragma once
// Pure parsers for `systemctl list-timers --output=json` and `systemctl show` (tested on fixtures).
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "core/units.hpp"

namespace psm::platform {

// [{"next":1798520400000000,"last":..,"unit":"x.timer","activates":"x.service"}, ...] ; microseconds since epoch, null -> -1.
// Returns false when the text is not that shape (old systemd without JSON output).
bool parseTimersJson(std::string_view text, std::vector<core::TimerUnit>& out);

// `systemctl show` blocks keeping repeated keys (Listen= appears once per address).
using ShowBlock = std::vector<std::pair<std::string, std::string>>;
std::vector<ShowBlock> parseShowMulti(std::string_view text);

// First column of `systemctl list-units --plain --no-legend`.
std::vector<std::string> parseUnitNames(std::string_view text);

// "{ OnCalendar=Mon *-*-* 00:00:00 ; next_elapse=... }" -> "OnCalendar=Mon *-*-* 00:00:00"
std::string scheduleFromProp(std::string_view value);

void applyTimerShow(const ShowBlock& b, core::TimerUnit& t);
void applySocketShow(const ShowBlock& b, core::SocketUnit& s);

}  // namespace psm::platform
