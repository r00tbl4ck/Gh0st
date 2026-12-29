#include <algorithm>
#include <chrono>
#include <map>

#include "core/units.hpp"
#include "platform/linux/exec.hpp"
#include "platform/linux/service_parse.hpp"
#include "platform/linux/unit_parse.hpp"

namespace psm::core {

namespace {

using platform::runCommand;

std::vector<std::string> ctl(ServiceScope s, std::initializer_list<std::string> args) {
    std::vector<std::string> v = {"systemctl"};
    if (s == ServiceScope::User) v.push_back("--user");
    v.push_back("--no-pager");
    v.push_back("--no-ask-password");
    v.insert(v.end(), args.begin(), args.end());
    return v;
}

double nowEpoch() { return std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count(); }

// `systemctl show` for many units at once, keyed by Id.
std::map<std::string, platform::ShowBlock> showMany(ServiceScope scope, const std::vector<std::string>& names, const std::string& props) {
    std::map<std::string, platform::ShowBlock> out;
    for (size_t i = 0; i < names.size(); i += 100) {
        std::vector<std::string> argv = ctl(scope, {"show", "-p", "Id," + props});
        for (size_t k = i; k < names.size() && k < i + 100; ++k)
            if (platform::validUnitNameAny(names[k])) argv.push_back(names[k]);
        auto r = runCommand(argv);
        if (!r.started || r.exitCode != 0) continue;
        for (auto& b : platform::parseShowMulti(r.out))
            for (auto& p : b)
                if (p.first == "Id") { out[p.second] = b; break; }
    }
    return out;
}

class LinuxUnitManager : public IUnitManager {
public:
    TimerListPtr timers(ServiceScope scope) override {
        auto res = std::make_shared<TimerList>();
        res->scope = scope;
        const auto t0 = std::chrono::steady_clock::now();
        res->timestamp = nowEpoch();
        auto r = runCommand(ctl(scope, {"list-timers", "--all", "--output=json"}));
        if (!r.started) {
            res->error = "systemctl could not be started: systemd is not available here.";
        } else if (r.exitCode != 0) {
            res->error = "systemctl list-timers failed: " + (r.err.empty() ? std::string("exit code ") + std::to_string(r.exitCode) : r.err.substr(0, r.err.find('\n')));
        } else if (!platform::parseTimersJson(r.out, res->timers)) {
            res->error = "This systemd is too old to list timers as JSON (needs systemd 246 or newer), so the timers cannot be shown.";
        }
        if (res->error.empty()) {
            std::vector<std::string> names;
            for (auto& t : res->timers) names.push_back(t.name);
            const auto info = showMany(scope, names, "Description,ActiveState,SubState,UnitFileState,Unit,TimersCalendar,TimersMonotonic,Result");
            for (auto& t : res->timers) {
                auto it = info.find(t.name);
                if (it != info.end()) platform::applyTimerShow(it->second, t);
            }
            std::sort(res->timers.begin(), res->timers.end(), [](const TimerUnit& a, const TimerUnit& b) {
                if ((a.nextEpoch > 0) != (b.nextEpoch > 0)) return a.nextEpoch > 0;
                return a.nextEpoch != b.nextEpoch ? a.nextEpoch < b.nextEpoch : a.name < b.name;
            });
        }
        res->costMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        return res;
    }

    SocketListPtr sockets(ServiceScope scope) override {
        auto res = std::make_shared<SocketList>();
        res->scope = scope;
        const auto t0 = std::chrono::steady_clock::now();
        res->timestamp = nowEpoch();
        auto r = runCommand(ctl(scope, {"list-units", "--type=socket", "--all", "--plain", "--no-legend"}));
        if (!r.started) res->error = "systemctl could not be started: systemd is not available here.";
        else if (r.exitCode != 0) res->error = "systemctl list-units failed: " + (r.err.empty() ? std::string("exit code ") + std::to_string(r.exitCode) : r.err.substr(0, r.err.find('\n')));
        if (res->error.empty()) {
            const auto names = platform::parseUnitNames(r.out);
            const auto info = showMany(scope, names, "Description,ActiveState,SubState,UnitFileState,Triggers,Listen,Accept,NAccepted,NConnections");
            for (auto& n : names) {
                SocketUnit s;
                s.name = n;
                auto it = info.find(n);
                if (it != info.end()) platform::applySocketShow(it->second, s);
                res->sockets.push_back(std::move(s));
            }
            std::sort(res->sockets.begin(), res->sockets.end(), [](auto& a, auto& b) { return a.name < b.name; });
        }
        res->costMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        return res;
    }
};

}  // namespace

std::unique_ptr<IUnitManager> createUnitManager() { return std::make_unique<LinuxUnitManager>(); }

}  // namespace psm::core
