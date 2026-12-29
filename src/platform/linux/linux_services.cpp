#include "platform/linux/linux_services.hpp"

#include <algorithm>
#include <chrono>
#include <set>

#include "platform/linux/exec.hpp"
#include "platform/linux/service_parse.hpp"

namespace psm::core {

const char* serviceActionName(ServiceAction a) {
    switch (a) {
        case ServiceAction::Start: return "start";
        case ServiceAction::Stop: return "stop";
        case ServiceAction::Restart: return "restart";
        case ServiceAction::Enable: return "enable";
        case ServiceAction::Disable: return "disable";
    }
    return "?";
}

bool isCriticalService(const std::string& u) {
    static const std::set<std::string> exact = {"dbus.service", "dbus-broker.service", "systemd-logind.service", "systemd-journald.service", "systemd-udevd.service",
                                                "display-manager.service", "sddm.service", "gdm.service", "lightdm.service", "NetworkManager.service",
                                                "systemd-networkd.service", "systemd-resolved.service", "polkit.service", "sshd.service", "systemd-userdbd.service"};
    if (exact.count(u)) return true;
    for (const char* p : {"user@", "getty@", "session-", "plasma-", "gnome-shell", "systemd-"})
        if (u.rfind(p, 0) == 0) return true;
    return false;
}

std::unique_ptr<IServiceManager> createServiceManager() { return std::make_unique<platform::LinuxServiceManager>(); }

}  // namespace psm::core

namespace psm::platform {

namespace {

std::vector<std::string> sysctl(core::ServiceScope s, std::initializer_list<std::string> args) {
    std::vector<std::string> v = {"systemctl"};
    if (s == core::ServiceScope::User) v.push_back("--user");
    v.push_back("--no-pager");
    v.push_back("--no-ask-password");
    v.insert(v.end(), args.begin(), args.end());
    return v;
}

std::string firstLine(const std::string& s) {
    const size_t e = s.find('\n');
    return e == std::string::npos ? s : s.substr(0, e);
}

}  // namespace

core::ServiceListPtr LinuxServiceManager::list(core::ServiceScope scope) {
    const auto t0 = std::chrono::steady_clock::now();
    auto out = std::make_shared<core::ServiceList>();
    out->scope = scope;
    out->timestamp = std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count();

    auto lu = runCommand(sysctl(scope, {"list-units", "--type=service", "--all", "--plain", "--no-legend"}));
    if (!lu.started || lu.exitCode != 0) {
        out->error = !lu.started ? lu.err
                     : lu.timedOut ? "systemctl did not answer within 8 seconds."
                                   : (lu.err.empty() ? "systemctl list-units failed." : firstLine(lu.err));
        if (scope == core::ServiceScope::User && lu.started) out->error += "  (Is a systemd user manager running for this login?)";
        return out;
    }
    std::vector<core::ServiceUnit> units = parseListUnits(lu.out);

    FileCache& fc = cache_[int(scope)];
    if (!fc.valid || std::chrono::steady_clock::now() - fc.at > std::chrono::seconds(60)) {
        auto uf = runCommand(sysctl(scope, {"list-unit-files", "--type=service", "--plain", "--no-legend"}));
        if (uf.started && uf.exitCode == 0) {
            fc.files = parseUnitFiles(uf.out);
            fc.valid = true;
            fc.at = std::chrono::steady_clock::now();
        }
    }
    const std::map<std::string, std::string>& files = fc.files;
    std::set<std::string> have;
    for (auto& u : units) {
        have.insert(u.name);
        auto it = files.find(u.name);
        if (it != files.end()) u.fileState = it->second;
    }
    for (const auto& f : files)   // installed but not loaded: inactive by definition
        if (!have.count(f.first)) {
            core::ServiceUnit u;
            u.name = f.first;
            u.loadState = "unloaded";
            u.activeState = "inactive";
            u.subState = "dead";
            u.fileState = f.second;
            units.push_back(std::move(u));
        }

    // Counters only exist for units that are doing something.
    std::vector<std::string> busy;
    for (const auto& u : units)
        if (u.activeState != "inactive" && u.loadState == "loaded") busy.push_back(u.name);
    std::map<std::string, std::map<std::string, std::string>> byId;
    for (size_t i = 0; i < busy.size(); i += 150) {
        std::vector<std::string> argv = sysctl(scope, {"show", "-p", "Id,MainPID,MemoryCurrent,TasksCurrent,CPUUsageNSec"});
        argv.insert(argv.end(), busy.begin() + long(i), busy.begin() + long(std::min(busy.size(), i + 150)));
        auto sh = runCommand(argv);
        if (!sh.started || sh.exitCode != 0) continue;
        for (auto& b : parseShowBlocks(sh.out)) byId[b["Id"]] = std::move(b);
    }
    for (auto& u : units) {
        auto it = byId.find(u.name);
        if (it != byId.end()) applyShowCounters(it->second, u);
    }
    std::sort(units.begin(), units.end(), [](const auto& a, const auto& b) { return a.name < b.name; });
    out->units = std::move(units);
    out->costMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    return out;
}

core::ServiceDetailPtr LinuxServiceManager::detail(core::ServiceScope scope, const std::string& unit, int journalLines) {
    auto d = std::make_shared<core::ServiceDetail>();
    d->scope = scope;
    d->name = unit;
    if (!validUnitName(unit)) {
        d->error = "Not a valid service unit name.";
        return d;
    }
    auto sh = runCommand(sysctl(scope, {"show", unit}));
    if (!sh.started || sh.exitCode != 0) {
        d->error = !sh.started ? sh.err : firstLine(sh.err.empty() ? "systemctl show failed." : sh.err);
    } else {
        auto blocks = parseShowBlocks(sh.out);
        if (!blocks.empty()) d->props = curatedProps(blocks.front());
    }
    std::vector<std::string> j = {"journalctl", "--no-pager", "-o", "short-iso", "-n", std::to_string(journalLines), "-u", unit};
    if (scope == core::ServiceScope::User) j.insert(j.begin() + 1, "--user");
    auto jr = runCommand(j, 8000, 1u << 20);
    if (!jr.started) {
        d->journalError = jr.err;
    } else if (jr.exitCode != 0) {
        d->journalError = firstLine(jr.err.empty() ? "journalctl failed." : jr.err);
    } else {
        size_t pos = 0;
        while (pos < jr.out.size()) {
            size_t e = jr.out.find('\n', pos);
            if (e == std::string::npos) e = jr.out.size();
            std::string line = jr.out.substr(pos, e - pos);
            pos = e + 1;
            if (!line.empty()) d->journal.push_back(std::move(line));
        }
        if (d->journal.size() == 1 && d->journal[0].rfind("-- No entries --", 0) == 0) d->journal.clear();
        if (d->journal.empty() && jr.err.empty()) d->journalError = "No journal entries for this unit (or you are not allowed to read them: join the systemd-journal or adm group).";
        else if (!jr.err.empty() && d->journal.empty()) d->journalError = firstLine(jr.err);
    }
    return d;
}

core::ActionResult LinuxServiceManager::act(core::ServiceScope scope, const std::string& unit, core::ServiceAction action) {
    core::ActionResult r;
    if (!validUnitName(unit)) {
        r.message = "Not a valid service unit name.";
        return r;
    }
    cache_[int(scope)].valid = false;   // enable/disable change unit-file state
    auto c = runCommand(sysctl(scope, {core::serviceActionName(action), unit}), 60000);
    if (!c.started) {
        r.message = c.err;
        return r;
    }
    if (c.timedOut) {
        r.message = "systemctl did not finish within 60 seconds (an authentication prompt may be waiting).";
        return r;
    }
    r.ok = c.exitCode == 0;
    r.message = !c.err.empty() ? c.err : (c.out.empty() ? std::string(r.ok ? "Done." : "Failed.") : c.out);
    while (!r.message.empty() && (r.message.back() == '\n' || r.message.back() == ' ')) r.message.pop_back();
    return r;
}

}  // namespace psm::platform
