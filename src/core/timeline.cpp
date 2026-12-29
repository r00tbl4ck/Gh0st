#include "core/timeline.hpp"

#include <cmath>
#include <algorithm>
#include <cstdio>

namespace psm::core {

const char* eventCategoryName(EventCategory c) {
    switch (c) {
        case EventCategory::Process: return "Process";
        case EventCategory::Network: return "Network";
        case EventCategory::Service: return "Service";
        case EventCategory::Interface: return "Interface";
        case EventCategory::Monitor: return "Monitor";
    }
    return "?";
}

namespace {

std::string procTitle(const std::string& name, int pid) { return (name.empty() ? std::string("?") : name) + " (pid " + std::to_string(pid) + ")"; }

std::string duration(double s) {
    char b[48];
    if (s < 1) return "under a second";
    if (s < 90) std::snprintf(b, sizeof b, "%.0f s", s);
    else if (s < 5400) std::snprintf(b, sizeof b, "%.0f min", s / 60);
    else if (s < 172800) std::snprintf(b, sizeof b, "%.1f h", s / 3600);
    else std::snprintf(b, sizeof b, "%.1f days", s / 86400);
    return b;
}

bool tempPath(const std::string& p) { return p.rfind("/tmp/", 0) == 0 || p.rfind("/var/tmp/", 0) == 0 || p.rfind("/dev/shm/", 0) == 0; }

std::string endpoint(const std::string& a, uint16_t p) { return (a.find(':') != std::string::npos ? "[" + a + "]" : a) + ":" + std::to_string(p); }

std::string sockKey(const SocketInfo& s, bool listening) {
    std::string k = std::string(sockProtoName(s.proto, s.ipv6)) + (listening ? " L " : " C ") + endpoint(s.localAddr, s.localPort);
    if (!listening) k += " > " + endpoint(s.remoteAddr, s.remotePort);
    return k;
}

std::string who(const SocketInfo& s) { return s.pid > 0 ? procTitle(s.process, s.pid) : std::string("unknown owner"); }

}  // namespace

TimelineEvent TimelineBuilder::make(double t, EventCategory c, std::string kind, std::string title, std::string detail, Severity sev, int pid) {
    TimelineEvent e;
    e.seq = seq_++;
    e.time = t;
    e.category = c;
    e.kind = std::move(kind);
    e.title = std::move(title);
    e.detail = std::move(detail);
    e.severity = sev;
    e.pid = pid;
    return e;
}

std::vector<TimelineEvent> TimelineBuilder::feed(const SystemSnapshot& s, double now) {
    std::vector<TimelineEvent> out;
    std::map<int, ProcessInfo> cur;
    for (const auto& p : s.processes) cur[p.pid] = p;
    if (!haveSys_) {
        haveSys_ = true;
        prevProcs_ = std::move(cur);
        out.push_back(make(now, EventCategory::Monitor, "monitoring started", "Gh0st started watching",
                           std::to_string(prevProcs_.size()) + " processes were already running; only changes after this point are recorded.", Severity::Info, 0));
        return out;
    }
    auto same = [](const ProcessInfo& a, const ProcessInfo& b) { return a.startEpoch == b.startEpoch || (a.startEpoch == 0 && b.startEpoch == 0); };
    for (const auto& [pid, p] : cur) {
        auto it = prevProcs_.find(pid);
        if (it != prevProcs_.end() && same(it->second, p)) continue;
        if (tracedExec_.erase(pid)) continue;   // already reported, in real time, by the exec trace
        auto par = cur.find(p.ppid);
        std::string detail = p.user + "  ·  " + (p.cmdline.empty() ? p.name : p.cmdline);
        if (par != cur.end()) detail += "  ·  parent " + procTitle(par->second.name, p.ppid);
        else if (p.ppid > 0) detail += "  ·  parent pid " + std::to_string(p.ppid);
        const bool tmp = tempPath(p.exePath);
        if (tmp) detail += "  ·  runs from " + p.exePath;
        out.push_back(make(now, EventCategory::Process, "started", procTitle(p.name, pid), detail, tmp ? Severity::Notable : Severity::Info, pid));
    }
    for (const auto& [pid, p] : prevProcs_) {
        auto it = cur.find(pid);
        if (it != cur.end() && same(p, it->second)) continue;
        if (tracedExit_.erase(pid)) continue;
        std::string detail = p.user + "  ·  " + (p.cmdline.empty() ? p.name : p.cmdline);
        if (p.startEpoch > 0 && now > p.startEpoch) detail += "  ·  ran for " + duration(now - p.startEpoch);
        out.push_back(make(now, EventCategory::Process, "exited", procTitle(p.name, pid), detail, Severity::Info, pid));
    }
    prevProcs_ = std::move(cur);
    pruneTraced(now);
    return out;
}

void TimelineBuilder::pruneTraced(double now) {
    for (auto* m : {&tracedExec_, &tracedExit_, &execTime_})
        for (auto it = m->begin(); it != m->end();) it = now - it->second > 60 ? m->erase(it) : std::next(it);
}

std::vector<TimelineEvent> TimelineBuilder::feed(const std::vector<ExecEvent>& evs) {
    std::vector<TimelineEvent> out;
    for (const auto& e : evs) {
        if (e.kind == ExecEvent::Kind::Exec) {
            std::string name = e.comm.empty() ? std::string(e.gone ? "?" : "") : e.comm;
            std::string detail;
            if (e.gone) {
                detail = "exited before Gh0st could read its details (a very short-lived process)";
            } else {
                detail = e.user + "  ·  " + (e.cmdline.empty() ? e.comm : e.cmdline);
                if (e.ppid > 0) detail += "  ·  parent " + (e.parentComm.empty() ? std::string("pid ") + std::to_string(e.ppid) : procTitle(e.parentComm, e.ppid));
                if (!e.exe.empty() && tempPath(e.exe)) detail += "  ·  runs from " + e.exe;
            }
            const bool tmp = !e.exe.empty() && tempPath(e.exe);
            out.push_back(make(e.time, EventCategory::Process, "exec", procTitle(name, e.pid), detail, tmp ? Severity::Notable : Severity::Info, e.pid));
            tracedExec_[e.pid] = e.time;
            execTime_[e.pid] = e.time;
        } else {
            std::string detail = e.signalled ? "killed by signal " + std::to_string(e.exitCode) : "exit code " + std::to_string(e.exitCode);
            auto it = execTime_.find(e.pid);
            if (it != execTime_.end() && e.time >= it->second) {
                {
                const double dt = e.time - it->second;
                detail += "  ·  ran for " + (dt < 1.0 ? std::to_string(std::lround(dt * 1000)) + " ms" : duration(dt));
            }
                execTime_.erase(it);
            }
            std::string name;
            auto pit = prevProcs_.find(e.pid);
            if (pit != prevProcs_.end()) name = pit->second.name;
            out.push_back(make(e.time, EventCategory::Process, "exited", procTitle(name, e.pid), detail, Severity::Info, e.pid));
            tracedExit_[e.pid] = e.time;
        }
        pruneTraced(e.time);
    }
    return out;
}

std::vector<TimelineEvent> TimelineBuilder::feed(const NetSnapshot& s) {
    std::vector<TimelineEvent> out;
    if (s.parts & NetSockets) {
        std::map<std::string, SocketInfo> cur;
        for (const auto& k : s.sockets) {
            if (k.proto == SockProto::Unix || k.proto == SockProto::Raw) continue;
            if (k.proto == SockProto::Tcp && k.state == "ESTABLISHED") cur[sockKey(k, false)] = k;
            else if ((k.proto == SockProto::Tcp && k.listening) || ((k.proto == SockProto::Udp || k.proto == SockProto::UdpLite) && k.bound)) cur[sockKey(k, true)] = k;
        }
        if (haveSockets_) {
            for (const auto& [key, k] : cur) {
                if (prevSockets_.count(key)) continue;
                const bool listen = k.listening || k.bound;
                if (listen) {
                    const bool exposed = k.scope == BindScope::AllInterfaces || k.scope == BindScope::Specific;
                    out.push_back(make(s.timestamp, EventCategory::Network, "listening", who(k),
                                       std::string(sockProtoName(k.proto, k.ipv6)) + " " + endpoint(k.localAddr, k.localPort) + (exposed ? "  ·  reachable from the network" : "  ·  loopback/local only"),
                                       exposed ? Severity::Notable : Severity::Info, k.pid));
                } else {
                    out.push_back(make(s.timestamp, EventCategory::Network, "connected", who(k),
                                       std::string(sockProtoName(k.proto, k.ipv6)) + " " + endpoint(k.localAddr, k.localPort) + " → " + endpoint(k.remoteAddr, k.remotePort), Severity::Info, k.pid));
                }
            }
            for (const auto& [key, k] : prevSockets_) {
                if (cur.count(key)) continue;
                const bool listen = k.listening || k.bound;
                out.push_back(make(s.timestamp, EventCategory::Network, listen ? "stopped listening" : "closed", who(k),
                                   listen ? std::string(sockProtoName(k.proto, k.ipv6)) + " " + endpoint(k.localAddr, k.localPort)
                                          : std::string(sockProtoName(k.proto, k.ipv6)) + " " + endpoint(k.localAddr, k.localPort) + " → " + endpoint(k.remoteAddr, k.remotePort),
                                   Severity::Info, k.pid));
            }
        } else {
            int listeners = 0, established = 0;
            for (const auto& [key, k] : cur) (k.listening || k.bound ? listeners : established)++;
            out.push_back(make(s.timestamp, EventCategory::Monitor, "baseline", "Network baseline recorded",
                               std::to_string(established) + " established connections and " + std::to_string(listeners) + " listening sockets were already open.", Severity::Info, 0));
        }
        haveSockets_ = true;
        prevSockets_ = std::move(cur);
    }
    if (s.parts & NetIfaces) {
        std::map<std::string, InterfaceInfo> cur;
        for (const auto& i : s.ifaces) cur[i.name] = i;
        if (haveIfaces_) {
            auto addrs = [](const InterfaceInfo& i) {
                std::vector<std::string> v;
                for (const auto& a : i.addrs) v.push_back(a.addr + "/" + std::to_string(a.prefix));
                std::sort(v.begin(), v.end());
                return v;
            };
            for (const auto& [name, i] : cur) {
                auto it = prevIfaces_.find(name);
                if (it == prevIfaces_.end()) {
                    out.push_back(make(s.timestamp, EventCategory::Interface, "appeared", name, i.type + (i.mac.empty() ? "" : "  ·  " + i.mac), Severity::Info, 0));
                    continue;
                }
                const auto& o = it->second;
                if (o.operState != i.operState || o.up != i.up) {
                    out.push_back(make(s.timestamp, EventCategory::Interface, i.operState == "up" || (i.up && i.running) ? "link up" : "link down", name,
                                       o.operState + " → " + i.operState, Severity::Info, 0));
                }
                const auto a0 = addrs(o), a1 = addrs(i);
                std::vector<std::string> added, removed;
                std::set_difference(a1.begin(), a1.end(), a0.begin(), a0.end(), std::back_inserter(added));
                std::set_difference(a0.begin(), a0.end(), a1.begin(), a1.end(), std::back_inserter(removed));
                for (const auto& a : added) out.push_back(make(s.timestamp, EventCategory::Interface, "address added", name, a, Severity::Info, 0));
                for (const auto& a : removed) out.push_back(make(s.timestamp, EventCategory::Interface, "address removed", name, a, Severity::Info, 0));
            }
            for (const auto& [name, i] : prevIfaces_)
                if (!cur.count(name)) out.push_back(make(s.timestamp, EventCategory::Interface, "removed", name, i.type, Severity::Info, 0));
        }
        haveIfaces_ = true;
        prevIfaces_ = std::move(cur);
    }
    return out;
}

std::vector<TimelineEvent> TimelineBuilder::feed(const ServiceList& s) {
    std::vector<TimelineEvent> out;
    if (!s.error.empty()) return out;
    const int sc = int(s.scope);
    const std::string scopeName = s.scope == ServiceScope::User ? "user" : "system";
    std::map<std::string, ServiceUnit> cur;
    for (const auto& u : s.units)
        if (u.loadState == "loaded") cur[u.name] = u;
    if (haveSvc_[sc]) {
        auto& prev = prevSvc_[sc];
        for (const auto& [name, u] : cur) {
            auto it = prev.find(name);
            const std::string now = u.activeState + "/" + u.subState;
            if (it == prev.end()) {
                out.push_back(make(s.timestamp, EventCategory::Service, "loaded", name, scopeName + " service appeared as " + now, u.activeState == "failed" ? Severity::Review : Severity::Info, 0));
                continue;
            }
            const auto& o = it->second;
            if (o.activeState == u.activeState && o.subState == u.subState) continue;
            std::string kind = u.activeState == "active" ? "started" : u.activeState == "failed" ? "failed" : u.activeState == "inactive" ? "stopped" : u.activeState;
            out.push_back(make(s.timestamp, EventCategory::Service, kind, name,
                               scopeName + " service  ·  " + o.activeState + "/" + o.subState + " → " + now + (u.mainPid > 0 ? "  ·  main pid " + std::to_string(u.mainPid) : ""),
                               u.activeState == "failed" ? Severity::Review : Severity::Info, u.mainPid));
        }
        for (const auto& [name, u] : prev)
            if (!cur.count(name)) out.push_back(make(s.timestamp, EventCategory::Service, "unloaded", name, scopeName + " service no longer loaded (was " + u.activeState + ")", Severity::Info, 0));
    } else {
        int active = 0, failed = 0;
        for (const auto& [n, u] : cur) {
            if (u.activeState == "active") ++active;
            if (u.activeState == "failed") ++failed;
        }
        out.push_back(make(s.timestamp, EventCategory::Monitor, "baseline", "Service baseline (" + scopeName + ")",
                           std::to_string(cur.size()) + " loaded services, " + std::to_string(active) + " active, " + std::to_string(failed) + " failed.", failed ? Severity::Notable : Severity::Info, 0));
    }
    haveSvc_[sc] = true;
    prevSvc_[sc] = std::move(cur);
    return out;
}

}  // namespace psm::core
