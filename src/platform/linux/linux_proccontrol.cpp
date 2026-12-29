#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cmath>
#include <cstring>

#include "core/proccontrol.hpp"
#include "platform/linux/procfs.hpp"

namespace psm::core {

namespace {

std::string errText(int e, const char* what) {
    switch (e) {
        case ESRCH: return "The process no longer exists.";
        case EPERM:
        case EACCES:
            return std::string("Permission denied for ") + what +
                   ". The process belongs to another user or the change needs a capability (CAP_KILL / CAP_SYS_NICE). Gh0st never escalates privileges itself: run it as that user, or from a root shell, if you really need this.";
        case EINVAL: return std::string("The kernel rejected the request (invalid argument) for ") + what + ".";
        default: return std::string(what) + " failed: " + std::strerror(e);
    }
}

class LinuxProcessController : public IProcessController {
public:
    double startTime(int pid) override {
        if (pid <= 0) return 0;
        auto st = platform::readFile("/proc/" + std::to_string(pid) + "/stat", 4096);
        if (!st) return 0;
        const size_t rp = st->rfind(')');
        if (rp == std::string::npos) return 0;
        // fields after ")": state(3) ... starttime is field 22 -> token index 19 counting state as 0
        size_t pos = rp + 2;
        int idx = 0;
        while (pos < st->size() && idx < 19) {
            pos = st->find(' ', pos);
            if (pos == std::string::npos) return 0;
            ++pos;
            ++idx;
        }
        const unsigned long long ticks = std::strtoull(st->c_str() + pos, nullptr, 10);
        auto bt = platform::readFile("/proc/stat", 1 << 16);
        double boot = 0;
        if (bt) {
            const size_t b = bt->find("\nbtime ");
            if (b != std::string::npos) boot = std::strtod(bt->c_str() + b + 7, nullptr);
        }
        const double hz = double(sysconf(_SC_CLK_TCK));
        return boot + double(ticks) / hz;
    }

    // Guards every mutating call: not ourselves, not PID 1/0/-1, and the PID still names the process the user saw.
    bool guard(int pid, double expected, ControlResult& r) {
        if (pid <= 1) {
            r.message = pid == 1 ? "Refused: PID 1 (the init system) is never signalled." : "Refused: invalid PID.";
            return false;
        }
        if (pid == ::getpid()) {
            r.message = "Refused: Gh0st does not act on itself.";
            return false;
        }
        const double now = startTime(pid);
        if (now <= 0) {
            r.message = "The process no longer exists.";
            return false;
        }
        if (expected > 0 && std::fabs(now - expected) > 0.5) {
            r.message = "The process with this PID has changed since it was listed (the PID was reused). Nothing was done.";
            return false;
        }
        return true;
    }

    ControlResult signal(int pid, double expected, SignalAction a) override {
        ControlResult r;
        if (!guard(pid, expected, r)) return r;
        const int sig = a == SignalAction::Terminate ? SIGTERM : a == SignalAction::Kill ? SIGKILL : a == SignalAction::Suspend ? SIGSTOP : SIGCONT;
        // A pidfd pins the process we checked, so a PID reused between the check and the signal cannot be hit.
        const long fd = ::syscall(SYS_pidfd_open, pid, 0);
        long rc;
        int e;
        if (fd >= 0) {
            rc = ::syscall(SYS_pidfd_send_signal, int(fd), sig, nullptr, 0);
            e = errno;
            ::close(int(fd));
        } else if (errno == ENOSYS) {
            rc = ::kill(pid, sig);
            e = errno;
        } else {
            rc = -1;
            e = errno;
        }
        if (rc != 0) {
            r.message = errText(e, signalActionName(a));
            return r;
        }
        r.ok = true;
        r.message = std::string(signalActionName(a)) + " sent to PID " + std::to_string(pid) + ". The signal was delivered; the process decides how to react.";
        return r;
    }

    ControlResult setNice(int pid, double expected, int nice) override {
        ControlResult r;
        if (!validNiceValue(nice)) {
            r.message = "Nice value must be between -20 and 19.";
            return r;
        }
        if (!guard(pid, expected, r)) return r;
        errno = 0;
        if (::setpriority(PRIO_PROCESS, id_t(pid), nice) != 0) {
            const int e = errno;
            r.message = (e == EACCES || e == EPERM) ? "Permission denied. Raising a process's nice value (lowering its priority) works on your own processes; lowering it needs CAP_SYS_NICE or an RLIMIT_NICE allowance. Gh0st never escalates privileges itself."
                                                    : errText(e, "changing priority");
            return r;
        }
        r.ok = true;
        r.message = "Nice value of PID " + std::to_string(pid) + " set to " + std::to_string(nice) + ".";
        return r;
    }

    AffinityInfo getAffinity(int pid) override {
        AffinityInfo a;
        a.cpuCount = int(sysconf(_SC_NPROCESSORS_ONLN));
        cpu_set_t set;
        CPU_ZERO(&set);
        if (::sched_getaffinity(pid, sizeof set, &set) != 0) {
            a.error = errText(errno, "reading CPU affinity");
            return a;
        }
        for (int i = 0; i < CPU_SETSIZE; ++i)
            if (CPU_ISSET(i, &set)) a.cpus.push_back(i);
        a.ok = true;
        return a;
    }

    ControlResult setAffinity(int pid, double expected, const std::vector<int>& cpus) override {
        ControlResult r;
        if (cpus.empty()) {
            r.message = "Select at least one CPU: a process with no allowed CPU cannot run.";
            return r;
        }
        cpu_set_t set;
        CPU_ZERO(&set);
        for (int c : cpus) {
            if (c < 0 || c >= CPU_SETSIZE) {
                r.message = "CPU number out of range.";
                return r;
            }
            CPU_SET(c, &set);
        }
        if (!guard(pid, expected, r)) return r;
        if (::sched_setaffinity(pid, sizeof set, &set) != 0) {
            const int e = errno;
            r.message = e == EINVAL ? "None of the selected CPUs is available to this process (offline, or excluded by its cpuset/cgroup)." : errText(e, "changing CPU affinity");
            return r;
        }
        r.ok = true;
        r.message = "CPU affinity of PID " + std::to_string(pid) + " set to " + std::to_string(cpus.size()) + " CPU(s).";
        return r;
    }
};

}  // namespace

std::unique_ptr<IProcessController> createProcessController() { return std::make_unique<LinuxProcessController>(); }

}  // namespace psm::core
