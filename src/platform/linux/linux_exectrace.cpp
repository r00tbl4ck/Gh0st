#include <linux/cn_proc.h>
#include <linux/connector.h>
#include <linux/netlink.h>
#include <poll.h>
#include <pwd.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstring>

#include "core/exectrace.hpp"
#include "platform/linux/exec_parse.hpp"
#include "platform/linux/procfs.hpp"

namespace psm::core {

namespace {

double nowEpoch() { return std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count(); }

std::string trimNl(std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\0')) s.pop_back();
    return s;
}

// Reads what /proc still knows about a just-exec'ed process. It may already be gone.
void enrich(ExecEvent& e) {
    const std::string dir = "/proc/" + std::to_string(e.pid);
    auto comm = platform::readFile(dir + "/comm", 256);
    auto cmd = platform::readFile(dir + "/cmdline", 4096);
    if (!comm && !cmd) {
        e.gone = true;
        return;
    }
    if (comm) e.comm = trimNl(*comm);
    if (cmd) {
        for (char& c : *cmd)
            if (c == '\0') c = ' ';
        e.cmdline = trimNl(*cmd);
        while (!e.cmdline.empty() && e.cmdline.back() == ' ') e.cmdline.pop_back();
    }
    char buf[512];
    const ssize_t n = ::readlink((dir + "/exe").c_str(), buf, sizeof buf - 1);
    if (n > 0) e.exe.assign(buf, size_t(n));
    if (auto st = platform::readFile(dir + "/status", 4096)) {
        const size_t u = st->find("\nUid:");
        if (u != std::string::npos) e.uid = unsigned(std::strtoul(st->c_str() + u + 5, nullptr, 10));
        const size_t pp = st->find("\nPPid:");
        if (pp != std::string::npos) e.ppid = int(std::strtol(st->c_str() + pp + 6, nullptr, 10));
        if (const passwd* pw = ::getpwuid(e.uid)) e.user = pw->pw_name;
        else e.user = std::to_string(e.uid);
    }
    if (e.ppid > 0)
        if (auto pc = platform::readFile("/proc/" + std::to_string(e.ppid) + "/comm", 256)) e.parentComm = trimNl(*pc);
}

class LinuxExecTracer : public IExecTracer {
public:
    ~LinuxExecTracer() override { stop(); }

    bool start(std::string& error) override {
        if (fd_ >= 0) return true;
        fd_ = ::socket(PF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_CONNECTOR);
        if (fd_ < 0) {
            error = std::string("Cannot open a netlink socket: ") + std::strerror(errno);
            return false;
        }
        int rcvbuf = 4 << 20;
        ::setsockopt(fd_, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);
        sockaddr_nl sa{};
        sa.nl_family = AF_NETLINK;
        sa.nl_groups = CN_IDX_PROC;
        sa.nl_pid = uint32_t(::getpid());
        if (::bind(fd_, reinterpret_cast<sockaddr*>(&sa), sizeof sa) != 0) {
            const int e = errno;
            fail(error, e, "binding to the process-event connector");
            return false;
        }
        // Subscribe: nlmsghdr + cn_msg + PROC_CN_MCAST_LISTEN
        alignas(NLMSG_ALIGNTO) char msg[NLMSG_SPACE(sizeof(cn_msg) + sizeof(proc_cn_mcast_op))] = {};
        auto* nh = reinterpret_cast<nlmsghdr*>(msg);
        nh->nlmsg_len = NLMSG_LENGTH(sizeof(cn_msg) + sizeof(proc_cn_mcast_op));
        nh->nlmsg_type = NLMSG_DONE;
        nh->nlmsg_pid = uint32_t(::getpid());
        auto* cm = reinterpret_cast<cn_msg*>(NLMSG_DATA(nh));
        cm->id.idx = CN_IDX_PROC;
        cm->id.val = CN_VAL_PROC;
        cm->len = sizeof(proc_cn_mcast_op);
        const proc_cn_mcast_op op = PROC_CN_MCAST_LISTEN;
        std::memcpy(cm->data, &op, sizeof op);
        if (::send(fd_, nh, nh->nlmsg_len, 0) < 0) {
            const int e = errno;
            fail(error, e, "subscribing to process events");
            return false;
        }
        stats_ = {};
        return true;
    }

    void stop() override {
        if (fd_ < 0) return;
        // Unsubscribe politely so the kernel stops generating events when nobody listens.
        alignas(NLMSG_ALIGNTO) char msg[NLMSG_SPACE(sizeof(cn_msg) + sizeof(proc_cn_mcast_op))] = {};
        auto* nh = reinterpret_cast<nlmsghdr*>(msg);
        nh->nlmsg_len = NLMSG_LENGTH(sizeof(cn_msg) + sizeof(proc_cn_mcast_op));
        nh->nlmsg_type = NLMSG_DONE;
        nh->nlmsg_pid = uint32_t(::getpid());
        auto* cm = reinterpret_cast<cn_msg*>(NLMSG_DATA(nh));
        cm->id.idx = CN_IDX_PROC;
        cm->id.val = CN_VAL_PROC;
        cm->len = sizeof(proc_cn_mcast_op);
        const proc_cn_mcast_op op = PROC_CN_MCAST_IGNORE;
        std::memcpy(cm->data, &op, sizeof op);
        (void)::send(fd_, nh, nh->nlmsg_len, MSG_DONTWAIT);
        ::close(fd_);
        fd_ = -1;
    }

    bool running() const override { return fd_ >= 0; }

    std::vector<ExecEvent> poll() override {
        std::vector<ExecEvent> out;
        if (fd_ < 0) return out;
        alignas(8) static thread_local char buf[64 * 1024];
        for (int i = 0; i < 256; ++i) {   // bounded per call so a fork storm cannot starve the caller
            const ssize_t n = ::recv(fd_, buf, sizeof buf, 0);
            if (n < 0) {
                if (errno == ENOBUFS) { ++stats_.lost; continue; }
                if (errno == EINTR) continue;
                break;   // EAGAIN: drained
            }
            auto evs = platform::parseConnectorBuffer(reinterpret_cast<const uint8_t*>(buf), size_t(n), nowEpoch());
            for (auto& e : evs) {
                if (e.kind == ExecEvent::Kind::Exec) enrich(e);
                out.push_back(std::move(e));
            }
        }
        stats_.events += out.size();
        return out;
    }

    ExecTraceStats stats() const override { return stats_; }

private:
    void fail(std::string& error, int e, const char* what) {
        if (e == EPERM || e == EACCES)
            error = std::string("Not permitted while ") + what +
                    ". On this kernel exec tracing needs CAP_NET_ADMIN, which Gh0st does not have. Grant it to the binary (it can then also manage network settings, so this is opt-in):\n  sudo setcap cap_net_admin,cap_net_raw+ep $(readlink -f /proc/self/exe)  # or the path to gh0st";
        else if (e == EOPNOTSUPP || e == ENOENT || e == EPROTONOSUPPORT)
            error = std::string("This kernel does not offer the process-event connector (CONFIG_PROC_EVENTS) here, or Gh0st runs inside a container/namespace where it is disabled.");
        else
            error = std::string("Failed while ") + what + ": " + std::strerror(e);
        ::close(fd_);
        fd_ = -1;
    }

    int fd_ = -1;
    ExecTraceStats stats_;
};

}  // namespace

std::unique_ptr<IExecTracer> createExecTracer() { return std::make_unique<LinuxExecTracer>(); }

}  // namespace psm::core
