#include "platform/linux/exec.hpp"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstring>

namespace psm::platform {

CommandResult runCommand(const std::vector<std::string>& argv, int timeoutMs, size_t maxBytes) {
    CommandResult r;
    if (argv.empty()) return r;
    int po[2], pe[2], pf[2];   // stdout, stderr, exec-failure report
    if (pipe2(po, O_CLOEXEC) != 0) return r;
    if (pipe2(pe, O_CLOEXEC) != 0) { close(po[0]); close(po[1]); return r; }
    if (pipe2(pf, O_CLOEXEC) != 0) { close(po[0]); close(po[1]); close(pe[0]); close(pe[1]); return r; }
    const pid_t pid = fork();
    if (pid < 0) {
        for (int fd : {po[0], po[1], pe[0], pe[1], pf[0], pf[1]}) close(fd);
        return r;
    }
    if (pid == 0) {
        dup2(po[1], 1);
        dup2(pe[1], 2);
        const int dn = open("/dev/null", O_RDONLY);
        if (dn >= 0) dup2(dn, 0);
        std::vector<char*> a;
        for (const auto& s : argv) a.push_back(const_cast<char*>(s.c_str()));
        a.push_back(nullptr);
        setenv("LC_ALL", "C", 1);   // parseable, untranslated output
        execvp(a[0], a.data());
        const int e = errno;
        (void)!write(pf[1], &e, sizeof e);
        _exit(127);
    }
    close(po[1]);
    close(pe[1]);
    close(pf[1]);
    int execErr = 0;
    if (read(pf[0], &execErr, sizeof execErr) == sizeof execErr) {   // child could not exec
        close(po[0]); close(pe[0]); close(pf[0]);
        waitpid(pid, nullptr, 0);
        r.err = std::string("cannot run ") + argv[0] + ": " + std::strerror(execErr);
        return r;
    }
    close(pf[0]);
    r.started = true;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    pollfd fds[2] = {{po[0], POLLIN, 0}, {pe[0], POLLIN, 0}};
    int open = 2;
    char buf[8192];
    while (open > 0) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
        if (left <= 0) { r.timedOut = true; break; }
        const int n = poll(fds, 2, int(left));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { if (n == 0) r.timedOut = true; break; }
        for (int i = 0; i < 2; ++i) {
            if (fds[i].fd < 0 || !(fds[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            const ssize_t k = read(fds[i].fd, buf, sizeof buf);
            if (k > 0) {
                std::string& dst = i == 0 ? r.out : r.err;
                if (dst.size() < maxBytes) dst.append(buf, size_t(k));
            } else {
                close(fds[i].fd);
                fds[i].fd = -1;
                --open;
            }
        }
    }
    for (auto& f : fds) if (f.fd >= 0) close(f.fd);
    if (r.timedOut) kill(pid, SIGKILL);
    int st = 0;
    waitpid(pid, &st, 0);
    if (WIFEXITED(st)) r.exitCode = WEXITSTATUS(st);
    return r;
}

}  // namespace psm::platform
