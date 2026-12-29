#include "platform/linux/net_owner.hpp"

#include <dirent.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <cstring>

#include "platform/linux/net_parse.hpp"
#include "platform/linux/procfs.hpp"

namespace psm::platform {

namespace {

bool allDigits(const char* s) {
    if (!*s) return false;
    for (; *s; ++s)
        if (*s < '0' || *s > '9') return false;
    return true;
}

// Calls fn(inode) for each socket descriptor of the process; returns false (and sets denied) if the fd dir is unreadable.
template <class Fn>
bool forEachSocket(const std::string& pidDir, bool& denied, bool& vanished, Fn&& fn) {
    denied = vanished = false;
    DIR* d = ::opendir((pidDir + "/fd").c_str());
    if (!d) {
        if (errno == EACCES || errno == EPERM) denied = true;
        else vanished = true;
        return false;
    }
    const int dfd = ::dirfd(d);
    char buf[64];
    while (dirent* e = ::readdir(d)) {
        if (e->d_name[0] == '.') continue;
        const ssize_t n = ::readlinkat(dfd, e->d_name, buf, sizeof buf - 1);
        if (n < 9) continue;
        buf[n] = 0;
        if (std::strncmp(buf, "socket:[", 8) != 0) continue;
        const uint64_t ino = std::strtoull(buf + 8, nullptr, 10);
        if (ino && fn(ino)) break;
    }
    ::closedir(d);
    return true;
}

std::string commOf(const std::string& pidDir) {
    auto c = readFile(pidDir + "/comm", 256);
    if (!c) return "";
    while (!c->empty() && (c->back() == '\n' || c->back() == '\0')) c->pop_back();
    return *c;
}

}  // namespace

SocketOwners::Scan SocketOwners::scanAll() const {
    Scan out;
    DIR* d = ::opendir(root_.c_str());
    if (!d) return out;
    while (dirent* e = ::readdir(d)) {
        if (!allDigits(e->d_name)) continue;
        const int pid = std::atoi(e->d_name);
        const std::string dir = root_ + "/" + e->d_name;
        std::string comm;
        bool denied, vanished;
        const bool ok = forEachSocket(dir, denied, vanished, [&](uint64_t ino) {
            auto& o = out.byInode[ino];
            if (o.count == 0 || pid < o.pid) {
                o.pid = pid;
                if (comm.empty()) comm = commOf(dir);
                o.comm = comm;
            }
            ++o.count;
            return false;
        });
        if (ok) ++out.scanned;
        else if (denied) ++out.denied;
    }
    ::closedir(d);
    return out;
}

std::optional<SocketOwner> SocketOwners::find(uint64_t inode) const {
    DIR* d = ::opendir(root_.c_str());
    if (!d) return std::nullopt;
    std::optional<SocketOwner> res;
    while (dirent* e = ::readdir(d)) {
        if (!allDigits(e->d_name)) continue;
        const std::string dir = root_ + "/" + e->d_name;
        bool denied, vanished;
        bool found = false;
        forEachSocket(dir, denied, vanished, [&](uint64_t ino) { return found = (ino == inode); });
        if (found) {
            res = SocketOwner{std::atoi(e->d_name), commOf(dir), 1};
            break;
        }
    }
    ::closedir(d);
    return res;
}

std::optional<core::SocketInfo> SocketOwners::findLocalSocket(core::SockProto proto, const std::string& addr, uint16_t port) const {
    struct Src { const char* file; bool v6; };
    const bool tcp = proto == core::SockProto::Tcp;
    const Src srcs[] = {{tcp ? "/net/tcp" : "/net/udp", false}, {tcp ? "/net/tcp6" : "/net/udp6", true}};
    std::optional<core::SocketInfo> wildcard;
    for (const Src& s : srcs) {
        auto txt = readFile(root_ + s.file, 8u << 20);
        if (!txt) continue;
        for (auto& sk : parseProcNetInet(*txt, proto, s.v6)) {
            if (sk.localPort != port || sk.inode == 0) continue;
            if (sk.localAddr == addr) return sk;
            // A socket bound to a different specific address is not a match: never guess an owner.
            if (!wildcard && classifyBind(sk.localAddr) == core::BindScope::AllInterfaces) wildcard = sk;
        }
    }
    return wildcard;
}

}  // namespace psm::platform
