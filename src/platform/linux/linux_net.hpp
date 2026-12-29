#pragma once
#include <chrono>
#include <string>
#include <unordered_map>

#include "core/net.hpp"
#include "platform/linux/net_owner.hpp"

namespace psm::platform {

class LinuxNetSampler : public core::INetworkSampler {
public:
    // `procRoot` / `sysRoot` are overridable so tests can point at a bad or fake root.
    explicit LinuxNetSampler(std::string procRoot = "/proc", std::string sysRoot = "/sys");
    core::NetSnapshotPtr sample(unsigned parts) override;
    core::DnsConfig dnsConfig() override;

private:
    void sampleInterfaces(core::NetSnapshot& out);
    void sampleSockets(core::NetSnapshot& out);

    std::string proc_, sys_;
    SocketOwners owners_;
    struct Prev { uint64_t rx = 0, tx = 0; };
    std::unordered_map<std::string, Prev> prev_;
    std::chrono::steady_clock::time_point prevTime_{};
    bool havePrev_ = false;
};

}  // namespace psm::platform
