#include "platform/linux/linux_sampler.hpp"

namespace psm::core {

std::unique_ptr<ISystemSampler> createSystemSampler() {
    return std::make_unique<platform::LinuxSampler>();
}

}  // namespace psm::core
