#include "core/format.hpp"

#include <cstdio>

namespace psm::core {

std::string formatBytes(uint64_t bytes) {
    static const char* units[] = {"B", "KiB", "MiB", "GiB", "TiB", "PiB"};
    double v = static_cast<double>(bytes);
    int u = 0;
    while (v >= 1024.0 && u < 5) {
        v /= 1024.0;
        ++u;
    }
    char buf[32];
    if (u == 0)
        std::snprintf(buf, sizeof buf, "%llu B", static_cast<unsigned long long>(bytes));
    else
        std::snprintf(buf, sizeof buf, v >= 100 ? "%.0f %s" : (v >= 10 ? "%.1f %s" : "%.2f %s"), v, units[u]);
    return buf;
}

std::string formatDuration(double seconds) {
    if (seconds < 0) seconds = 0;
    auto total = static_cast<uint64_t>(seconds);
    uint64_t d = total / 86400, h = (total % 86400) / 3600, m = (total % 3600) / 60, s = total % 60;
    char buf[48];
    if (d > 0)
        std::snprintf(buf, sizeof buf, "%llud %02llu:%02llu:%02llu", (unsigned long long)d,
                      (unsigned long long)h, (unsigned long long)m, (unsigned long long)s);
    else
        std::snprintf(buf, sizeof buf, "%02llu:%02llu:%02llu", (unsigned long long)h,
                      (unsigned long long)m, (unsigned long long)s);
    return buf;
}

}  // namespace psm::core
