#include "core/proccontrol.hpp"

#include <unistd.h>

#include <algorithm>

namespace psm::core {

const char* signalActionName(SignalAction a) {
    switch (a) {
        case SignalAction::Terminate: return "Terminate (SIGTERM)";
        case SignalAction::Kill: return "Kill (SIGKILL)";
        case SignalAction::Suspend: return "Suspend (SIGSTOP)";
        case SignalAction::Resume: return "Resume (SIGCONT)";
    }
    return "?";
}

bool validNiceValue(int n) { return n >= -20 && n <= 19; }

Protection classifyProcess(int pid, const std::string& name, unsigned ownerUid, unsigned ourUid, int ppid) {
    if (pid == ::getpid()) return {ProtectionLevel::Self, "This is Gh0st itself."};
    if (pid == 1) return {ProtectionLevel::Critical, "PID 1 is the init system. Signalling it can hang or crash the machine."};
    if (pid == 2 || ppid == 2) return {ProtectionLevel::KernelThread, "Kernel threads are part of the kernel and cannot be managed like programs."};
    static const char* critical[] = {"Xorg", "X", "Xwayland", "gnome-shell", "kwin_wayland", "kwin_x11", "plasmashell", "sddm", "gdm", "gdm3", "lightdm", "sway", "Hyprland", "weston",
                                     "mutter", "xfwm4", "systemd-logind", "dbus-daemon", "dbus-broker", "dbus-broker-lau", "systemd", "(sd-pam)", "login", "NetworkManager"};
    for (const char* c : critical)
        if (name == c) {
            const bool session = name == "systemd" || name == "(sd-pam)";
            return {ProtectionLevel::Critical, session ? "This is the systemd manager of a login session. Ending it ends the session and everything running in it."
                                                       : "'" + name + "' is part of the desktop session, login or system bus. Ending it can close your session, drop the network or lock you out."};
        }
    if (ownerUid != ourUid) {
        if (ownerUid == 0) return {ProtectionLevel::System, "Owned by root: a system process or service. Ending it can break the services that depend on it."};
        return {ProtectionLevel::OtherUser, "Owned by another user. Without elevated privileges the kernel will refuse; Gh0st never escalates by itself."};
    }
    return {ProtectionLevel::Normal, {}};
}

}  // namespace psm::core
