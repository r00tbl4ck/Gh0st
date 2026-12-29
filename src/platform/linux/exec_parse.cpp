#include "platform/linux/exec_parse.hpp"

#include <linux/cn_proc.h>
#include <linux/connector.h>
#include <linux/netlink.h>

#include <cstring>

namespace psm::platform {

std::vector<core::ExecEvent> parseConnectorBuffer(const uint8_t* buf, size_t len, double now) {
    std::vector<core::ExecEvent> out;
    size_t off = 0;
    while (len - off >= sizeof(nlmsghdr)) {
        nlmsghdr nh;
        std::memcpy(&nh, buf + off, sizeof nh);
        if (nh.nlmsg_len < sizeof(nlmsghdr) || nh.nlmsg_len > len - off) break;
        const size_t next = off + NLMSG_ALIGN(nh.nlmsg_len);
        const size_t payload = nh.nlmsg_len - sizeof(nlmsghdr);
        if (nh.nlmsg_type == NLMSG_DONE && payload >= sizeof(cn_msg)) {
            cn_msg cm;
            std::memcpy(&cm, buf + off + sizeof(nlmsghdr), sizeof cm);
            const size_t dataLen = payload - sizeof(cn_msg);
            if (cm.id.idx == CN_IDX_PROC && cm.id.val == CN_VAL_PROC && cm.len <= dataLen && cm.len >= sizeof(proc_event) - sizeof(proc_event::event_data)) {
                // Copy into a zeroed proc_event: the kernel's union may be shorter than ours for some event types.
                proc_event ev;
                std::memset(&ev, 0, sizeof ev);
                std::memcpy(&ev, buf + off + sizeof(nlmsghdr) + sizeof(cn_msg), cm.len < sizeof ev ? cm.len : sizeof ev);
                const size_t need = sizeof(proc_event) - sizeof(proc_event::event_data);
                core::ExecEvent e;
                e.time = now;
                bool take = false;
                if (ev.what == PROC_EVENT_EXEC && cm.len >= need + sizeof(ev.event_data.exec)) {
                    e.kind = core::ExecEvent::Kind::Exec;
                    e.pid = int(ev.event_data.exec.process_tgid);
                    take = e.pid > 0;
                } else if (ev.what == PROC_EVENT_EXIT && cm.len >= need + sizeof(ev.event_data.exit)) {
                    // Only the thread-group leader's exit is a process exit; every other thread exit is noise.
                    if (ev.event_data.exit.process_pid == ev.event_data.exit.process_tgid) {
                        e.kind = core::ExecEvent::Kind::Exit;
                        e.pid = int(ev.event_data.exit.process_tgid);
                        e.ppid = int(ev.event_data.exit.parent_tgid);
                        const unsigned code = ev.event_data.exit.exit_code;
                        e.signalled = (code & 0x7f) != 0;
                        e.exitCode = e.signalled ? int(code & 0x7f) : int((code >> 8) & 0xff);
                        take = e.pid > 0;
                    }
                }
                if (take) out.push_back(std::move(e));
            }
        }
        if (next <= off) break;
        off = next;
    }
    return out;
}

}  // namespace psm::platform
