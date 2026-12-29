#include "ui/process_table_model.hpp"

#include <QBrush>
#include <QDateTime>

#include "core/format.hpp"
#include "ui/theme.hpp"

namespace psm::ui {

namespace {
QString stateText(char s) {
    switch (s) {
        case 'R': return "Running";
        case 'S': return "Sleeping";
        case 'D': return "Disk sleep";
        case 'Z': return "Zombie";
        case 'T': return "Stopped";
        case 't': return "Tracing stop";
        case 'I': return "Idle";
        case 'X': case 'x': return "Dead";
        default: return QString(QChar(s));
    }
}
QString bytes(uint64_t b) { return QString::fromStdString(core::formatBytes(b)); }
}  // namespace

ProcessTableModel::ProcessTableModel(QObject* parent) : QAbstractTableModel(parent) { clock_.start(); }

int ProcessTableModel::rowCount(const QModelIndex& p) const { return p.isValid() ? 0 : int(rows_.size()); }
int ProcessTableModel::columnCount(const QModelIndex& p) const { return p.isValid() ? 0 : ColumnCount; }

const core::ProcessInfo* ProcessTableModel::processAt(int row) const {
    return (row >= 0 && row < int(rows_.size())) ? &rows_[size_t(row)].info : nullptr;
}

QVariant ProcessTableModel::headerData(int s, Qt::Orientation o, int role) const {
    static const char* names[] = {"PID", "Name", "User", "State", "CPU %", "Memory", "Virtual", "Shared",
                                  "Threads", "PPID", "Nice", "Priority", "Started", "Command"};
    if (o != Qt::Horizontal || s < 0 || s >= ColumnCount) return {};
    if (role == Qt::DisplayRole) return names[s];
    if (role == Qt::TextAlignmentRole)
        return int((s == Cpu || s == Memory || s == Virtual || s == Shared || s == Threads || s == Pid ||
                    s == Ppid || s == Nice || s == Priority)
                       ? Qt::AlignRight | Qt::AlignVCenter
                       : Qt::AlignLeft | Qt::AlignVCenter);
    return {};
}

QVariant ProcessTableModel::data(const QModelIndex& idx, int role) const {
    if (!idx.isValid() || idx.row() >= int(rows_.size())) return {};
    const Row& r = rows_[size_t(idx.row())];
    const core::ProcessInfo& p = r.info;
    const int c = idx.column();

    if (role == PidRole) return p.pid;
    if (role == SearchRole)
        return QString("%1 %2 %3 %4 %5").arg(p.pid).arg(QString::fromStdString(p.name), QString::fromStdString(p.user),
                                                         QString::fromStdString(p.cmdline), QString::fromStdString(p.exePath));

    if (role == Qt::BackgroundRole) {
        const Palette& pal = Theme::palette();
        if (r.flag == Flag::New) { QColor g = pal.good; g.setAlpha(60); return QBrush(g); }
        if (r.flag == Flag::Exited) { QColor b = pal.bad; b.setAlpha(60); return QBrush(b); }
        return {};
    }
    if (role == Qt::ForegroundRole) {
        if (r.flag == Flag::Exited) return QBrush(Theme::palette().muted);
        if (c == Cpu && p.cpuPercent >= 50) return QBrush(Theme::palette().warn);
        return {};
    }
    if (role == Qt::TextAlignmentRole)
        return int((c == Cpu || c == Memory || c == Virtual || c == Shared || c == Threads || c == Pid ||
                    c == Ppid || c == Nice || c == Priority)
                       ? Qt::AlignRight | Qt::AlignVCenter
                       : Qt::AlignLeft | Qt::AlignVCenter);
    if (role == Qt::ToolTipRole && c == Command) return QString::fromStdString(p.cmdline);

    if (role == SortRole) {
        switch (c) {
            case Pid: return p.pid;
            case Name: return QString::fromStdString(p.name).toLower();
            case User: return QString::fromStdString(p.user).toLower();
            case State: return QString(QChar(p.state));
            case Cpu: return p.cpuPercent;
            case Memory: return qulonglong(p.rssBytes);
            case Virtual: return qulonglong(p.virtBytes);
            case Shared: return qulonglong(p.sharedBytes);
            case Threads: return p.threads;
            case Ppid: return p.ppid;
            case Nice: return p.nice;
            case Priority: return p.priority;
            case Started: return p.startEpoch;
            case Command: return QString::fromStdString(p.cmdline.empty() ? p.name : p.cmdline).toLower();
        }
        return {};
    }
    if (role != Qt::DisplayRole) return {};

    switch (c) {
        case Pid: return p.pid;
        case Name: return QString::fromStdString(p.name);
        case User: return QString::fromStdString(p.user);
        case State: return stateText(p.state);
        case Cpu: return QString::number(p.cpuPercent, 'f', 1);
        case Memory: return bytes(p.rssBytes);
        case Virtual: return bytes(p.virtBytes);
        case Shared: return bytes(p.sharedBytes);
        case Threads: return p.threads;
        case Ppid: return p.ppid;
        case Nice: return p.nice;
        case Priority: return p.priority;
        case Started: {
            QDateTime t = QDateTime::fromSecsSinceEpoch(qint64(p.startEpoch));
            return t.date() == QDate::currentDate() ? t.toString("HH:mm:ss") : t.toString("yyyy-MM-dd HH:mm");
        }
        case Command:
            if (!p.cmdline.empty()) return QString::fromStdString(p.cmdline);
            return QString("[%1]").arg(QString::fromStdString(p.name));  // kernel thread / unreadable
    }
    return {};
}

void ProcessTableModel::apply(const core::SystemSnapshot& snap) {
    const qint64 now = clock_.elapsed();
    const auto& cur = snap.processes;  // sorted by pid
    const bool showFlags = !snap.first;

    size_t i = 0, j = 0;
    while (j < cur.size()) {
        while (i < rows_.size() && rows_[i].info.pid < cur[j].pid) {
            if (rows_[i].flag != Flag::Exited) { rows_[i].flag = Flag::Exited; rows_[i].until = now + highlightMs; }
            ++i;
        }
        if (i < rows_.size() && rows_[i].info.pid == cur[j].pid) {
            Row& r = rows_[i];
            bool reused = r.flag == Flag::Exited;  // pid recycled while the old row was fading out
            r.info = cur[j];
            if (reused) { r.flag = Flag::New; r.until = now + highlightMs; }
            ++i;
        } else {
            beginInsertRows({}, int(i), int(i));
            Row nr;
            nr.info = cur[j];
            if (showFlags) { nr.flag = Flag::New; nr.until = now + highlightMs; }
            rows_.insert(rows_.begin() + std::ptrdiff_t(i), std::move(nr));
            endInsertRows();
            ++i;
        }
        ++j;
    }
    for (; i < rows_.size(); ++i)
        if (rows_[i].flag != Flag::Exited) { rows_[i].flag = Flag::Exited; rows_[i].until = now + highlightMs; }

    // Expire highlights; drop rows whose exit highlight has run out.
    for (int k = int(rows_.size()) - 1; k >= 0; --k) {
        Row& r = rows_[size_t(k)];
        if (r.flag == Flag::None || now < r.until) continue;
        if (r.flag == Flag::Exited) {
            beginRemoveRows({}, k, k);
            rows_.erase(rows_.begin() + k);
            endRemoveRows();
        } else {
            r.flag = Flag::None;
        }
    }
    if (!rows_.empty()) emit dataChanged(index(0, 0), index(int(rows_.size()) - 1, ColumnCount - 1));
}

}  // namespace psm::ui
