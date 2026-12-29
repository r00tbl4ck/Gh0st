#include "ui/process_tree_model.hpp"

#include <algorithm>
#include <unordered_set>

#include "core/format.hpp"

namespace psm::ui {

ProcessTreeModel::ProcessTreeModel(QObject* parent) : QAbstractItemModel(parent) {}
ProcessTreeModel::~ProcessTreeModel() = default;

bool ProcessTreeModel::attached(const Node* n) const {
    while (n && n != &root_) n = n->parent;
    return n == &root_;
}

int ProcessTreeModel::rowOf(const Node* n) const {
    const auto& v = n->parent->kids;
    auto it = std::lower_bound(v.begin(), v.end(), n->info.pid, [](const Node* a, int pid) { return a->info.pid < pid; });
    return int(it - v.begin());
}

QModelIndex ProcessTreeModel::indexOf(const Node* n, int col) const {
    if (!n || n == &root_ || !n->parent) return {};
    return createIndex(rowOf(n), col, const_cast<Node*>(n));
}

QModelIndex ProcessTreeModel::index(int row, int col, const QModelIndex& parent) const {
    const Node* p = parent.isValid() ? static_cast<const Node*>(parent.internalPointer()) : &root_;
    if (row < 0 || row >= int(p->kids.size()) || col < 0 || col >= ColumnCount) return {};
    return createIndex(row, col, p->kids[size_t(row)]);
}

QModelIndex ProcessTreeModel::parent(const QModelIndex& child) const {
    if (!child.isValid()) return {};
    const Node* n = static_cast<const Node*>(child.internalPointer());
    if (!n->parent || n->parent == &root_) return {};
    return indexOf(n->parent, 0);
}

int ProcessTreeModel::rowCount(const QModelIndex& parent) const {
    if (parent.column() > 0) return 0;
    const Node* p = parent.isValid() ? static_cast<const Node*>(parent.internalPointer()) : &root_;
    return int(p->kids.size());
}

QVariant ProcessTreeModel::headerData(int s, Qt::Orientation o, int role) const {
    static const char* names[] = {"Name", "PID", "User", "CPU %", "Memory", "Threads", "Command"};
    if (o != Qt::Horizontal || s < 0 || s >= ColumnCount) return {};
    if (role == Qt::DisplayRole) return names[s];
    if (role == Qt::TextAlignmentRole && (s == Pid || s == Cpu || s == Memory || s == Threads))
        return int(Qt::AlignRight | Qt::AlignVCenter);
    return {};
}

const core::ProcessInfo* ProcessTreeModel::processAt(const QModelIndex& idx) const {
    return idx.isValid() ? &static_cast<const Node*>(idx.internalPointer())->info : nullptr;
}

QModelIndex ProcessTreeModel::indexForPid(int pid) const {
    auto it = nodes_.find(pid);
    return it == nodes_.end() ? QModelIndex() : indexOf(it->second.get(), 0);
}

QVariant ProcessTreeModel::data(const QModelIndex& idx, int role) const {
    if (!idx.isValid()) return {};
    const Node* n = static_cast<const Node*>(idx.internalPointer());
    const auto& p = n->info;
    const int c = idx.column();
    if (role == Qt::TextAlignmentRole && (c == Pid || c == Cpu || c == Memory || c == Threads))
        return int(Qt::AlignRight | Qt::AlignVCenter);
    if (role == Qt::ToolTipRole && c == Command) return QString::fromStdString(p.cmdline);
    if (role != Qt::DisplayRole) return {};
    switch (c) {
        case Name: return QString::fromStdString(p.name);
        case Pid: return p.pid;
        case User: return QString::fromStdString(p.user);
        case Cpu: return QString::number(p.cpuPercent, 'f', 1);
        case Memory: return QString::fromStdString(core::formatBytes(p.rssBytes));
        case Threads: return p.threads;
        case Command: return p.cmdline.empty() ? QString("[%1]").arg(QString::fromStdString(p.name)) : QString::fromStdString(p.cmdline);
    }
    return {};
}

void ProcessTreeModel::detach(Node* n) {
    if (!n->parent) return;
    Node* par = n->parent;
    const bool visible = attached(par);
    const int row = rowOf(n);
    if (visible) beginRemoveRows(indexOf(par, 0), row, row);
    par->kids.erase(par->kids.begin() + row);
    n->parent = nullptr;
    if (visible) endRemoveRows();
}

void ProcessTreeModel::attachTo(Node* n, Node* par) {
    auto& v = par->kids;
    int row = int(std::lower_bound(v.begin(), v.end(), n->info.pid, [](const Node* a, int pid) { return a->info.pid < pid; }) - v.begin());
    const bool visible = attached(par);
    if (visible) beginInsertRows(indexOf(par, 0), row, row);
    v.insert(v.begin() + row, n);
    n->parent = par;
    if (visible) endInsertRows();
}

void ProcessTreeModel::emitChanged(Node* par) {
    if (par->kids.empty()) return;
    QModelIndex pi = indexOf(par, 0);
    emit dataChanged(index(0, 0, pi), index(int(par->kids.size()) - 1, ColumnCount - 1, pi));
    for (Node* k : par->kids) emitChanged(k);
}

void ProcessTreeModel::apply(const core::SystemSnapshot& snap) {
    std::unordered_set<int> present;
    present.reserve(snap.processes.size() * 2);
    for (const auto& p : snap.processes) present.insert(p.pid);
    auto wantedParent = [&](const core::ProcessInfo& p) -> int {
        return (p.ppid != p.pid && present.count(p.ppid)) ? p.ppid : 0;
    };

    // 1. Detach everything that vanished or changed parent (children of a vanished node are
    //    necessarily re-parented, so they are detached too).
    std::vector<int> gone;
    std::vector<Node*> moved;
    std::unordered_map<int, const core::ProcessInfo*> cur;
    for (const auto& p : snap.processes) cur[p.pid] = &p;
    for (auto& [pid, node] : nodes_) {
        auto it = cur.find(pid);
        if (it == cur.end()) {
            gone.push_back(pid);
            continue;
        }
        int want = wantedParent(*it->second);
        int have = (node->parent && node->parent != &root_) ? node->parent->info.pid : 0;
        if (!node->parent || want != have) moved.push_back(node.get());
    }
    for (int pid : gone) detach(nodes_[pid].get());
    for (Node* n : moved) detach(n);

    // 2. Delete vanished nodes (all their kids were detached above).
    for (int pid : gone) nodes_.erase(pid);

    // 3. Refresh data, create new nodes, then (re)attach.
    std::vector<Node*> toAttach = moved;
    for (const auto& p : snap.processes) {
        auto it = nodes_.find(p.pid);
        if (it == nodes_.end()) {
            auto n = std::make_unique<Node>();
            n->info = p;
            toAttach.push_back(n.get());
            nodes_[p.pid] = std::move(n);
        } else {
            it->second->info = p;
        }
    }
    for (Node* n : toAttach) {
        int want = wantedParent(n->info);
        attachTo(n, want ? nodes_[want].get() : &root_);
    }
    firstFill_ = false;
    emitChanged(&root_);
}

}  // namespace psm::ui
