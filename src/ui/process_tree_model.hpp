#pragma once
#include <QAbstractItemModel>
#include <memory>
#include <unordered_map>
#include <vector>

#include "core/types.hpp"

namespace psm::ui {

// Parent/child view of the process list. Updated incrementally (rows inserted, removed
// and re-parented in place) so expansion state and selection survive refreshes.
// Siblings are ordered by PID.
class ProcessTreeModel : public QAbstractItemModel {
    Q_OBJECT
public:
    enum Column { Name, Pid, User, Cpu, Memory, Threads, Command, ColumnCount };

    explicit ProcessTreeModel(QObject* parent = nullptr);
    ~ProcessTreeModel() override;

    QModelIndex index(int row, int col, const QModelIndex& parent = {}) const override;
    QModelIndex parent(const QModelIndex& child) const override;
    int rowCount(const QModelIndex& parent = {}) const override;
    int columnCount(const QModelIndex& = {}) const override { return ColumnCount; }
    QVariant data(const QModelIndex& idx, int role) const override;
    QVariant headerData(int s, Qt::Orientation o, int role) const override;

    void apply(const core::SystemSnapshot& snap);
    const core::ProcessInfo* processAt(const QModelIndex& idx) const;
    QModelIndex indexForPid(int pid) const;
    bool isNewlyPopulated() const { return firstFill_; }

private:
    struct Node {
        core::ProcessInfo info;
        Node* parent = nullptr;       // nullptr = detached
        std::vector<Node*> kids;      // sorted by pid
        bool isNew = false;
    };
    bool attached(const Node* n) const;
    int rowOf(const Node* n) const;
    QModelIndex indexOf(const Node* n, int col = 0) const;
    void detach(Node* n);
    void attachTo(Node* n, Node* parent);
    void emitChanged(Node* parent);

    Node root_;
    std::unordered_map<int, std::unique_ptr<Node>> nodes_;
    bool firstFill_ = true;
};

}  // namespace psm::ui
