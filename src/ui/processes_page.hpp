#pragma once
#include <QWidget>

#include "core/types.hpp"

class QLabel;
class QLineEdit;
class QCheckBox;
class QStackedWidget;
class QTreeView;
class QSortFilterProxyModel;
class QTableView;

namespace psm::ui {

class ProcessTableModel;
class ProcessTreeModel;
class ProcessActions;

class ProcessesPage : public QWidget {
    Q_OBJECT
public:
    explicit ProcessesPage(QWidget* parent = nullptr);
    ~ProcessesPage() override;
    void setTreeView(bool on);

public slots:
    void onSnapshot(psm::core::SnapshotPtr s);

signals:
    void inspectRequested(int pid);
    void memoryRequested(int pid);
    void statusMessage(QString text, bool ok);

private:
    void setTreeMode(bool tree);
    void showContextMenu(const QPoint& pos);
    const core::ProcessInfo* selectedProcess() const;
    bool treeMode() const;

    ProcessTableModel* model_;
    QSortFilterProxyModel* proxy_;
    QTableView* view_;
    ProcessTreeModel* treeModel_;
    QTreeView* tree_;
    QStackedWidget* stack_;
    QCheckBox* treeToggle_;
    QLineEdit* search_;
    QLabel* count_;
    ProcessActions* actions_;
    int total_ = 0;
    core::SnapshotPtr pendingSnap_;   // newest snapshot received while frozen (Ctrl held)
};

}  // namespace psm::ui
