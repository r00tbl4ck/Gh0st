#pragma once
#include <QAbstractTableModel>
#include <QElapsedTimer>
#include <vector>

#include "core/types.hpp"

namespace psm::ui {

// Flat process table. Rows are kept sorted by PID and updated by merge so that
// selection and scroll position survive refreshes. New processes are tinted
// green and exited ones red for a few seconds before being removed.
class ProcessTableModel : public QAbstractTableModel {
    Q_OBJECT
public:
    enum Column {
        Pid, Name, User, State, Cpu, Memory, Virtual, Shared, Threads, Ppid, Nice, Priority, Started, Command,
        ColumnCount
    };
    enum Role { SortRole = Qt::UserRole + 1, PidRole, SearchRole };

    explicit ProcessTableModel(QObject* parent = nullptr);

    int rowCount(const QModelIndex& parent = {}) const override;
    int columnCount(const QModelIndex& parent = {}) const override;
    QVariant data(const QModelIndex& idx, int role) const override;
    QVariant headerData(int section, Qt::Orientation o, int role) const override;

    void apply(const core::SystemSnapshot& snap);
    const core::ProcessInfo* processAt(int row) const;
    int highlightMs = 3000;

private:
    enum class Flag { None, New, Exited };
    struct Row {
        core::ProcessInfo info;
        Flag flag = Flag::None;
        qint64 until = 0;
    };
    std::vector<Row> rows_;
    QElapsedTimer clock_;
};

}  // namespace psm::ui
