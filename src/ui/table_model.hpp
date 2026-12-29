#pragma once
#include <QAbstractTableModel>
#include <QColor>
#include <QSet>
#include <QStringList>
#include <QVariantList>
#include <vector>

namespace psm::ui {

// Simple string-cell table with per-cell sort keys. Used by the inspection tabs.
// setRows() emits dataChanged when the row keys are unchanged (selection and scroll
// position are preserved) and resets the model only when rows were added or removed.
class TableModel : public QAbstractTableModel {
    Q_OBJECT
public:
    enum { SortRole = Qt::UserRole + 1 };
    struct Row {
        qint64 key = 0;
        QStringList cells;
        QVariantList sort;   // optional; falls back to the cell text
        QColor tint;         // invalid = none
        QString tooltip;
    };

    TableModel(QStringList headers, QSet<int> rightAligned = {}, QObject* parent = nullptr);
    int rowCount(const QModelIndex& p = {}) const override { return p.isValid() ? 0 : int(rows_.size()); }
    int columnCount(const QModelIndex& p = {}) const override { return p.isValid() ? 0 : headers_.size(); }
    QVariant data(const QModelIndex& i, int role) const override;
    QVariant headerData(int s, Qt::Orientation o, int role) const override;
    void setRows(std::vector<Row> rows);
    const Row* rowAt(int r) const { return r >= 0 && r < int(rows_.size()) ? &rows_[size_t(r)] : nullptr; }

private:
    QStringList headers_;
    QSet<int> right_;
    std::vector<Row> rows_;
    std::vector<Row> pending_;   // newest rows received while the view is frozen (Ctrl held)
    bool hasPending_ = false;
    void applyRows(std::vector<Row> rows);
};

}  // namespace psm::ui
