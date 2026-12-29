#include "ui/table_model.hpp"

#include <QBrush>

#include "ui/freeze.hpp"
#include <QHash>

namespace psm::ui {

TableModel::TableModel(QStringList headers, QSet<int> right, QObject* parent)
    : QAbstractTableModel(parent), headers_(std::move(headers)), right_(std::move(right)) {}

QVariant TableModel::headerData(int s, Qt::Orientation o, int role) const {
    if (o != Qt::Horizontal || s < 0 || s >= headers_.size()) return {};
    if (role == Qt::DisplayRole) return headers_[s];
    if (role == Qt::TextAlignmentRole) return int((right_.contains(s) ? Qt::AlignRight : Qt::AlignLeft) | Qt::AlignVCenter);
    return {};
}

QVariant TableModel::data(const QModelIndex& i, int role) const {
    if (!i.isValid() || i.row() >= int(rows_.size())) return {};
    const Row& r = rows_[size_t(i.row())];
    const int c = i.column();
    switch (role) {
        case Qt::DisplayRole: return c < r.cells.size() ? r.cells[c] : QString();
        case SortRole: return c < r.sort.size() && r.sort[c].isValid() ? r.sort[c] : QVariant(c < r.cells.size() ? r.cells[c].toLower() : QString());
        case Qt::TextAlignmentRole: return int((right_.contains(c) ? Qt::AlignRight : Qt::AlignLeft) | Qt::AlignVCenter);
        case Qt::BackgroundRole: return r.tint.isValid() ? QVariant(QBrush(r.tint)) : QVariant();
        case Qt::ToolTipRole: return r.tooltip.isEmpty() ? (c < r.cells.size() ? r.cells[c] : QString()) : r.tooltip;
    }
    return {};
}

void TableModel::setRows(std::vector<Row> rows) {
    if (Freeze::active()) {   // keep only the newest data; it is applied when Ctrl is released
        pending_ = std::move(rows);
        if (!hasPending_) {
            hasPending_ = true;
            connect(&Freeze::instance(), &Freeze::changed, this, [this](bool frozen) {
                if (!frozen && hasPending_) {
                    hasPending_ = false;
                    applyRows(std::move(pending_));
                }
            }, Qt::SingleShotConnection);
        }
        return;
    }
    if (hasPending_) hasPending_ = false;   // a stale single-shot connection may still fire; it will see no pending data
    applyRows(std::move(rows));
}

void TableModel::applyRows(std::vector<Row> rows) {
    const int cols = headers_.size();
    // Keys identify rows across updates. Unique keys let us apply the difference as inserts/removes, so a live
    // table keeps its scroll position and selection; duplicate keys fall back to a full reset.
    QHash<qint64, int> incoming;
    incoming.reserve(int(rows.size()));
    bool unique = true;
    for (size_t i = 0; i < rows.size() && unique; ++i) unique = !incoming.contains(rows[i].key) && (incoming.insert(rows[i].key, int(i)), true);
    bool same = unique && rows.size() == rows_.size();
    for (size_t i = 0; same && i < rows.size(); ++i) same = rows[i].key == rows_[i].key;
    if (same) {
        rows_ = std::move(rows);
        if (!rows_.empty()) emit dataChanged(index(0, 0), index(int(rows_.size()) - 1, cols - 1));
        return;
    }
    if (!unique) {
        beginResetModel();
        rows_ = std::move(rows);
        endResetModel();
        return;
    }
    // Remove vanished rows (bottom-up, in contiguous runs).
    for (int r = int(rows_.size()) - 1; r >= 0;) {
        if (incoming.contains(rows_[size_t(r)].key)) { --r; continue; }
        int last = r;
        while (r >= 0 && !incoming.contains(rows_[size_t(r)].key)) --r;
        beginRemoveRows({}, r + 1, last);
        rows_.erase(rows_.begin() + (r + 1), rows_.begin() + (last + 1));
        endRemoveRows();
    }
    // Refresh surviving rows in place (their order in the model is kept; views sort via a proxy).
    QSet<qint64> have;
    for (size_t i = 0; i < rows_.size(); ++i) {
        have.insert(rows_[i].key);
        rows_[i] = rows[size_t(incoming.value(rows_[i].key))];
    }
    if (!rows_.empty()) emit dataChanged(index(0, 0), index(int(rows_.size()) - 1, cols - 1));
    // Append new rows.
    std::vector<Row> added;
    for (auto& r : rows)
        if (!have.contains(r.key)) added.push_back(std::move(r));
    if (!added.empty()) {
        beginInsertRows({}, int(rows_.size()), int(rows_.size() + added.size()) - 1);
        for (auto& r : added) rows_.push_back(std::move(r));
        endInsertRows();
    }
}

}  // namespace psm::ui
