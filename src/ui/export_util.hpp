#pragma once
#include <QString>

#include "core/export.hpp"

class QAbstractItemView;
class QTableView;
class QWidget;

namespace psm::ui {

// Reads what the user sees: visible columns only, rows in the proxy's filtered and sorted order.
// Raw numeric values come from the model's sort role (Qt::UserRole + 1) when it holds a number.
core::ExportTable tableFromView(const QTableView* view);

// Picks the table the user is looking at on a page (largest visible table), or nullptr.
QTableView* mainTableOf(QWidget* page);

// Asks for a file name and format (CSV as shown / CSV raw numbers / JSON), writes it atomically.
// Returns a one-line result for the status bar ("Exported 412 rows to /x/y.csv" or the error).
QString exportViewDialog(QTableView* view, const QString& viewName, QWidget* parent);

// Atomic write: temp file in the same directory, then rename. Error text in *error on failure.
bool writeFileAtomic(const QString& path, const QByteArray& data, QString* error);

}  // namespace psm::ui
