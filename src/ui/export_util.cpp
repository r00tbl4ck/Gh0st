#include "ui/export_util.hpp"

#include <QAbstractItemModel>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QHeaderView>
#include <QSaveFile>
#include <QSettings>
#include <QTableView>
#include <QVariant>

namespace psm::ui {

core::ExportTable tableFromView(const QTableView* view) {
    core::ExportTable t;
    QAbstractItemModel* m = view->model();
    if (!m) return t;
    std::vector<int> cols;
    const QHeaderView* h = view->horizontalHeader();
    // visual order, hidden columns skipped
    for (int v = 0; v < m->columnCount(); ++v) {
        const int logical = h->logicalIndex(v);
        if (logical < 0 || view->isColumnHidden(logical)) continue;
        cols.push_back(logical);
        t.headers.push_back(m->headerData(logical, Qt::Horizontal, Qt::DisplayRole).toString().toStdString());
    }
    t.rows.reserve(size_t(m->rowCount()));
    for (int r = 0; r < m->rowCount(); ++r) {
        std::vector<core::ExportCell> row;
        row.reserve(cols.size());
        for (int c : cols) {
            const QModelIndex idx = m->index(r, c);
            core::ExportCell cell;
            cell.text = idx.data(Qt::DisplayRole).toString().toStdString();
            const QVariant raw = idx.data(Qt::UserRole + 1);
            switch (raw.typeId()) {
                case QMetaType::Int: case QMetaType::UInt: case QMetaType::LongLong: case QMetaType::Long: case QMetaType::Short:
                    cell.numeric = cell.integral = true;
                    cell.integer = raw.toLongLong();
                    cell.number = double(cell.integer);
                    break;
                case QMetaType::ULongLong: case QMetaType::ULong: {
                    const qulonglong u = raw.toULongLong();
                    cell.numeric = true;
                    cell.number = double(u);
                    if (u <= qulonglong(INT64_MAX)) { cell.integral = true; cell.integer = qint64(u); }
                    break;
                }
                case QMetaType::Double: case QMetaType::Float:
                    cell.numeric = true;
                    cell.number = raw.toDouble();
                    break;
                default: break;
            }
            row.push_back(std::move(cell));
        }
        t.rows.push_back(std::move(row));
    }
    return t;
}

QTableView* mainTableOf(QWidget* page) {
    if (!page) return nullptr;
    QTableView* best = nullptr;
    qint64 bestArea = 0;
    for (QTableView* v : page->findChildren<QTableView*>()) {
        if (!v->isVisible() || !v->model()) continue;
        const qint64 area = qint64(v->width()) * v->height();
        if (area > bestArea) {
            best = v;
            bestArea = area;
        }
    }
    return best;
}

bool writeFileAtomic(const QString& path, const QByteArray& data, QString* error) {
    QSaveFile f(path);   // writes to a temporary file and renames on commit
    if (!f.open(QIODevice::WriteOnly)) {
        if (error) *error = f.errorString();
        return false;
    }
    if (f.write(data) != data.size() || !f.commit()) {
        if (error) *error = f.errorString();
        return false;
    }
    return true;
}

QString exportViewDialog(QTableView* view, const QString& viewName, QWidget* parent) {
    if (!view) return "This page has no table to export.";
    const core::ExportTable t = tableFromView(view);
    QSettings s;
    const QString dir = s.value("export/dir", QDir::homePath()).toString();
    const QString base = viewName.toLower().replace(' ', '-');
    const QString fCsv = "CSV, values as shown (*.csv)", fRaw = "CSV, raw numbers where available (*.csv)", fJson = "JSON (*.json)";
    QString filter;
    const QString path = QFileDialog::getSaveFileName(parent, QString("Export %1 (%2 rows)").arg(viewName).arg(t.rows.size()),
                                                      dir + "/gh0st-" + base + ".csv", fCsv + ";;" + fRaw + ";;" + fJson, &filter);
    if (path.isEmpty()) return {};
    s.setValue("export/dir", QFileInfo(path).absolutePath());
    const bool json = filter == fJson || path.endsWith(".json", Qt::CaseInsensitive);
    const bool raw = filter == fRaw;
    const std::string body = json ? core::toJson(t, true, viewName.toStdString(), core::isoTimeNow()) : core::toCsv(t, raw);
    QString err;
    if (!writeFileAtomic(path, QByteArray::fromStdString(body), &err)) return QString("Export failed: %1").arg(err);
    return QString("Exported %1 rows (%2) to %3").arg(t.rows.size()).arg(json ? "JSON" : raw ? "CSV, raw" : "CSV").arg(path);
}

}  // namespace psm::ui
