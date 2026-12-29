#pragma once
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QSortFilterProxyModel>
#include <QTableView>
#include <QVBoxLayout>

#include "ui/table_model.hpp"
#include "ui/theme.hpp"

namespace psm::ui {

// Filterable table with an info line and an error banner.
class InspectTable : public QWidget {
public:
    InspectTable(QStringList headers, QSet<int> right, const QString& filterHint, bool filterable = true,
                 QWidget* parent = nullptr)
        : QWidget(parent) {
        auto* l = new QVBoxLayout(this);
        l->setContentsMargins(0, 8, 0, 0);
        auto* top = new QHBoxLayout;
        info = new QLabel;
        info->setObjectName("muted");
        info->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);   // long summaries are clipped, never push the filter box out
        top->addWidget(info, 1);
        if (filterable) {
            filter = new QLineEdit;
            filter->setPlaceholderText(filterHint);
            filter->setClearButtonEnabled(true);
            filter->setFixedWidth(300);
            top->addWidget(filter);
        }
        l->addLayout(top);
        error = new QLabel;
        error->setWordWrap(true);
        error->setStyleSheet(QString("color:%1;").arg(Theme::palette().warn.name()));
        error->hide();
        l->addWidget(error);
        model = new TableModel(std::move(headers), std::move(right), this);
        proxy = new QSortFilterProxyModel(this);
        proxy->setSourceModel(model);
        proxy->setSortRole(TableModel::SortRole);
        proxy->setFilterCaseSensitivity(Qt::CaseInsensitive);
        proxy->setFilterKeyColumn(-1);
        view = new QTableView;
        view->setModel(proxy);
        view->setSortingEnabled(true);
        view->setAlternatingRowColors(true);
        view->setSelectionBehavior(QAbstractItemView::SelectRows);
        view->setEditTriggers(QAbstractItemView::NoEditTriggers);
        view->setShowGrid(false);
        view->setWordWrap(false);
        view->verticalHeader()->setVisible(false);
        view->verticalHeader()->setDefaultSectionSize(26);
        view->horizontalHeader()->setStretchLastSection(true);
        view->horizontalHeader()->setHighlightSections(false);
        view->sortByColumn(0, Qt::AscendingOrder);
        l->addWidget(view, 1);
        if (filter) QObject::connect(filter, &QLineEdit::textChanged, proxy, &QSortFilterProxyModel::setFilterFixedString);
    }
    void setError(const QString& e) {
        error->setText(e);
        error->setVisible(!e.isEmpty());
    }
    void clear() {
        model->setRows({});
        info->clear();
        setError({});
    }
    QLabel *info, *error;
    QLineEdit* filter = nullptr;
    TableModel* model;
    QSortFilterProxyModel* proxy;
    QTableView* view;
};

}  // namespace psm::ui
