#pragma once
#include <QHash>
#include <QWidget>

#include "core/net.hpp"

class QComboBox;
class QLabel;
class QStackedWidget;

namespace psm::ui {

class GraphWidget;
class InspectTable;
class StatCard;

// Network interfaces: addresses, link properties, live throughput and history.
class NetworkPage : public QWidget {
    Q_OBJECT
public:
    explicit NetworkPage(QWidget* parent = nullptr);

public slots:
    void onSnapshot(psm::core::NetSnapshotPtr s);

private:
    GraphWidget* graphFor(const QString& name);
    void showGraph(const QString& name);
    void updateDetails();
    void onSelectionChanged();

    InspectTable* table_;
    StatCard *down_, *up_, *rxTotal_, *txTotal_;
    QComboBox* graphSel_;
    QStackedWidget* graphs_;
    QLabel* details_;
    QHash<QString, GraphWidget*> graphMap_;
    core::NetSnapshotPtr last_;
    bool syncing_ = false;
    bool autoSelected_ = false;
};

}  // namespace psm::ui
