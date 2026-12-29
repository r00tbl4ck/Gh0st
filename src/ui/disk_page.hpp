#pragma once
#include <QHash>
#include <QWidget>

#include "core/disk.hpp"

class QCheckBox;
class QComboBox;
class QLabel;
class QStackedWidget;
class QTabWidget;

namespace psm::ui {

class GraphWidget;
class InspectTable;
class StatCard;

class DiskPage : public QWidget {
    Q_OBJECT
public:
    explicit DiskPage(QWidget* parent = nullptr);
    void showTab(int i);

public slots:
    void onSnapshot(psm::core::DiskSnapshotPtr s);

signals:
    void inspectRequested(int pid);

private:
    GraphWidget* graphFor(const QString& name);
    void rebuildDevices();
    void rebuildFilesystems();
    void rebuildProcesses();

    QTabWidget* tabs_;
    StatCard *read_, *write_, *busy_, *rootFs_;
    InspectTable *devices_, *fs_, *procs_;
    QCheckBox *showAll_, *showPseudo_;
    QComboBox* graphSel_;
    QStackedWidget* graphs_;
    QLabel *procNote_, *warn_;
    QHash<QString, GraphWidget*> graphMap_;
    core::DiskSnapshotPtr lastDev_, lastDetail_;
};

}  // namespace psm::ui
