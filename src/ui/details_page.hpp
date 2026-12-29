#pragma once
#include <QWidget>

#include "core/inspect.hpp"
#include "core/types.hpp"

class QGridLayout;
class QLabel;
class QPushButton;
class QTabWidget;

namespace psm::ui {

class InspectTable;
class TableModel;

// Everything about one process: overview, threads, file descriptors, libraries,
// environment and security attributes (ids, capabilities).
class DetailsPage : public QWidget {
    Q_OBJECT
public:
    explicit DetailsPage(QWidget* parent = nullptr);
    int pid() const { return pid_; }
    void setTab(int i);

public slots:
    void setPid(int pid);
    void onSnapshot(psm::core::SnapshotPtr s);
    void onInspection(psm::core::InspectionPtr i);

signals:
    void liveRequest(int pid, unsigned sections);
    void onceRequest(int pid, unsigned sections);

private:
    void requestForCurrentTab();
    void showError(QLabel* banner, const core::Inspection& i, unsigned section);
    void updateOverview();
    void updateSecurity();
    const core::ProcessInfo* findProcess(int pid) const;
    QLabel* addRow(const QString& key);

    int pid_ = 0;
    bool seenAlive_ = false;
    bool exited_ = false;
    core::SnapshotPtr snap_;
    core::ProcessDetails details_;
    bool haveDetails_ = false;

    QLabel *title_, *banner_, *hint_;
    QPushButton *parentBtn_, *refreshBtn_;
    QTabWidget* tabs_;
    std::vector<std::pair<QString, QLabel*>> rows_;
    QGridLayout* grid_;
    InspectTable *children_, *threads_, *fds_, *libs_, *env_, *caps_;
    QLabel *overviewErr_, *secInfo_;
};

}  // namespace psm::ui
