#pragma once
#include <QWidget>
#include <deque>
#include <vector>

#include "core/timeline.hpp"

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableView;

namespace psm::ui {

class TimelineModel;
class TimelineFilter;

class TimelinePage : public QWidget {
    Q_OBJECT
public:
    explicit TimelinePage(QWidget* parent = nullptr);
    void addEvents(const std::vector<psm::core::TimelineEvent>& ev);
    bool trackConnections() const;
    void setTraceExec(bool on);

signals:
    void inspectRequested(int pid);
    void trackConnectionsChanged(bool on);
    void traceExecChanged(bool on);
public slots:
    void setTraceState(bool running, QString error, quint64 lost);

private:
    void applyFilter();
    void updateStatus();
    void flushPending();

    TimelineModel* model_;
    TimelineFilter* proxy_;
    QTableView* view_;
    QCheckBox *cats_[4], *track_, *trace_, *follow_;
    QLabel* traceNote_;
    QComboBox* sev_;
    QLineEdit* text_;
    QPushButton *pause_, *clear_;
    QLabel* status_;
    std::vector<psm::core::TimelineEvent> pending_;
    bool paused_ = false;
};

}  // namespace psm::ui
