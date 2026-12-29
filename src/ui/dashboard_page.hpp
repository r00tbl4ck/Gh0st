#pragma once
#include <QWidget>
#include <vector>

#include "core/types.hpp"

class QGridLayout;
class QLabel;

namespace psm::ui {

class GraphWidget;
class StatCard;

class DashboardPage : public QWidget {
    Q_OBJECT
public:
    explicit DashboardPage(QWidget* parent = nullptr);

public slots:
    void onSnapshot(psm::core::SnapshotPtr s);

private:
    void ensureCoreTiles(size_t n);

    StatCard *uptime_, *load_, *procs_, *threads_, *fds_;
    GraphWidget *cpu_, *mem_;
    QWidget* coresHost_;
    QGridLayout* coresGrid_;
    std::vector<GraphWidget*> coreTiles_;
    QLabel* memDetail_;
};

}  // namespace psm::ui
