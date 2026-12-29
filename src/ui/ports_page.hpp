#pragma once
#include <QWidget>

#include "core/net.hpp"

class QComboBox;
class QLabel;

namespace psm::ui {

class InspectTable;

// Listening TCP ports and bound UDP ports: what this machine accepts traffic on, and who owns it.
class PortsPage : public QWidget {
    Q_OBJECT
public:
    explicit PortsPage(QWidget* parent = nullptr);

public slots:
    void onSnapshot(psm::core::NetSnapshotPtr s);

signals:
    void inspectRequested(int pid);

private:
    void rebuild();
    void showContextMenu(const QPoint& pos);

    core::NetSnapshotPtr last_;
    InspectTable* table_;
    QComboBox *proto_, *exposure_;
    QLabel* coverage_;
};

}  // namespace psm::ui
