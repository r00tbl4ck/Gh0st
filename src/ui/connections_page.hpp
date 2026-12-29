#pragma once
#include <QWidget>

#include "core/net.hpp"

class QCheckBox;
class QComboBox;
class QLabel;

namespace psm::ui {

class InspectTable;
class DnsNameCache;

// Every socket on the machine with its owning process (where this user may see it).
class ConnectionsPage : public QWidget {
    Q_OBJECT
public:
    explicit ConnectionsPage(const DnsNameCache* names, QWidget* parent = nullptr);
    void setProtocolFilter(int index);   // for the command-line screenshot options

public slots:
    void onSnapshot(psm::core::NetSnapshotPtr s);
    void refreshNames() { rebuild(); }   // DNS answers learned since the last sample

signals:
    void inspectRequested(int pid);

private:
    void rebuild();
    void showContextMenu(const QPoint& pos);

    const DnsNameCache* names_;
    core::NetSnapshotPtr last_;
    InspectTable* table_;
    QComboBox *proto_, *state_;
    QCheckBox* hideLoopback_;
    QLabel* coverage_;
};

}  // namespace psm::ui
