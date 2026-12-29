#pragma once
#include <QWidget>
#include <vector>

#include "core/packet.hpp"

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QSortFilterProxyModel;
class QTableView;
class QTreeWidget;
class QTreeWidgetItem;

namespace psm::ui {

class PacketModel;

// Capture, filter and dissect packets: a list, a protocol tree for the selected packet, and its bytes.
class PacketPage : public QWidget {
    Q_OBJECT
public:
    explicit PacketPage(QWidget* parent = nullptr);
    ~PacketPage() override;
    void selectFirst();   // for screenshots
    void startCapture();  // same as pressing "Start capture"

public slots:
    void onPackets(psm::core::PacketBatchPtr batch);
    void onState(bool running, const QString& message, quint64 captured, quint64 dropped);
    void onFileDone(bool ok, bool wasLoad, const QString& message);

signals:
    void startRequested(const QString& iface, const QString& filter, bool promiscuous);
    void stopRequested();
    void openRequested(const QString& path);
    void saveRequested(const QString& path, psm::core::PacketBatchPtr packets);

private:
    void selectionChanged();
    void showPacket(const core::PacketRecord* p);
    void highlight(size_t offset, size_t length);
    void validateFilter();
    void updateStatus();
    bool confirmDiscard(const QString& what);
    void clearAll();

    PacketModel* model_;
    QSortFilterProxyModel* proxy_;
    QTableView* view_;
    QTreeWidget* tree_;
    QPlainTextEdit* hex_;
    QComboBox* iface_;
    QLineEdit *filter_, *display_;
    QCheckBox *promisc_, *follow_;
    QPushButton *toggle_, *clear_, *open_, *save_;
    QLabel *banner_, *status_;
    std::unique_ptr<core::IPacketCapture> validator_;
    bool running_ = false, dirty_ = false;
    quint64 captured_ = 0, dropped_ = 0;
    qint64 limitHit_ = 0;
};

}  // namespace psm::ui
