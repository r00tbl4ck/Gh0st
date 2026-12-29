#pragma once
#include <QWidget>

#include "core/services.hpp"

class QComboBox;
class QLabel;
class QPlainTextEdit;
class QPushButton;
class QTabWidget;

namespace psm::ui {

class InspectTable;
class StatCard;

class ServicesPage : public QWidget {
    Q_OBJECT
public:
    explicit ServicesPage(QWidget* parent = nullptr);
    void selectUnit(const QString& name);   // for screenshots

public slots:
    void onList(psm::core::ServiceListPtr list);
    void onDetail(psm::core::ServiceDetailPtr d);
    void onActionDone(int scope, QString unit, int action, bool ok, QString message);

signals:
    void detailRequested(int scope, QString unit);
    void actionRequested(int scope, QString unit, int action);
    void inspectRequested(int pid);
    void refreshRequested();

private:
    core::ServiceScope scope() const;
    void rebuild();
    void selectionChanged();
    void confirmAndAct(core::ServiceAction a);
    QString currentUnit() const;
    void updateButtons();

    StatCard *total_, *running_, *failed_, *enabled_;
    QComboBox *scope_, *state_;
    InspectTable* table_;
    QTabWidget* tabs_;
    InspectTable* props_;
    QPlainTextEdit* journal_;
    QLabel *banner_, *result_;
    QPushButton *start_, *stop_, *restart_, *enable_, *disable_, *pidBtn_;
    core::ServiceListPtr lists_[2];
    core::ServiceDetailPtr detail_;
    QString pending_;
    bool busy_ = false;
    QString selected_;
    int selectedPid_ = 0;
    // cpu rate: previous cumulative per unit
    struct Prev { int64_t cpuNsec; double t; };
    QHash<QString, Prev> prevCpu_;
    QHash<QString, double> cpuRate_;
};

}  // namespace psm::ui
