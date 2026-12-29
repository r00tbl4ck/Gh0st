#pragma once
#include <QWidget>

#include "core/security.hpp"

class QComboBox;
class QLabel;
class QPushButton;
class QTabWidget;
class QTextBrowser;

namespace psm::ui {

class InspectTable;
class StatCard;

class SecurityPage : public QWidget {
    Q_OBJECT
public:
    explicit SecurityPage(QWidget* parent = nullptr);
    bool everScanned() const { return scanned_; }
    core::SecurityReportPtr lastReport() const { return report_; }
    void selectFirst();

public slots:
    void onReport(psm::core::SecurityReportPtr r);
    void scanNow();

signals:
    void scanRequested();
    void inspectRequested(int pid);
    void memoryRequested(int pid);

private:
    void rebuild();
    void selectionChanged();
    QString plainText(const core::Finding& f) const;

    StatCard *review_, *notable_, *info_, *scan_;
    InspectTable *table_, *checks_;
    QTabWidget* tabs_;
    QTextBrowser* detail_;
    QComboBox* sev_;
    QPushButton *scanBtn_, *copyBtn_, *procBtn_, *memBtn_;
    QLabel* banner_;
    core::SecurityReportPtr report_;
    int selPid_ = 0;
    QString selId_;
    bool scanned_ = false, scanning_ = false;
};

}  // namespace psm::ui
