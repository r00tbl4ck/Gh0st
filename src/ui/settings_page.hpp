#pragma once
#include <QWidget>

namespace psm::ui {

class SettingsPage : public QWidget {
    Q_OBJECT
public:
    explicit SettingsPage(QWidget* parent = nullptr);

    static int savedIntervalMs();
    static bool savedDark();

signals:
    void themeChanged(bool dark);
    void intervalChanged(int ms);
};

}  // namespace psm::ui
