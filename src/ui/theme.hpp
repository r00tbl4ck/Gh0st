#pragma once
#include <QColor>

class QApplication;

namespace psm::ui {

struct Palette {
    QColor window, panel, panelAlt, border, text, muted, accent, grid;
    QColor good, warn, bad;
    QColor cpu, mem, swap;
};

class Theme {
public:
    static void apply(QApplication& app, bool dark);
    static const Palette& palette();
    static bool isDark();
};

}  // namespace psm::ui
