#include "ui/theme.hpp"

#include <QApplication>
#include <QCoreApplication>
#include <QDir>
#include <QPainter>
#include <QPixmap>
#include <QStandardPaths>
#include <QFont>
#include <QFontDatabase>
#include <QPalette>
#include <QStyleFactory>
#include <QWidget>

namespace psm::ui {

namespace {

Palette darkPalette();
Palette g_pal = darkPalette();
bool g_dark = true;

Palette darkPalette() {   // neutral charcoal; green is only an accent
    Palette p;
    p.window = "#060707";   p.panel = "#0d0f0e";  p.panelAlt = "#141716"; p.border = "#262e2a";
    p.text = "#eceeed";     p.muted = "#8c9692";  p.accent = "#35d67f";   p.grid = "#1d2421";
    p.good = "#5fd98f";     p.warn = "#ffb700";   p.bad = "#ff4d6a";
    p.cpu = "#35d67f";      p.mem = "#4fd0c4";    p.swap = "#c8e655";
    return p;
}
Palette lightPalette() {   // "paper terminal"
    Palette p;
    p.window = "#eef4ef";   p.panel = "#fbfefb";  p.panelAlt = "#e3ede6"; p.border = "#b9d2c1";
    p.text = "#0f2217";     p.muted = "#52705f";  p.accent = "#0a8f48";   p.grid = "#cfe0d4";
    p.good = "#0f8a45";     p.warn = "#b07a00";   p.bad = "#cc2447";
    p.cpu = "#0a8f48";      p.mem = "#0b8f84";    p.swap = "#7a9a10";
    return p;
}
}  // namespace

const Palette& Theme::palette() {
    return g_pal;
}
bool Theme::isDark() { return g_dark; }

void Theme::apply(QApplication& app, bool dark) {
    g_dark = dark;
    g_pal = dark ? darkPalette() : lightPalette();
    const Palette& p = g_pal;

    app.setStyle(QStyleFactory::create("Fusion"));
    QPalette qp;
    qp.setColor(QPalette::Window, p.window);
    qp.setColor(QPalette::WindowText, p.text);
    qp.setColor(QPalette::Base, p.panel);
    qp.setColor(QPalette::AlternateBase, p.panelAlt);
    qp.setColor(QPalette::Text, p.text);
    qp.setColor(QPalette::Button, p.panelAlt);
    qp.setColor(QPalette::ButtonText, p.text);
    qp.setColor(QPalette::ToolTipBase, p.panelAlt);
    qp.setColor(QPalette::ToolTipText, p.text);
    qp.setColor(QPalette::Highlight, p.accent);
    qp.setColor(QPalette::HighlightedText, p.text);
    qp.setColor(QPalette::PlaceholderText, p.muted);
    qp.setColor(QPalette::Disabled, QPalette::Text, p.muted);
    qp.setColor(QPalette::Disabled, QPalette::ButtonText, p.muted);
    app.setPalette(qp);

    QFont f = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    f.setFamilies({"JetBrains Mono", "Fira Code", "Hack", "Source Code Pro", "DejaVu Sans Mono", f.family()});
    f.setPointSizeF(9);
    f.setStyleHint(QFont::Monospace);
    app.setFont(f);

    // Small glyphs referenced from the stylesheet (check mark, chevrons), drawn for the current theme.
    const QString dir = QStandardPaths::writableLocation(QStandardPaths::TempLocation) + "/gh0st-ui-" + QString::number(QCoreApplication::applicationPid());
    QDir().mkpath(dir);
    auto glyph = [&](const QString& name, const QColor& c, int kind) {
        QPixmap pm(32, 32);
        pm.fill(Qt::transparent);
        QPainter g(&pm);
        g.setRenderHint(QPainter::Antialiasing);
        g.setPen(QPen(c, 3.4, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
        if (kind == 0) { g.drawLine(QPointF(8, 17), QPointF(14, 23)); g.drawLine(QPointF(14, 23), QPointF(24, 9)); }
        else if (kind == 1) { g.drawLine(QPointF(9, 12), QPointF(16, 20)); g.drawLine(QPointF(16, 20), QPointF(23, 12)); }
        else { g.drawLine(QPointF(9, 20), QPointF(16, 12)); g.drawLine(QPointF(16, 12), QPointF(23, 20)); }
        const QString path = dir + "/" + name + ".png";
        pm.save(path);
        return path;
    };
    const QString imgCheck = glyph("check", p.window, 0), imgDown = glyph("down", p.muted, 1), imgUp = glyph("up", p.muted, 2);

    const QString css = QString(R"(
        QMainWindow { background: %1; }
        QWidget { selection-background-color: %8; }
        
        #brand { color: %4; font-size: 14pt; font-weight: 700; letter-spacing: 2px; }
        #brandSub { color: %5; font-size: 8pt; letter-spacing: 1px; }
        QListWidget#nav { background: transparent; border: none; outline: none; padding: 6px 10px; }
        QListWidget#nav::item { color: %5; padding: 9px 10px; border-radius: 6px; margin: 2px 0; }
        QListWidget#nav::item:hover { background: %6; color: %7; }
        QListWidget#nav::item:selected { background: %8; color: %7; font-weight: 700; border-left: 2px solid %4; border-top-left-radius: 2px; border-bottom-left-radius: 2px; }
        #pageTitle { font-size: 16pt; font-weight: 700; color: %4; letter-spacing: 1px; padding-bottom: 2px; }
        #muted { color: %5; }
        QLabel#cardTitle { color: %5; font-size: 8pt; font-weight: 700; letter-spacing: 0.5px; background: transparent; }
        QLabel#cardValue { font-size: 15pt; font-weight: 700; color: %7; background: transparent; }
        QLabel#muted { background: transparent; }

        QPushButton { background: %6; color: %7; border: 1px solid %3; border-radius: 8px; padding: 6px 14px; }
        QPushButton:hover { border-color: %4; background: %9; }
        QPushButton:pressed { background: %8; }
        QPushButton:disabled { color: %5; background: transparent; border-color: %3; }
        QPushButton:focus { border-color: %4; }

        QLineEdit, QSpinBox, QComboBox, QPlainTextEdit, QTextEdit { background: %2; border: 1px solid %3; border-radius: 8px; padding: 6px 10px; color: %7; }
        QLineEdit:focus, QSpinBox:focus, QComboBox:focus, QPlainTextEdit:focus { border-color: %4; }
        QLineEdit:disabled, QComboBox:disabled { color: %5; }
        QComboBox { padding-right: 26px; }
        QComboBox::drop-down { border: none; width: 24px; }
        QComboBox::down-arrow { image: url(%10); width: 12px; height: 12px; }
        QComboBox QAbstractItemView { background: %2; border: 1px solid %3; border-radius: 6px; selection-background-color: %8; selection-color: %7; padding: 4px; outline: none; }
        QSpinBox::up-button, QSpinBox::down-button { width: 18px; border: none; background: transparent; }
        QSpinBox::up-arrow { image: url(%11); width: 10px; height: 10px; }
        QSpinBox::down-arrow { image: url(%10); width: 10px; height: 10px; }

        QCheckBox { spacing: 8px; background: transparent; }
        QCheckBox::indicator { width: 16px; height: 16px; border-radius: 5px; border: 1px solid %3; background: %2; }
        QCheckBox::indicator:hover { border-color: %4; }
        QCheckBox::indicator:checked { background: %4; border-color: %4; image: url(%12); }

        QTabWidget::pane { border: none; top: 0; }
        QTabBar { background: transparent; }
        QTabBar::tab { background: transparent; color: %5; padding: 8px 16px; margin-right: 4px; border: none; border-bottom: 2px solid transparent; font-weight: 600; }
        QTabBar::tab:hover { color: %7; }
        QTabBar::tab:selected { color: %4; border-bottom: 2px solid %4; }

        QTableView, QTreeView, QTreeWidget { background: %2; alternate-background-color: %9; border: 1px solid %3; border-radius: 12px;
                     gridline-color: transparent; selection-background-color: %8; selection-color: %7; outline: none; }
        QTableView::item, QTreeView::item { padding: 2px 4px; }
        QTableView::item:hover, QTreeView::item:hover { background: %6; }
        QHeaderView { background: transparent; }
        QHeaderView::section { background: %9; color: %5; border: none; border-bottom: 1px solid %3;
                               padding: 7px 16px 7px 8px; font-weight: 600; font-size: 9pt; }
        QHeaderView::section:first { border-top-left-radius: 11px; }
        QHeaderView::section:last { border-top-right-radius: 11px; }
        QTableCornerButton::section { background: %9; border: none; }

        QSplitter::handle { background: transparent; }
        QSplitter::handle:vertical { height: 8px; }
        QSplitter::handle:horizontal { width: 8px; }
        QSplitter::handle:hover { background: %8; border-radius: 3px; }

        QMenuBar { background: %2; color: %7; border-bottom: 1px solid %3; padding: 2px 6px; }
        QMenuBar::item { padding: 4px 10px; border-radius: 6px; background: transparent; }
        QMenuBar::item:selected { background: %8; color: %4; }
        QStatusBar { background: %2; color: %5; border-top: 1px solid %3; padding: 2px 8px; }
        QStatusBar::item { border: none; }
        QScrollArea { border: none; background: transparent; }
        QScrollBar:vertical { background: transparent; width: 12px; margin: 2px 0; }
        QScrollBar::handle:vertical { background: %3; border-radius: 4px; min-height: 36px; margin: 0 2px; }
        QScrollBar::handle:vertical:hover { background: %5; }
        QScrollBar::add-line, QScrollBar::sub-line { height: 0; width: 0; }
        QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
        QScrollBar:horizontal { background: transparent; height: 12px; margin: 0 2px; }
        QScrollBar::handle:horizontal { background: %3; border-radius: 4px; min-width: 36px; margin: 2px 0; }
        QScrollBar::handle:horizontal:hover { background: %5; }
        QMenu { background: %2; border: 1px solid %3; border-radius: 10px; padding: 6px; }
        QMenu::item { padding: 7px 22px; border-radius: 6px; }
        QMenu::item:selected { background: %8; }
        QMenu::separator { height: 1px; background: %3; margin: 5px 8px; }
        QToolTip { background: %9; color: %7; border: 1px solid %3; padding: 5px 8px; border-radius: 6px; }
        QMessageBox, QDialog { background: %1; }
        #infoBox { background: %2; border: 1px solid %3; border-radius: 12px; padding: 12px; }
    )")
        .arg(p.window.name(), p.panel.name(), p.border.name(), p.accent.name(), p.muted.name())
        .arg(p.panelAlt.name(), p.text.name(), QColor(p.accent.red(), p.accent.green(), p.accent.blue(), 42).name(QColor::HexArgb), p.panelAlt.name())
        .arg(imgDown, imgUp, imgCheck);
    app.setStyleSheet(css);

    for (QWidget* w : app.allWidgets()) w->update();
}

}  // namespace psm::ui
