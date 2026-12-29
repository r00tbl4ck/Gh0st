#pragma once
#include <QColor>
#include <QIcon>
#include <QPixmap>
#include <QString>

namespace psm::ui {

// Simple line icons drawn with QPainter, so they follow the theme and need no image files.
QIcon navIcon(const QString& name, const QColor& normal, const QColor& selected);

// Application icon (shuriken on a dark tile) at any size.
QPixmap appPixmap(int px);

}  // namespace psm::ui
