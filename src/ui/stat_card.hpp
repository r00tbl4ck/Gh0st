#pragma once
#include <QColor>
#include <QLabel>
#include <QWidget>

namespace psm::ui {

// "Title / big value / subtitle" tile with a coloured accent edge.
class StatCard : public QWidget {
    Q_OBJECT
public:
    explicit StatCard(const QString& title, QWidget* parent = nullptr);
    void setValue(const QString& v);
    void setSubtitle(const QString& s);
    void setAccent(const QColor& c);

protected:
    void paintEvent(QPaintEvent*) override;

private:
    QLabel *title_, *value_, *sub_;
    QColor accent_;
    bool customAccent_ = false;
};

}  // namespace psm::ui
