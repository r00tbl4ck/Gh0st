#pragma once
#include <QColor>
#include <QList>
#include <QString>
#include <QWidget>
#include <functional>

namespace psm::ui {

// Scrolling multi-series area/line chart drawn with QPainter (no Qt Charts dependency).
class GraphWidget : public QWidget {
    Q_OBJECT
public:
    explicit GraphWidget(QWidget* parent = nullptr);

    void setTitle(const QString& t);
    void setCapacity(int points);                     // history length
    int addSeries(const QString& name, const QColor& color);
    void setSeriesColor(int idx, const QColor& c);
    void push(int series, double value);
    void setFixedRange(double lo, double hi);         // otherwise autoscale from 0
    void setFormatter(std::function<QString(double)> f);
    void setCompact(bool c);                          // small tile: title + one value only
    int seriesCount() const { return series_.size(); }
    double lastValue(int series) const;

    QSize minimumSizeHint() const override { return {120, compact_ ? 64 : 120}; }
    QSize sizeHint() const override { return {320, compact_ ? 80 : 180}; }

protected:
    void paintEvent(QPaintEvent*) override;

private:
    struct Series {
        QString name;
        QColor color;
        QList<double> data;
    };
    QList<Series> series_;
    QString title_;
    int capacity_ = 90;
    bool fixed_ = false, compact_ = false;
    double lo_ = 0, hi_ = 100;
    std::function<QString(double)> fmt_;
};

}  // namespace psm::ui
