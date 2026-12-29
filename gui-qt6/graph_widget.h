#pragma once

#include <QColor>
#include <QMap>
#include <QSet>
#include <QString>
#include <QVector>
#include <QWidget>
#include <cstdint>

struct GraphSample {
    uint64_t ts = 0;
    uint64_t bytesIn = 0;
    uint64_t bytesOut = 0;
    int alertEventId = 0; // 0 = none
    QMap<QString, uint64_t> perApp;
};

class GraphWidget : public QWidget {
    Q_OBJECT
public:
    explicit GraphWidget(QWidget* parent = nullptr);
    void setSamples(const QVector<GraphSample>& samples);
    void setDarkTheme(bool dark);
    void setCompact(bool compact);
    void setOverview(bool overview);
    void setShowOverviewWindow(bool show);
    void setShowIncoming(bool show);
    void setShowOutgoing(bool show);
    void setVisibleApps(const QSet<QString>& apps, const QMap<QString, QColor>& colors);
    void setZoomPercent(int percent); // 10..100 (100 = full range, 20 = zoomed in 5x)
    void setPanPercent(int percent);  // 0..100 (100 = latest/right edge)
    void setTimeRangeSecs(uint64_t secs);
    int zoomPercent() const { return m_zoomPercent; }

signals:
    void timestampClicked(uint64_t ts, uint64_t bytesIn, uint64_t bytesOut, int alertEventId);
    void alertPinClicked(uint64_t ts, int alertEventId, const QPoint& globalPos);
    void zoomChanged(int percent);

protected:
    void paintEvent(QPaintEvent* event) override;
    void mousePressEvent(QMouseEvent* event) override;
    void mouseMoveEvent(QMouseEvent* event) override;
    void wheelEvent(QWheelEvent* event) override;

private:
    QPair<int, int> visibleSlice() const;

    QVector<GraphSample> m_samples;
    bool m_dark = true;
    bool m_compact = false;
    bool m_overview = false;
    bool m_showOverviewWindow = true;
    bool m_showIncoming = true;
    bool m_showOutgoing = true;
    QSet<QString> m_visibleApps;
    QMap<QString, QColor> m_appColors;
    int m_zoomPercent = 100;
    int m_panPercent = 100;
    uint64_t m_timeRangeSecs = 300;
    int m_selectedIndex = -1;
    double m_lastLeftPad = 76.0;
};

// GlassWire-style Incoming/Outgoing donut chart + vertical bar comparison
class UsageDonutWidget : public QWidget {
    Q_OBJECT
public:
    explicit UsageDonutWidget(QWidget* parent = nullptr);
    void setValues(uint64_t bytesIn, uint64_t bytesOut);
    void setDarkTheme(bool dark);

protected:
    void paintEvent(QPaintEvent* event) override;

private:
    uint64_t m_in = 0;
    uint64_t m_out = 0;
    bool m_dark = true;
};

// Thin dual-color horizontal bar (Incoming yellow/blue + Outgoing pink)
class DualBarWidget : public QWidget {
    Q_OBJECT
public:
    explicit DualBarWidget(QWidget* parent = nullptr);
    void setValues(uint64_t bytesIn, uint64_t bytesOut, uint64_t maxTotal);
    void setDarkTheme(bool dark);

protected:
    void paintEvent(QPaintEvent* event) override;

private:
    uint64_t m_in = 0;
    uint64_t m_out = 0;
    uint64_t m_max = 1;
    bool m_dark = true;
};

// GlassWire-style pill toggle switch (Allowed green / Blocked red-orange)
class ToggleSwitch : public QWidget {
    Q_OBJECT
public:
    explicit ToggleSwitch(bool checked = true, QWidget* parent = nullptr);
    bool isChecked() const { return m_checked; }
    void setChecked(bool checked);
    void setDarkTheme(bool dark);
    void setShowText(bool show);

signals:
    void toggled(bool checked);

protected:
    void paintEvent(QPaintEvent* event) override;
    void mousePressEvent(QMouseEvent* event) override;

private:
    bool m_checked = true;
    bool m_dark = true;
    bool m_showText = false;
};
