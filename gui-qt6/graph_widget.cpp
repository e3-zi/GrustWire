#include "graph_widget.h"

#include <QDateTime>
#include <QLinearGradient>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QWheelEvent>
#include <algorithm>
#include <cmath>

static QString fmtRate(uint64_t b) {
    const double d = double(b);
    if (d >= 1e6) return QString::number(d / 1e6, 'f', 1) + " MB/s";
    if (d >= 1e3) return QString::number(d / 1e3, 'f', 0) + " KB/s";
    return QString::number(b) + " B/s";
}

static QString fmtShortBytes(uint64_t b) {
    const double d = double(b);
    if (d >= 1e9) return QString::number(d / 1e9, 'f', 2) + " GB";
    if (d >= 1e6) return QString::number(d / 1e6, 'f', 1) + " MB";
    if (d >= 1e3) return QString::number(d / 1e3, 'f', 1) + " KB";
    return QString::number(b) + " B";
}

static QPainterPath buildSmoothLine(const QVector<QPointF>& pts) {
    QPainterPath path;
    if (pts.isEmpty()) return path;
    path.moveTo(pts[0]);
    for (int i = 1; i < pts.size(); ++i) {
        const QPointF p0 = pts[i - 1];
        const QPointF p1 = pts[i];
        const double cx = (p0.x() + p1.x()) * 0.5;
        path.cubicTo(QPointF(cx, p0.y()), QPointF(cx, p1.y()), p1);
    }
    return path;
}

static QColor incomingColor(bool dark) {
    return dark ? QColor("#4f9cf0") : QColor("#f7c917");
}

static QColor outgoingColor(bool dark) {
    return dark ? QColor("#d64fa0") : QColor("#ef79a7");
}

GraphWidget::GraphWidget(QWidget* parent) : QWidget(parent) {
    setMinimumHeight(260);
    setMouseTracking(true);
}

void GraphWidget::setSamples(const QVector<GraphSample>& samples) {
    m_samples = samples;
    update();
}

void GraphWidget::setDarkTheme(bool dark) {
    m_dark = dark;
    update();
}

void GraphWidget::setCompact(bool compact) {
    m_compact = compact;
    setMinimumHeight(compact ? 64 : 260);
    update();
}

void GraphWidget::setOverview(bool overview) {
    m_overview = overview;
    if (overview) {
        setFixedHeight(52);
    }
    update();
}

void GraphWidget::setShowOverviewWindow(bool show) {
    m_showOverviewWindow = show;
    update();
}

void GraphWidget::setShowIncoming(bool show) {
    m_showIncoming = show;
    update();
}

void GraphWidget::setShowOutgoing(bool show) {
    m_showOutgoing = show;
    update();
}

void GraphWidget::setVisibleApps(const QSet<QString>& apps, const QMap<QString, QColor>& colors) {
    m_visibleApps = apps;
    m_appColors = colors;
    update();
}

void GraphWidget::setZoomPercent(int percent) {
    const int clamped = std::clamp(percent, 10, 100);
    if (m_zoomPercent != clamped) {
        m_zoomPercent = clamped;
        emit zoomChanged(clamped);
        update();
    }
}

void GraphWidget::setPanPercent(int percent) {
    m_panPercent = std::clamp(percent, 0, 100);
    update();
}

void GraphWidget::setTimeRangeSecs(uint64_t secs) {
    if (m_timeRangeSecs != secs) {
        m_timeRangeSecs = secs;
        update();
    }
}

static QString fmtRangeLabel(uint64_t secs) {
    if (secs >= 2592000) return "1m";
    if (secs >= 604800) return "1w";
    if (secs >= 86400) return "24h";
    if (secs >= 10800) return "3h";
    return QString("%1m").arg(std::max<uint64_t>(1, secs / 60));
}

QPair<int, int> GraphWidget::visibleSlice() const {
    const int n = m_samples.size();
    if (m_overview || n <= 2 || m_zoomPercent >= 100 || (!m_compact && m_timeRangeSecs > 0)) {
        return {0, n};
    }
    const int count = std::max(2, (n * m_zoomPercent) / 100);
    const int maxStart = std::max(0, n - count);
    const int start = (maxStart * m_panPercent) / 100;
    return {start, std::min(n, start + count)};
}

void GraphWidget::paintEvent(QPaintEvent*) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, true);

    const QRectF bgRect = rect().adjusted(1, 1, -1, -1);
    const QColor canvasBg = m_dark ? QColor(32, 38, 50, 175) : QColor(248, 252, 255, 215);
    const QColor borderCol = m_dark ? QColor(255, 255, 255, 28) : QColor(148, 168, 192, 115);

    if (m_overview) {
        p.setPen(QPen(borderCol, 1));
        p.setBrush(canvasBg);
        p.drawRoundedRect(bgRect, 8, 8);
    } else if (m_compact) {
        p.setPen(QPen(borderCol, 1));
        p.setBrush(canvasBg);
        p.drawRoundedRect(bgRect, 10, 10);
    } else {
        p.setPen(QPen(borderCol, 1));
        p.setBrush(canvasBg);
        p.drawRoundedRect(bgRect, 12, 12);
    }

    const auto [start, end] = visibleSlice();
    const int count = end - start;
    if (count < 2) {
        if (!m_overview) {
            p.setPen(m_dark ? QColor("#8e929b") : QColor("#7b8fa3"));
            p.drawText(rect(), Qt::AlignCenter, "Waiting for network samples...");
        }
        return;
    }

    uint64_t maxVal = 1024;
    for (int i = start; i < end; ++i) {
        const auto& s = m_samples[i];
        if (m_showIncoming) maxVal = std::max(maxVal, s.bytesIn);
        if (m_showOutgoing) maxVal = std::max(maxVal, s.bytesOut);
        if (!m_dark && m_showIncoming && m_showOutgoing) {
            maxVal = std::max(maxVal, s.bytesIn + s.bytesOut);
        }
        if (!m_overview) {
            for (const auto& app : m_visibleApps) {
                maxVal = std::max(maxVal, s.perApp.value(app, 0));
            }
        }
    }

    double leftPad = 76.0;
    if (!m_compact && !m_overview) {
        QFont small = p.font();
        small.setPointSize(9);
        const QFontMetrics fm(small);
        int maxLabelW = fm.horizontalAdvance(fmtRate(maxVal));
        for (int i = 0; i < 4; ++i) {
            const uint64_t labelVal = (maxVal * uint64_t(4 - i)) / 4;
            maxLabelW = std::max(maxLabelW, fm.horizontalAdvance(fmtRate(labelVal)));
        }
        leftPad = std::max(72.0, double(maxLabelW) + 22.0);
        m_lastLeftPad = leftPad;
    }

    const QRectF area = m_overview
        ? bgRect.adjusted(2, 6, -2, -2)
        : (m_compact ? bgRect.adjusted(4, 6, -4, -2)
                     : bgRect.adjusted(leftPad, 30, -18, -28));

    const QColor inCol = incomingColor(m_dark);
    const QColor outCol = outgoingColor(m_dark);

    const bool useTimeAxis = !m_compact && !m_overview && m_timeRangeSecs > 0;
    double winStart = 0.0;
    double winEnd = 1.0;
    if (useTimeAxis) {
        const double fullEnd = double(m_samples.back().ts);
        const double fullSpan = double(std::max<uint64_t>(1, m_timeRangeSecs));
        const double fullStart = fullEnd - fullSpan;
        const double winSpan = std::max(10.0, fullSpan * double(m_zoomPercent) / 100.0);
        const double maxWinStart = std::max(0.0, fullSpan - winSpan);
        winStart = fullStart + maxWinStart * double(m_panPercent) / 100.0;
        winEnd = winStart + winSpan;
    }
    const double winSpan = std::max(1.0, winEnd - winStart);
    const double stepX = area.width() / double(count - 1);
    auto sampleX = [&](int sliceIdx) -> double {
        if (useTimeAxis) {
            return area.left() + ((double(m_samples[sliceIdx].ts) - winStart) / winSpan) * area.width();
        }
        return area.left() + double(sliceIdx - start) * stepX;
    };

    // Subtle horizontal grid + labels (full graph only)
    if (!m_compact && !m_overview) {
        QFont small = p.font();
        small.setPointSize(9);
        p.setFont(small);
        for (int i = 0; i <= 4; ++i) {
            const double y = area.top() + (area.height() * i / 4.0);
            p.setPen(QPen(m_dark ? QColor(255, 255, 255, 18) : QColor("#dce8f0"), 1));
            p.drawLine(QPointF(area.left(), y), QPointF(area.right(), y));
            if (i < 4) {
                p.setPen(m_dark ? QColor("#8c929c") : QColor("#7a8d9e"));
                const uint64_t labelVal = (maxVal * uint64_t(4 - i)) / 4;
                p.drawText(QRectF(8, y - 10, area.left() - 16, 20), Qt::AlignRight | Qt::AlignVCenter, fmtRate(labelVal));
            }
        }
        // X-axis timestamps reflecting active time window
        p.setPen(m_dark ? QColor("#8c929c") : QColor("#6c7f90"));
        const QString fmt = (winSpan > 86400.0) ? "MM/dd hh:mm" : ((winSpan > 3600.0) ? "hh:mm" : "hh:mm:ss");
        const double lblW = (winSpan > 86400.0) ? 84.0 : 64.0;
        for (int k = 0; k <= 4; ++k) {
            const double x = area.left() + (area.width() * k / 4.0);
            const qint64 tsVal = useTimeAxis
                ? qint64(winStart + (winSpan * k / 4.0))
                : qint64(m_samples[start + ((count - 1) * k) / 4].ts);
            const QString t = QDateTime::fromSecsSinceEpoch(tsVal).toString(fmt);
            const double tx = std::clamp(x - lblW * 0.5, area.left(), area.right() - lblW);
            const Qt::Alignment align = (k == 0) ? Qt::AlignLeft : ((k == 4) ? Qt::AlignRight : Qt::AlignCenter);
            p.drawText(QRectF(tx, area.bottom() + 6, lblW, 16), align | Qt::AlignVCenter, t);
        }
    }

    // Curves:
    // - Dark theme (GlassWire dark screenshot): overlapping blue & magenta smooth curves
    // - Light theme (GlassWire light screenshots): filled yellow incoming & pink outgoing areas
    if (m_showIncoming || m_showOutgoing) {
        QVector<QPointF> inPts;
        QVector<QPointF> outPts;
        inPts.reserve(count);
        outPts.reserve(count);
        for (int i = 0; i < count; ++i) {
            const auto& s = m_samples[start + i];
            const double x = sampleX(start + i);
            if (useTimeAxis && (x < area.left() - 2.0 || x > area.right() + 2.0)) continue;
            const uint64_t outV = m_showOutgoing ? s.bytesOut : 0;
            const uint64_t inV = m_dark
                ? (m_showIncoming ? s.bytesIn : 0)
                : (outV + (m_showIncoming ? s.bytesIn : 0));
            outPts.push_back(QPointF(x, area.bottom() - double(outV) / double(maxVal) * area.height()));
            inPts.push_back(QPointF(x, area.bottom() - double(inV) / double(maxVal) * area.height()));
        }

        if (m_showIncoming) {
            const QPainterPath inLine = buildSmoothLine(inPts);
            QPainterPath inFill = inLine;
            inFill.lineTo(area.right(), area.bottom());
            inFill.lineTo(area.left(), area.bottom());
            inFill.closeSubpath();
            QLinearGradient inGrad(0, area.top(), 0, area.bottom());
            if (m_dark) {
                inGrad.setColorAt(0.0, QColor(79, 156, 240, 125));
                inGrad.setColorAt(1.0, QColor(79, 156, 240, 10));
            } else {
                inGrad.setColorAt(0.0, QColor(247, 201, 23, 185));
                inGrad.setColorAt(1.0, QColor(247, 201, 23, 65));
            }
            p.fillPath(inFill, inGrad);
            p.setBrush(Qt::NoBrush);
            p.setPen(QPen(m_dark ? inCol : QColor("#eab908"), m_overview ? 1.0 : (m_compact ? 1.4 : 2.0)));
            p.drawPath(inLine);
        }
        if (m_showOutgoing) {
            const QPainterPath outLine = buildSmoothLine(outPts);
            QPainterPath outFill = outLine;
            outFill.lineTo(area.right(), area.bottom());
            outFill.lineTo(area.left(), area.bottom());
            outFill.closeSubpath();
            QLinearGradient outGrad(0, area.top(), 0, area.bottom());
            if (m_dark) {
                outGrad.setColorAt(0.0, QColor(214, 79, 160, 130));
                outGrad.setColorAt(1.0, QColor(214, 79, 160, 12));
            } else {
                outGrad.setColorAt(0.0, QColor(239, 121, 167, 195));
                outGrad.setColorAt(1.0, QColor(239, 121, 167, 70));
            }
            p.fillPath(outFill, outGrad);
            p.setBrush(Qt::NoBrush);
            p.setPen(QPen(m_dark ? outCol : QColor("#df6093"), m_overview ? 1.0 : (m_compact ? 1.2 : 1.7)));
            p.drawPath(outLine);
        }
    }

    // Overview window highlight rectangle (Graph page only)
    if (m_overview) {
        if (!m_showOverviewWindow) return;
        const int n = m_samples.size();
        const int winCount = m_zoomPercent >= 100 ? n : std::max(2, (n * m_zoomPercent) / 100);
        const int maxStart = std::max(0, n - winCount);
        const int wStart = (maxStart * m_panPercent) / 100;
        const double x0 = bgRect.left() + (double(wStart) / std::max(1, n - 1)) * bgRect.width();
        const double x1 = bgRect.left() + (double(wStart + winCount - 1) / std::max(1, n - 1)) * bgRect.width();
        // Dim outside active window
        const QColor dimCol = m_dark ? QColor(15, 16, 18, 120) : QColor(200, 214, 224, 115);
        p.fillRect(QRectF(bgRect.left(), bgRect.top(), x0 - bgRect.left(), bgRect.height()), dimCol);
        p.fillRect(QRectF(x1, bgRect.top(), bgRect.right() - x1, bgRect.height()), dimCol);
        p.setPen(QPen(QColor("#4ec2c4"), 1.5));
        p.drawLine(QPointF(x0, bgRect.top()), QPointF(x0, bgRect.bottom()));
        p.drawLine(QPointF(x1, bgRect.top()), QPointF(x1, bgRect.bottom()));
        return;
    }

    if (m_compact) {
        // Right-aligned live total rate
        const auto& last = m_samples[end - 1];
        QFont f = p.font();
        f.setPointSize(9);
        f.setBold(true);
        p.setFont(f);
        p.setPen(m_dark ? QColor("#aeb4be") : QColor("#6b7f91"));
        p.drawText(QRectF(bgRect.right() - 104, bgRect.top() + 4, 96, 16),
                   Qt::AlignRight | Qt::AlignVCenter,
                   fmtRate(last.bytesIn + last.bytesOut));
        return;
    }

    // Per-app smooth lines
    for (const auto& app : m_visibleApps) {
        QVector<QPointF> appPts;
        appPts.reserve(count);
        for (int i = 0; i < count; ++i) {
            const uint64_t val = m_samples[start + i].perApp.value(app, 0);
            const double x = sampleX(start + i);
            if (useTimeAxis && (x < area.left() - 2.0 || x > area.right() + 2.0)) continue;
            const double y = area.bottom() - double(val) / double(maxVal) * area.height();
            appPts.push_back(QPointF(x, y));
        }
        const QColor col = m_appColors.value(app, QColor("#f07c29"));
        p.setBrush(Qt::NoBrush);
        p.setPen(QPen(col, 2.0));
        p.drawPath(buildSmoothLine(appPts));
    }

    // GlassWire-style circular alert pins along the bottom baseline (clustered to prevent overlap)
    struct PinCluster {
        double x = 0.0;
        int eid = 0;
        int count = 0;
        bool hasNew = false;
    };
    QVector<PinCluster> clusters;
    for (int i = 0; i < count; ++i) {
        const int eid = m_samples[start + i].alertEventId;
        if (eid <= 0) continue;
        const double x = sampleX(start + i);
        if (useTimeAxis && (x < area.left() || x > area.right())) continue;
        const bool isNew = (eid == 1 || eid == 13);
        if (!clusters.isEmpty() && (x - clusters.back().x) < 26.0) {
            clusters.back().count += 1;
            clusters.back().hasNew = clusters.back().hasNew || isNew;
            clusters.back().x = (clusters.back().x + x) * 0.5;
        } else {
            clusters.push_back({x, eid, 1, isNew});
        }
    }
    for (const auto& cl : clusters) {
        const double py = area.bottom() - 24;
        const QColor pinCol = cl.hasNew ? QColor("#5cb83a") : QColor("#f07c29");
        // Subtle stem line
        p.setPen(QPen(pinCol, 1.4));
        p.drawLine(QPointF(cl.x, py + 11), QPointF(cl.x, area.bottom()));
        // Soft shadow ring
        p.setPen(Qt::NoPen);
        p.setBrush(QColor(0, 0, 0, m_dark ? 70 : 32));
        p.drawEllipse(QPointF(cl.x, py + 1.5), 12.0, 12.0);
        // Pin body with crisp white outer ring
        p.setPen(QPen(QColor("#ffffff"), 2.0));
        p.setBrush(pinCol);
        p.drawEllipse(QPointF(cl.x, py), 11.0, 11.0);
        QFont pf = p.font();
        pf.setPointSize(7);
        pf.setBold(true);
        p.setFont(pf);
        p.setPen(QColor("#ffffff"));
        const QString badge = cl.count > 1 ? QString::number(cl.count)
                            : (cl.hasNew ? "N" : QString::number(cl.eid));
        p.drawText(QRectF(cl.x - 11, py - 11, 22, 22), Qt::AlignCenter, badge);
    }

    // Top-right current rate pill (GlassWire style)
    const auto& last = m_samples[end - 1];
    QFont bold = p.font();
    bold.setPointSize(9);
    bold.setBold(true);
    p.setFont(bold);
    p.setPen(m_dark ? inCol : QColor("#c59600"));
    p.drawText(QPointF(area.left(), 20), QString("\u25CF \u2193 %1").arg(fmtRate(last.bytesIn)));
    p.setPen(m_dark ? outCol : QColor("#c9427a"));
    p.drawText(QPointF(area.left() + 106, 20), QString("\u25CF \u2191 %1").arg(fmtRate(last.bytesOut)));
    p.setPen(m_dark ? QColor("#9aa0a6") : QColor("#6c7f90"));
    p.drawText(QRectF(area.right() - 240, 5, 240, 18), Qt::AlignRight | Qt::AlignVCenter,
               QString("%1  •  Zoom %2%  •  %3")
                   .arg(fmtRangeLabel(m_timeRangeSecs))
                   .arg(m_zoomPercent)
                   .arg(fmtRate(last.bytesIn + last.bytesOut)));

    if (m_selectedIndex >= start && m_selectedIndex < end) {
        const double x = sampleX(m_selectedIndex);
        if (x >= area.left() && x <= area.right()) {
            p.setPen(QPen(m_dark ? QColor("#4fa3f7") : QColor("#f07c29"), 1.6));
            p.drawLine(QPointF(x, area.top()), QPointF(x, area.bottom()));
        }
    }
}

void GraphWidget::mousePressEvent(QMouseEvent* event) {
    if (m_overview || m_compact) return;
    const auto [start, end] = visibleSlice();
    const int count = end - start;
    if (count < 2) return;
    const QRectF area = rect().adjusted(m_lastLeftPad, 30, -18, -28);
    const bool useTimeAxis = m_timeRangeSecs > 0;
    const double fullEnd = double(m_samples.back().ts);
    const double fullSpan = double(std::max<uint64_t>(1, m_timeRangeSecs));
    const double fullStart = fullEnd - fullSpan;
    const double winSpan = std::max(10.0, fullSpan * double(m_zoomPercent) / 100.0);
    const double winStart = fullStart + std::max(0.0, fullSpan - winSpan) * double(m_panPercent) / 100.0;
    const double stepX = area.width() / double(count - 1);
    auto sampleX = [&](int idx) -> double {
        if (useTimeAxis) {
            return area.left() + ((double(m_samples[idx].ts) - winStart) / std::max(1.0, winSpan)) * area.width();
        }
        return area.left() + double(idx - start) * stepX;
    };

    // Hit-test alert pins first so clicking a pin opens its event popup reliably
    int bestPinIdx = -1;
    double bestDist = 18.0;
    const QPointF clickPos = event->position();
    for (int i = 0; i < count; ++i) {
        const int idx = start + i;
        const int eid = m_samples[idx].alertEventId;
        if (eid <= 0) continue;
        const double px = sampleX(idx);
        if (useTimeAxis && (px < area.left() || px > area.right())) continue;
        const double py = area.bottom() - 24.0;
        const double dx = clickPos.x() - px;
        const double dy = clickPos.y() - py;
        const double dist = std::sqrt(dx * dx + dy * dy);
        if (dist < bestDist) {
            bestDist = dist;
            bestPinIdx = idx;
        }
    }
    if (bestPinIdx >= 0) {
        m_selectedIndex = bestPinIdx;
        const auto& s = m_samples[bestPinIdx];
        emit timestampClicked(s.ts, s.bytesIn, s.bytesOut, s.alertEventId);
        emit alertPinClicked(s.ts, s.alertEventId, event->globalPosition().toPoint());
        update();
        return;
    }

    int bestIdx = start;
    double bestDx = 1e9;
    for (int i = 0; i < count; ++i) {
        const int idx = start + i;
        const double dx = std::abs(clickPos.x() - sampleX(idx));
        if (dx < bestDx) {
            bestDx = dx;
            bestIdx = idx;
        }
    }
    m_selectedIndex = bestIdx;
    const auto& s = m_samples[m_selectedIndex];
    emit timestampClicked(s.ts, s.bytesIn, s.bytesOut, s.alertEventId);
    update();
}

void GraphWidget::mouseMoveEvent(QMouseEvent* event) {
    if (m_overview || m_compact) return;
    const auto [start, end] = visibleSlice();
    const int count = end - start;
    if (count < 2) return;
    const QRectF area = rect().adjusted(m_lastLeftPad, 30, -18, -28);
    const bool useTimeAxis = m_timeRangeSecs > 0;
    const double fullEnd = double(m_samples.back().ts);
    const double fullSpan = double(std::max<uint64_t>(1, m_timeRangeSecs));
    const double fullStart = fullEnd - fullSpan;
    const double winSpan = std::max(10.0, fullSpan * double(m_zoomPercent) / 100.0);
    const double winStart = fullStart + std::max(0.0, fullSpan - winSpan) * double(m_panPercent) / 100.0;
    const double stepX = area.width() / double(count - 1);
    auto sampleX = [&](int idx) -> double {
        if (useTimeAxis) {
            return area.left() + ((double(m_samples[idx].ts) - winStart) / std::max(1.0, winSpan)) * area.width();
        }
        return area.left() + double(idx - start) * stepX;
    };
    const QPointF pos = event->position();
    bool overPin = false;
    for (int i = 0; i < count; ++i) {
        const int idx = start + i;
        if (m_samples[idx].alertEventId <= 0) continue;
        const double px = sampleX(idx);
        if (useTimeAxis && (px < area.left() || px > area.right())) continue;
        const double py = area.bottom() - 24.0;
        const double dx = pos.x() - px;
        const double dy = pos.y() - py;
        if (dx * dx + dy * dy <= 16.0 * 16.0) {
            overPin = true;
            break;
        }
    }
    setCursor(overPin ? Qt::PointingHandCursor : Qt::ArrowCursor);
}

void GraphWidget::wheelEvent(QWheelEvent* event) {
    if (m_compact || m_overview) {
        event->ignore();
        return;
    }
    const int delta = event->angleDelta().y() > 0 ? -10 : 10;
    setZoomPercent(m_zoomPercent + delta);
    event->accept();
}

// ===== UsageDonutWidget =====

UsageDonutWidget::UsageDonutWidget(QWidget* parent) : QWidget(parent) {
    setFixedSize(160, 82);
}

void UsageDonutWidget::setValues(uint64_t bytesIn, uint64_t bytesOut) {
    m_in = bytesIn;
    m_out = bytesOut;
    update();
}

void UsageDonutWidget::setDarkTheme(bool dark) {
    m_dark = dark;
    update();
}

void UsageDonutWidget::paintEvent(QPaintEvent*) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, true);

    const QColor inCol = incomingColor(m_dark);
    const QColor outCol = outgoingColor(m_dark);
    const QColor textCol = m_dark ? QColor("#f4f7fb") : QColor("#1e293b");
    const QColor trackCol = m_dark ? QColor(255, 255, 255, 28) : QColor("#e2e8f0");

    const uint64_t total = m_in + m_out;
    const double penW = 8.0;
    const double d = std::min<double>(width() - 24.0, (height() - 10.0) * 1.85);
    const QRectF arcRect((width() - d) / 2.0, 8.0, d, d);

    // Semicircle track (190 deg -> -10 deg = 200 deg sweep like GlassWire screenshot)
    p.setBrush(Qt::NoBrush);
    p.setPen(QPen(trackCol, penW, Qt::SolidLine, Qt::RoundCap));
    p.drawArc(arcRect, 195 * 16, -210 * 16);

    if (total > 0) {
        const int totalSpan = 210 * 16;
        const int inSpan = int((double(m_in) / double(total)) * totalSpan);
        const int outSpan = totalSpan - inSpan;
        if (inSpan > 0) {
            p.setPen(QPen(inCol, penW, Qt::SolidLine, Qt::RoundCap));
            p.drawArc(arcRect, 195 * 16, -inSpan);
        }
        if (outSpan > 0) {
            p.setPen(QPen(outCol, penW, Qt::SolidLine, Qt::RoundCap));
            p.drawArc(arcRect, 195 * 16 - inSpan, -outSpan);
        }
    }

    QFont f = p.font();
    f.setPointSize(13);
    f.setBold(true);
    p.setFont(f);
    p.setPen(textCol);
    p.drawText(QRectF(0, height() - 32, width(), 24), Qt::AlignCenter, fmtShortBytes(total));
}

// ===== DualBarWidget =====

DualBarWidget::DualBarWidget(QWidget* parent) : QWidget(parent) {
    setFixedHeight(5);
}

void DualBarWidget::setValues(uint64_t bytesIn, uint64_t bytesOut, uint64_t maxTotal) {
    m_in = bytesIn;
    m_out = bytesOut;
    m_max = std::max<uint64_t>(1, maxTotal);
    update();
}

void DualBarWidget::setDarkTheme(bool dark) {
    m_dark = dark;
    update();
}

void DualBarWidget::paintEvent(QPaintEvent*) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, true);
    const QColor track = m_dark ? QColor("#32353c") : QColor("#eef2f6");
    p.fillRect(rect(), track);
    const double w = width();
    const double inW = (double(m_in) / double(m_max)) * w;
    const double outW = (double(m_out) / double(m_max)) * w;
    if (inW > 0.5) p.fillRect(QRectF(0, 0, inW, height()), incomingColor(m_dark));
    if (outW > 0.5) p.fillRect(QRectF(inW, 0, std::min(w - inW, outW), height()), outgoingColor(m_dark));
}

// ===== ToggleSwitch =====

ToggleSwitch::ToggleSwitch(bool checked, QWidget* parent)
    : QWidget(parent), m_checked(checked) {
    setFixedSize(44, 24);
    setCursor(Qt::PointingHandCursor);
}

void ToggleSwitch::setChecked(bool checked) {
    if (m_checked != checked) {
        m_checked = checked;
        update();
    }
}

void ToggleSwitch::setDarkTheme(bool dark) {
    m_dark = dark;
    update();
}

void ToggleSwitch::setShowText(bool show) {
    m_showText = show;
    setFixedSize(show ? 64 : 44, show ? 26 : 24);
    update();
}

void ToggleSwitch::paintEvent(QPaintEvent*) {
    QPainter p(this);
    p.setRenderHint(QPainter::Antialiasing, true);
    const QRectF r = rect().adjusted(2, 2, -2, -2);
    const QColor bg = m_checked
        ? (m_dark ? QColor("#2ecc40") : QColor("#45c466"))
        : (m_dark ? QColor("#d94f3d") : QColor("#ef6b4a"));
    p.setPen(Qt::NoPen);
    p.setBrush(bg);
    p.drawRoundedRect(r, r.height() / 2.0, r.height() / 2.0);

    const double knobD = r.height() - 4.0;
    const double knobX = m_checked ? r.right() - knobD - 2.0 : r.left() + 2.0;

    if (m_showText) {
        QFont f = p.font();
        f.setPointSize(8);
        f.setBold(true);
        p.setFont(f);
        p.setPen(QColor("#ffffff"));
        if (m_checked) {
            p.drawText(QRectF(r.left() + 6, r.top(), knobX - r.left() - 6, r.height()),
                       Qt::AlignCenter, "ON");
        } else {
            p.drawText(QRectF(knobX + knobD, r.top(), r.right() - (knobX + knobD) - 4, r.height()),
                       Qt::AlignCenter, "OFF");
        }
    }

    p.setBrush(QColor("#ffffff"));
    p.drawEllipse(QRectF(knobX, r.top() + 2.0, knobD, knobD));
}

void ToggleSwitch::mousePressEvent(QMouseEvent* event) {
    if (event->button() == Qt::LeftButton) {
        m_checked = !m_checked;
        update();
        emit toggled(m_checked);
    }
}
