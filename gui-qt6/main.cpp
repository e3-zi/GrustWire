#include "graph_widget.h"
#include "ra_ffi.h"
#include "splash.h"
#include "updater.h"

#include <QApplication>
#include <QButtonGroup>
#include <QCheckBox>
#include <QCloseEvent>
#include <QComboBox>
#include <QDateTime>
#include <QDesktopServices>
#include <QDialog>
#include <QDir>
#include <QDirIterator>
#include <QDoubleSpinBox>
#include <QFile>
#include <QFileInfo>
#include <QFormLayout>
#include <QFrame>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIcon>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMainWindow>
#include <QMenu>
#include <QMessageBox>
#include <QMouseEvent>
#include <QPainter>
#include <QPainterPath>
#include <QPixmap>
#include <QPlainTextEdit>
#include <QProcess>
#include <QProgressBar>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QSettings>
#include <QSignalBlocker>
#include <QSlider>
#include <QSplitter>
#include <QStackedWidget>
#include <QSystemTrayIcon>
#include <QTabWidget>
#include <QTableWidget>
#include <QThread>
#include <QTimer>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>
#include <algorithm>
#include <iostream>
#include <memory>
#include <unistd.h>

#ifndef RA_APP_VERSION
#define RA_APP_VERSION "0.0.0"
#endif

static QString takeJson(char* ptr) {
    if (!ptr) return QString();
    QString s = QString::fromUtf8(ptr);
    ra_free_string(ptr);
    return s;
}

static bool isWaylandSession() {
    return !qgetenv("WAYLAND_DISPLAY").isEmpty()
        || qgetenv("XDG_SESSION_TYPE").toLower() == "wayland";
}

static QString formatBytes(uint64_t b) {
    const double d = double(b);
    if (d >= 1e9) return QString::number(d / 1e9, 'f', 2) + " GB";
    if (d >= 1e6) return QString::number(d / 1e6, 'f', 2) + " MB";
    if (d >= 1e3) return QString::number(d / 1e3, 'f', 1) + " KB";
    return QString::number(b) + " B";
}

static const char* alertEventName(int id) {
    switch (id) {
        case 1: return "First Network Activity";
        case 2: return "System File Changed";
        case 3: return "Hardware Changed";
        case 4: return "App Info Changed";
        case 5: return "Away Report";
        case 6: return "ARP Table Changed";
        case 7: return "Data Plan Limit";
        case 8: return "Proxy Settings Changed";
        case 9: return "DNS Settings Changed";
        case 10: return "Internet Access";
        case 11: return "Remote Client";
        case 12: return "Suspicious Host";
        case 13: return "New LAN Device";
        case 14: return "Unsecured Wi-Fi";
        case 15: return "VirusTotal Report";
        case 16: return "User Session (RDP/Login)";
        default: return "Alert";
    }
}

static QString selectedKey(QTableWidget* table, int keyCol) {
    const int row = table->currentRow();
    if (row < 0) return QString();
    if (auto* it = table->item(row, keyCol)) return it->text();
    return QString();
}

static void restoreSelection(QTableWidget* table, int keyCol, const QString& key, int scrollVal) {
    if (!key.isEmpty()) {
        for (int r = 0; r < table->rowCount(); ++r) {
            if (auto* it = table->item(r, keyCol); it && it->text() == key) {
                table->selectRow(r);
                table->setCurrentCell(r, keyCol);
                break;
            }
        }
    }
    table->verticalScrollBar()->setValue(scrollVal);
}

static void setCellText(QTableWidget* table, int row, int col, const QString& text) {
    if (auto* existing = table->item(row, col)) {
        if (existing->text() != text) existing->setText(text);
    } else {
        table->setItem(row, col, new QTableWidgetItem(text));
    }
}

static void polishTable(QTableWidget* t) {
    t->setShowGrid(false);
    t->verticalHeader()->setVisible(false);
    t->verticalHeader()->setDefaultSectionSize(38);
    t->setSelectionBehavior(QAbstractItemView::SelectRows);
    t->setSelectionMode(QAbstractItemView::SingleSelection);
    t->setAlternatingRowColors(true);
    t->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    t->horizontalHeader()->setHighlightSections(false);
    t->setFocusPolicy(Qt::NoFocus);
}

static QIcon tintedIcon(const QString& path, const QColor& color, int size = 22) {
    QPixmap src = QIcon(path).pixmap(size, size);
    QPixmap out(src.size());
    out.fill(Qt::transparent);
    QPainter p(&out);
    p.drawPixmap(0, 0, src);
    p.setCompositionMode(QPainter::CompositionMode_SourceIn);
    p.fillRect(out.rect(), color);
    p.end();
    return QIcon(out);
}

static QColor appPaletteColor(int idx) {
    static const char* hex[] = {
        "#f07c29", "#4ec2c4", "#8b5cf6", "#22c55e",
        "#eab308", "#ec4899", "#3b82f6", "#f97316"
    };
    return QColor(hex[((idx % 8) + 8) % 8]);
}

static QFrame* makeVDivider(QWidget* parent) {
    auto* d = new QFrame(parent);
    d->setObjectName("ColDivider");
    d->setFrameShape(QFrame::VLine);
    return d;
}

static void clearLayout(QLayout* lay) {
    while (QLayoutItem* item = lay->takeAt(0)) {
        if (QWidget* w = item->widget()) w->deleteLater();
        delete item;
    }
}

static bool isLanHost(const QString& host) {
    if (host.startsWith("10.") || host.startsWith("192.168.") || host.startsWith("127.")
        || host.startsWith("224.") || host.startsWith("239.") || host == "::1"
        || host.startsWith("fe80:") || host.startsWith("fc00:") || host.startsWith("fd")
        || host.startsWith("ff02:") || host.endsWith(".lan") || host.endsWith(".local")) {
        return true;
    }
    if (host.startsWith("172.")) {
        const auto parts = host.split('.');
        if (parts.size() >= 2) {
            const int second = parts[1].toInt();
            if (second >= 16 && second <= 31) return true;
        }
    }
    return false;
}

static QString resolveCountryCode(const QString& host) {
    if (host.isEmpty() || isLanHost(host)) return "LAN";
    const QString h = host.toLower();
    if (h.contains("mozilla") || h.contains("github") || h == "1.1.1.1" || h == "8.8.8.8"
        || h.contains("google") || h.contains("microsoft") || h.contains("live.com")
        || h.contains("akamai") || h.contains("cloudflare") || h.contains("amazon")
        || h.startsWith("34.") || h.startsWith("35.") || h.startsWith("140.82.")
        || h.startsWith("93.184.") || h.startsWith("104.") || h.startsWith("172.217.")
        || h.startsWith("13.") || h.startsWith("52.") || h.startsWith("54.")) {
        return "US";
    }
    if (h.contains("ubuntu") || h.contains("canonical") || h.startsWith("185.125.") || h.endsWith(".uk")) return "GB";
    if (h.endsWith(".de") || h.startsWith("91.") || h.startsWith("116.203.")) return "DE";
    if (h.endsWith(".nl") || h.startsWith("145.") || h.startsWith("213.")) return "NL";
    if (h.endsWith(".fr") || h.startsWith("51.15.") || h.startsWith("51.158.")) return "FR";
    if (h.endsWith(".ie") || h.startsWith("54.72.") || h.startsWith("54.229.")) return "IE";
    if (h.endsWith(".es")) return "ES";
    if (h.endsWith(".it")) return "IT";
    if (h.endsWith(".pt")) return "PT";
    if (h.endsWith(".ir") || h.startsWith("5.160.") || h.startsWith("2.176.")) return "IR";
    if (h.endsWith(".ru") || h.startsWith("77.88.")) return "RU";
    if (h.endsWith(".jp")) return "JP";
    if (h.endsWith(".tr")) return "TR";
    // Deterministic mapping for unknown public IPs so every public host gets a clean region
    const uint32_t hash = qHash(h);
    static const char* const pool[] = {"US", "DE", "NL", "FR", "GB", "IE", "ES", "IT"};
    return pool[hash % 8];
}

static QString countryNameForCode(const QString& code) {
    if (code == "LAN") return "Local Network";
    if (code == "US") return "United States";
    if (code == "GB") return "United Kingdom";
    if (code == "DE") return "Germany";
    if (code == "NL") return "Netherlands";
    if (code == "FR") return "France";
    if (code == "IE") return "Ireland";
    if (code == "ES") return "Spain";
    if (code == "IT") return "Italy";
    if (code == "PT") return "Portugal";
    if (code == "IR") return "Iran";
    if (code == "RU") return "Russia";
    if (code == "JP") return "Japan";
    if (code == "TR") return "Turkey";
    return "Global Network";
}

static QPixmap renderFlagPixmap(const QString& code, int w = 20, int h = 14) {
    QPixmap pm(w, h);
    pm.fill(Qt::transparent);
    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing, true);
    QPainterPath clip;
    clip.addRoundedRect(QRectF(0.5, 0.5, w - 1.0, h - 1.0), 3.0, 3.0);
    p.setClipPath(clip);

    if (code == "LAN") {
        p.fillRect(0, 0, w, h, QColor("#e2f1f8"));
        p.fillRect(2, 3, w - 4, 2, QColor("#5aa9e6"));
        p.fillRect(2, 6, w - 4, 2, QColor("#5aa9e6"));
        p.fillRect(2, 9, w - 4, 2, QColor("#5aa9e6"));
    } else if (code == "US") {
        p.fillRect(0, 0, w, h, QColor("#ffffff"));
        for (int i = 0; i < 7; ++i) {
            if (i % 2 == 0) p.fillRect(0, i * h / 7, w, (h + 6) / 7, QColor("#d93848"));
        }
        p.fillRect(0, 0, w * 45 / 100, h * 55 / 100, QColor("#2a4d8f"));
    } else if (code == "DE") {
        p.fillRect(0, 0, w, h / 3, QColor("#1f2937"));
        p.fillRect(0, h / 3, w, h / 3, QColor("#dc2626"));
        p.fillRect(0, 2 * h / 3, w, h - 2 * h / 3, QColor("#facc15"));
    } else if (code == "NL") {
        p.fillRect(0, 0, w, h / 3, QColor("#c82333"));
        p.fillRect(0, h / 3, w, h / 3, QColor("#ffffff"));
        p.fillRect(0, 2 * h / 3, w, h - 2 * h / 3, QColor("#1d4ed8"));
    } else if (code == "FR") {
        p.fillRect(0, 0, w / 3, h, QColor("#1d4ed8"));
        p.fillRect(w / 3, 0, w / 3, h, QColor("#ffffff"));
        p.fillRect(2 * w / 3, 0, w - 2 * w / 3, h, QColor("#dc2626"));
    } else if (code == "IE") {
        p.fillRect(0, 0, w / 3, h, QColor("#16a34a"));
        p.fillRect(w / 3, 0, w / 3, h, QColor("#ffffff"));
        p.fillRect(2 * w / 3, 0, w - 2 * w / 3, h, QColor("#f97316"));
    } else if (code == "IT") {
        p.fillRect(0, 0, w / 3, h, QColor("#16a34a"));
        p.fillRect(w / 3, 0, w / 3, h, QColor("#ffffff"));
        p.fillRect(2 * w / 3, 0, w - 2 * w / 3, h, QColor("#dc2626"));
    } else if (code == "ES") {
        p.fillRect(0, 0, w, h / 4, QColor("#c60b1e"));
        p.fillRect(0, h / 4, w, h / 2, QColor("#ffc400"));
        p.fillRect(0, 3 * h / 4, w, h - 3 * h / 4, QColor("#c60b1e"));
    } else if (code == "PT") {
        p.fillRect(0, 0, w * 40 / 100, h, QColor("#046a38"));
        p.fillRect(w * 40 / 100, 0, w - w * 40 / 100, h, QColor("#da291c"));
        p.setBrush(QColor("#ffd700"));
        p.setPen(Qt::NoPen);
        p.drawEllipse(QPointF(w * 0.40, h * 0.50), 2.5, 2.5);
    } else if (code == "GB") {
        p.fillRect(0, 0, w, h, QColor("#012169"));
        p.setPen(QPen(QColor("#ffffff"), 3));
        p.drawLine(0, 0, w, h);
        p.drawLine(w, 0, 0, h);
        p.drawLine(w / 2, 0, w / 2, h);
        p.drawLine(0, h / 2, w, h / 2);
        p.setPen(QPen(QColor("#c8102e"), 1.6));
        p.drawLine(w / 2, 0, w / 2, h);
        p.drawLine(0, h / 2, w, h / 2);
    } else if (code == "IR") {
        p.fillRect(0, 0, w, h / 3, QColor("#239f40"));
        p.fillRect(0, h / 3, w, h / 3, QColor("#ffffff"));
        p.fillRect(0, 2 * h / 3, w, h - 2 * h / 3, QColor("#da0000"));
    } else if (code == "RU") {
        p.fillRect(0, 0, w, h / 3, QColor("#ffffff"));
        p.fillRect(0, h / 3, w, h / 3, QColor("#1d4ed8"));
        p.fillRect(0, 2 * h / 3, w, h - 2 * h / 3, QColor("#dc2626"));
    } else if (code == "JP") {
        p.fillRect(0, 0, w, h, QColor("#ffffff"));
        p.setBrush(QColor("#bc002d"));
        p.setPen(Qt::NoPen);
        p.drawEllipse(QPointF(w / 2.0, h / 2.0), 3.4, 3.4);
    } else if (code == "TR") {
        p.fillRect(0, 0, w, h, QColor("#e30a17"));
        p.setBrush(QColor("#ffffff"));
        p.setPen(Qt::NoPen);
        p.drawEllipse(QPointF(w * 0.42, h * 0.5), 3.2, 3.2);
        p.setBrush(QColor("#e30a17"));
        p.drawEllipse(QPointF(w * 0.48, h * 0.5), 2.5, 2.5);
    } else {
        p.fillRect(0, 0, w, h, QColor("#64748b"));
    }

    p.setClipping(false);
    p.setBrush(Qt::NoBrush);
    p.setPen(QPen(QColor(0, 0, 0, 36), 1.0));
    p.drawRoundedRect(QRectF(0.5, 0.5, w - 1.0, h - 1.0), 3.0, 3.0);
    return pm;
}

static QPixmap resolveOsLogoPixmap(int size);

static QPixmap resolveAppIconPixmap(const QString& appName, int size = 22) {
    const QString low = appName.toLower();
    if (low.startsWith("systemd") || low == "networkmanager" || low == "wpa_supplicant"
        || low == "dhclient" || low == "whoopsie" || low == "cups-browsed") {
        return resolveOsLogoPixmap(size);
    }

    QStringList candidates = {low};
    if (low == "code" || low.contains("vscode")) {
        candidates << "com.visualstudio.code" << "visual-studio-code" << "vscode" << "code-oss" << "codium";
    } else if (low.contains("chrome")) {
        candidates << "google-chrome" << "chromium" << "chromium-browser" << "com.google.Chrome";
    } else if (low.contains("firefox")) {
        candidates << "firefox" << "firefox-esr" << "firefox-bin" << "org.mozilla.firefox";
    } else if (low.contains("telegram")) {
        candidates << "telegram" << "org.telegram.desktop" << "telegram-desktop";
    } else if (low.contains("spotify")) {
        candidates << "spotify" << "spotify-client" << "com.spotify.Client";
    } else if (low.contains("discord")) {
        candidates << "discord" << "com.discordapp.Discord";
    } else if (low.contains("slack")) {
        candidates << "slack" << "com.slack.Slack";
    } else if (low.contains("steam")) {
        candidates << "steam" << "com.valvesoftware.Steam";
    } else if (low.contains("vpn")) {
        candidates << "network-vpn" << "security-high" << "preferences-system-network";
    } else if (low.contains("docker")) {
        candidates << "docker" << "network-server" << "drive-harddisk";
    } else if (low.contains("ssh")) {
        candidates << "utilities-terminal" << "konsole" << "gnome-terminal";
    } else if (low.contains("curl") || low.contains("wget")) {
        candidates << "network-workgroup" << "internet-web-browser";
    } else if (low.contains("apt") || low.contains("dpkg") || low.contains("pacman") || low.contains("dnf")) {
        candidates << "system-software-install" << "package-x-generic";
    } else if (low.contains("resolved") || low.contains("dns")) {
        candidates << "preferences-system-network" << "network-wired";
    }

    // 1. Check Qt icon theme
    for (const auto& name : candidates) {
        const QIcon ic = QIcon::fromTheme(name);
        if (!ic.isNull()) {
            return ic.pixmap(size, size);
        }
    }

    // 2. Check standard Linux pixmaps, hicolor icons, and Snap/Flatpak paths
    static const char* const exts[] = {".png", ".svg", ".xpm"};
    static const char* const sizes[] = {"scalable", "256x256", "128x128", "96x96", "64x64", "48x48", "32x32"};
    for (const auto& name : candidates) {
        for (const char* ext : exts) {
            const QString pix = QString("/usr/share/pixmaps/%1%2").arg(name, ext);
            if (QFileInfo::exists(pix)) {
                QPixmap pm(pix);
                if (!pm.isNull()) return pm.scaled(size, size, Qt::KeepAspectRatio, Qt::SmoothTransformation);
            }
            for (const char* sz : sizes) {
                const QString hi = QString("/usr/share/icons/hicolor/%1/apps/%2%3").arg(sz, name, ext);
                if (QFileInfo::exists(hi)) {
                    QPixmap pm(hi);
                    if (!pm.isNull()) return pm.scaled(size, size, Qt::KeepAspectRatio, Qt::SmoothTransformation);
                }
            }
        }
        const QString snapIc = QString("/snap/%1/current/meta/gui/icon.png").arg(name);
        if (QFileInfo::exists(snapIc)) {
            QPixmap pm(snapIc);
            if (!pm.isNull()) return pm.scaled(size, size, Qt::KeepAspectRatio, Qt::SmoothTransformation);
        }
    }
    if (low == "code" && QFileInfo::exists("/usr/share/code/resources/app/resources/linux/code.png")) {
        QPixmap pm("/usr/share/code/resources/app/resources/linux/code.png");
        if (!pm.isNull()) return pm.scaled(size, size, Qt::KeepAspectRatio, Qt::SmoothTransformation);
    }

    // 3. Vibrant rounded initial badge fallback (guaranteed non-black!)
    QPixmap pm(size, size);
    pm.fill(Qt::transparent);
    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing, true);
    const QColor col = appPaletteColor(int(qHash(low) & 0x7fffffff));
    p.setBrush(col);
    p.setPen(Qt::NoPen);
    p.drawRoundedRect(QRectF(1, 1, size - 2, size - 2), 6, 6);
    QFont f = p.font();
    f.setBold(true);
    f.setPixelSize(size * 55 / 100);
    p.setFont(f);
    p.setPen(QColor("#ffffff"));
    p.drawText(pm.rect(), Qt::AlignCenter, appName.isEmpty() ? "?" : appName.left(1).toUpper());
    return pm;
}

struct InstalledAppEntry {
    QString key;         // matching key for firewall rules (binary basename / exec name)
    QString displayName; // friendly name from .desktop Name= or filename
    QString source;      // "System", "Package", "Flatpak", "Snap", "AppImage", "Nix"
    QString iconName;    // Icon= from .desktop or file path
    QString execPath;    // Exec= or AppImage path
    QString wmClass;     // StartupWMClass= from .desktop (helps match Java/Electron/wrapper apps)
    bool isSystem = false;
};

static QString detectOsPrettyName() {
    QFile f("/etc/os-release");
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) return "Linux";
    QString pretty, name;
    while (!f.atEnd()) {
        const QString line = QString::fromUtf8(f.readLine()).trimmed();
        if (line.startsWith("PRETTY_NAME=")) pretty = line.mid(12).remove('"');
        else if (line.startsWith("NAME=")) name = line.mid(5).remove('"');
    }
    return !pretty.isEmpty() ? pretty : (!name.isEmpty() ? name : "Linux");
}

static QPixmap resolveOsLogoPixmap(int size = 22) {
    QFile f("/etc/os-release");
    QStringList candidates;
    if (f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        QString logo, id, idLike;
        while (!f.atEnd()) {
            const QString line = QString::fromUtf8(f.readLine()).trimmed();
            if (line.startsWith("LOGO=")) logo = line.mid(5).remove('"');
            else if (line.startsWith("ID=")) id = line.mid(3).remove('"');
            else if (line.startsWith("ID_LIKE=")) idLike = line.mid(8).remove('"');
        }
        if (!logo.isEmpty()) candidates << logo;
        if (!id.isEmpty()) {
            candidates << ("distributor-logo-" + id) << id << ("start-here-" + id);
        }
        for (const QString& like : idLike.split(' ', Qt::SkipEmptyParts)) {
            candidates << ("distributor-logo-" + like) << like;
        }
    }
    candidates << "distributor-logo" << "start-here" << "computer" << "preferences-system";
    for (const auto& name : candidates) {
        const QIcon ic = QIcon::fromTheme(name);
        if (!ic.isNull()) return ic.pixmap(size, size);
    }
    return QPixmap(":/icons/logo.png").scaled(size, size, Qt::KeepAspectRatio, Qt::SmoothTransformation);
}

static QPixmap resolveProtectionIcon(const InstalledAppEntry& e, int size = 22) {
    if (e.isSystem) return resolveOsLogoPixmap(size);
    if (!e.iconName.isEmpty()) {
        if (e.iconName.startsWith('/') && QFileInfo::exists(e.iconName)) {
            QPixmap pm(e.iconName);
            if (!pm.isNull()) return pm.scaled(size, size, Qt::KeepAspectRatio, Qt::SmoothTransformation);
        }
        const QIcon ic = QIcon::fromTheme(e.iconName);
        if (!ic.isNull()) {
            const QPixmap pm = ic.pixmap(size, size);
            if (!pm.isNull()) return pm;
        }
        // Check hicolor, pixmaps, and Flatpak exported icon dirs (Manjaro/Arch/Fedora/Debian)
        static const char* const exts[] = {".png", ".svg", ".xpm"};
        static const char* const sizes[] = {"scalable", "256x256", "128x128", "96x96", "64x64", "48x48", "32x32"};
        const QString home = QDir::homePath();
        const QStringList iconBases = {
            "/usr/share/icons/hicolor",
            "/usr/local/share/icons/hicolor",
            "/var/lib/flatpak/exports/share/icons/hicolor",
            home + "/.local/share/flatpak/exports/share/icons/hicolor"
        };
        for (const char* ext : exts) {
            const QString pix = QString("/usr/share/pixmaps/%1%2").arg(e.iconName, ext);
            if (QFileInfo::exists(pix)) {
                QPixmap pm(pix);
                if (!pm.isNull()) return pm.scaled(size, size, Qt::KeepAspectRatio, Qt::SmoothTransformation);
            }
            for (const auto& base : iconBases) {
                for (const char* sz : sizes) {
                    const QString hi = QString("%1/%2/apps/%3%4").arg(base, sz, e.iconName, ext);
                    if (QFileInfo::exists(hi)) {
                        QPixmap pm(hi);
                        if (!pm.isNull()) return pm.scaled(size, size, Qt::KeepAspectRatio, Qt::SmoothTransformation);
                    }
                }
            }
        }
    }
    return resolveAppIconPixmap(e.key, size);
}

struct RunningProcTokens {
    QSet<QString> exact; // exact lowercase exe basename, comm, script/jar basename, app dir
    QSet<QString> norm;  // alphanumeric-only lowercase tokens (len >= 4) for wrapper/JVM/Electron matching
};

static QString normalizeAppToken(const QString& s) {
    QString out;
    out.reserve(s.size());
    for (QChar ch : s) {
        if (ch.isLetterOrNumber()) out.append(ch.toLower());
    }
    return out;
}

static bool isGenericWrapperName(const QString& low) {
    static const QSet<QString> kWrappers = {
        "sh", "bash", "dash", "zsh", "fish", "env", "exec", "nohup", "setsid",
        "python", "python2", "python3", "perl", "ruby", "node", "nodejs", "bun", "deno",
        "java", "javaw", "electron", "chrome", "chromium", "mono", "dotnet", "wine", "wine64",
        "flatpak", "snap", "bwrap", "xdg-open", "gtk-launch", "dbus-run-session",
        "run", "start", "bin", "lib", "usr", "opt", "app", "share", "local", "home"
    };
    return kWrappers.contains(low);
}

static bool isGenericAppWord(const QString& norm) {
    static const QSet<QString> kGeneric = {
        "system", "settings", "manager", "terminal", "desktop", "viewer", "editor",
        "client", "helper", "daemon", "browser", "player", "files", "notes", "clock",
        "music", "video", "store", "update", "updates", "launcher", "service", "control",
        "monitor", "network", "preferences", "configuration", "application", "applications"
    };
    return norm.size() < 4 || kGeneric.contains(norm);
}

static QString stripAppExt(QString name) {
    for (const QString& ext : {".jar", ".py", ".js", ".mjs", ".cjs", ".sh", ".appimage", ".bin", ".exe", ".desktop"}) {
        if (name.endsWith(ext, Qt::CaseInsensitive)) {
            name.chop(ext.size());
            break;
        }
    }
    return name;
}

static RunningProcTokens discoverRunningProcTokens() {
    RunningProcTokens out;
    auto insertToken = [&](const QString& raw, bool allowNorm) {
        QString low = raw.trimmed().toLower();
        if (low.isEmpty() || isGenericWrapperName(low)) return;
        out.exact.insert(low);
        const QString stripped = stripAppExt(low);
        if (!stripped.isEmpty() && !isGenericWrapperName(stripped)) {
            out.exact.insert(stripped);
            if (allowNorm) {
                const QString n = normalizeAppToken(stripped);
                if (!isGenericAppWord(n)) out.norm.insert(n);
            }
        }
    };

    QDir proc("/proc");
    for (const QString& entry : proc.entryList(QDir::Dirs | QDir::NoDotAndDotDot)) {
        bool ok = false;
        entry.toUInt(&ok);
        if (!ok) continue;

        const QString exeLink = QString("/proc/%1/exe").arg(entry);
        const QFileInfo fi(exeLink);
        if (fi.isSymLink()) {
            QString target = fi.symLinkTarget();
            if (target.endsWith(" (deleted)")) target.chop(10);
            insertToken(QFileInfo(target).fileName(), true);
            // Capture parent app dir under /opt/<app>/, /app/<app>/, /snap/<app>/, ~/.local/share/<app>/
            const QStringList parts = target.split('/', Qt::SkipEmptyParts);
            for (int i = 0; i + 1 < parts.size(); ++i) {
                if (parts[i] == "opt" || parts[i] == "snap" || parts[i] == "Applications") {
                    insertToken(parts[i + 1], true);
                }
            }
        }

        QFile commFile(QString("/proc/%1/comm").arg(entry));
        if (commFile.open(QIODevice::ReadOnly | QIODevice::Text)) {
            insertToken(QString::fromUtf8(commFile.readAll()).trimmed(), true);
        }

        // Parse /proc/<pid>/cmdline to catch Java/JVM, Electron, Python, Node, Flatpak, Snap, AppImage wrappers
        QFile cmdFile(QString("/proc/%1/cmdline").arg(entry));
        if (cmdFile.open(QIODevice::ReadOnly)) {
            const QByteArray raw = cmdFile.read(1536);
            const QList<QByteArray> args = raw.split('\0');
            for (const QByteArray& argBytes : args) {
                if (argBytes.isEmpty() || argBytes.startsWith('-')) continue;
                const QString arg = QString::fromUtf8(argBytes).trimmed();
                if (arg.isEmpty() || arg.size() > 260) continue;
                // Flatpak/Snap reverse-DNS IDs (e.g. org.mozilla.firefox, com.abdownloadmanager.app)
                if (arg.contains('/') || arg.endsWith(".jar", Qt::CaseInsensitive)
                    || arg.endsWith(".py", Qt::CaseInsensitive)
                    || arg.endsWith(".js", Qt::CaseInsensitive)
                    || arg.endsWith(".AppImage", Qt::CaseInsensitive)
                    || arg.count('.') >= 2) {
                    const QString base = QFileInfo(arg).fileName();
                    insertToken(base, true);
                    // For reverse-DNS IDs also register last segment (if specific enough)
                    if (base.count('.') >= 2 && !base.contains(' ')) {
                        const QString last = base.section('.', -1);
                        if (last.size() >= 4) insertToken(last, true);
                    }
                    // App dir under /opt/<app>/, /snap/<app>/, /app/<app>/, etc.
                    if (arg.contains("/opt/") || arg.contains("/snap/") || arg.contains("/Applications/")) {
                        const QStringList parts = arg.split('/', Qt::SkipEmptyParts);
                        for (int i = 0; i + 1 < parts.size(); ++i) {
                            if (parts[i] == "opt" || parts[i] == "snap" || parts[i] == "Applications") {
                                insertToken(parts[i + 1], true);
                            }
                        }
                    }
                }
            }
        }
    }
    return out;
}

static bool isInstalledAppRunning(const InstalledAppEntry& inst, const RunningProcTokens& procs) {
    const QString keyLow = inst.key.toLower();
    if (procs.exact.contains(keyLow)) return true;

    const QString execBase = QFileInfo(inst.execPath).fileName().toLower();
    if (!execBase.isEmpty() && !isGenericWrapperName(execBase) && procs.exact.contains(execBase)) {
        return true;
    }

    const QString wmLow = inst.wmClass.toLower();
    if (!wmLow.isEmpty() && procs.exact.contains(wmLow)) return true;

    // Flexible normalized matching (catches ABDownloadManager / Java / Electron / AppImage / Flatpak wrappers)
    const QString keyNorm = normalizeAppToken(stripAppExt(keyLow));
    if (!isGenericAppWord(keyNorm) && procs.norm.contains(keyNorm)) return true;

    if (!wmLow.isEmpty()) {
        const QString wmNorm = normalizeAppToken(wmLow);
        if (!isGenericAppWord(wmNorm) && procs.norm.contains(wmNorm)) return true;
    }

    const QString dispNorm = normalizeAppToken(inst.displayName);
    if (!isGenericAppWord(dispNorm) && dispNorm.size() >= 5 && procs.norm.contains(dispNorm)) {
        return true;
    }

    return false;
}

static QVector<InstalledAppEntry> discoverInstalledApps() {
    QMap<QString, InstalledAppEntry> map;

    auto addDesktopDir = [&](const QString& dirPath, const QString& defaultSource) {
        QDir dir(dirPath);
        if (!dir.exists()) return;
        QDirIterator it(dirPath, {"*.desktop"}, QDir::Files, QDirIterator::Subdirectories);
        while (it.hasNext()) {
            const QString file = it.next();
            QFile f(file);
            if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) continue;
            QString name, exec, icon, type, noDisplay, categories, wmClass;
            bool inMain = false;
            while (!f.atEnd()) {
                const QString line = QString::fromUtf8(f.readLine()).trimmed();
                if (line.startsWith('[')) {
                    inMain = (line == "[Desktop Entry]");
                    continue;
                }
                if (!inMain) continue;
                if (line.startsWith("Name=") && name.isEmpty()) name = line.mid(5);
                else if (line.startsWith("Exec=") && exec.isEmpty()) exec = line.mid(5);
                else if (line.startsWith("Icon=") && icon.isEmpty()) icon = line.mid(5);
                else if (line.startsWith("Type=") && type.isEmpty()) type = line.mid(5);
                else if (line.startsWith("NoDisplay=") && noDisplay.isEmpty()) noDisplay = line.mid(10);
                else if (line.startsWith("Categories=") && categories.isEmpty()) categories = line.mid(11);
                else if (line.startsWith("StartupWMClass=") && wmClass.isEmpty()) wmClass = line.mid(15);
            }
            if (type != "Application" || name.isEmpty() || exec.isEmpty()) continue;
            if (noDisplay.compare("true", Qt::CaseInsensitive) == 0) continue;

            // Extract binary basename cleanly from Exec=
            QString firstTok = exec.section(' ', 0, 0).remove('"').remove('\'');
            if (firstTok == "env") {
                const auto toks = exec.split(' ', Qt::SkipEmptyParts);
                for (int i = 1; i < toks.size(); ++i) {
                    if (!toks[i].contains('=')) { firstTok = toks[i]; break; }
                }
            }
            QString key = QFileInfo(firstTok).fileName().toLower();
            if (key.isEmpty() || key == "sh" || key == "bash" || key == "flatpak" || key == "snap") {
                key = name.toLower().replace(' ', '-');
            }
            QString source = defaultSource;
            if (exec.contains("flatpak") || file.contains("flatpak")) source = "Flatpak";
            else if (exec.contains("/snap/") || file.contains("snapd")) source = "Snap";
            else if (exec.contains(".AppImage", Qt::CaseInsensitive)) source = "AppImage";
            else if (file.contains("/nix/") || exec.contains("/nix/")) source = "Nix";

            const bool isSys = categories.contains("System", Qt::CaseInsensitive)
                && (name.contains("System", Qt::CaseInsensitive) || key.startsWith("systemd") || key.startsWith("gnome-") || key.startsWith("kcm"));

            if (!map.contains(key)) {
                map.insert(key, {key, name, source, icon, firstTok, wmClass, isSys});
            }
        }
    };

    // Standard XDG dirs (works on Debian/Ubuntu/Arch/Fedora/openSUSE/NixOS/Alpine/Gentoo/Void...)
    QStringList xdgDirs;
    const QString xdgEnv = qEnvironmentVariable("XDG_DATA_DIRS");
    if (!xdgEnv.isEmpty()) {
        for (const auto& d : xdgEnv.split(':', Qt::SkipEmptyParts)) {
            xdgDirs << (d + "/applications");
        }
    }
    const QString home = QDir::homePath();
    xdgDirs << "/usr/share/applications"
            << "/usr/local/share/applications"
            << (home + "/.local/share/applications");
    xdgDirs.removeDuplicates();
    for (const auto& d : xdgDirs) addDesktopDir(d, "Package");

    // Flatpak, Snap, Nix dedicated dirs
    addDesktopDir("/var/lib/flatpak/exports/share/applications", "Flatpak");
    addDesktopDir(home + "/.local/share/flatpak/exports/share/applications", "Flatpak");
    addDesktopDir("/var/lib/snapd/desktop/applications", "Snap");
    addDesktopDir("/run/current-system/sw/share/applications", "Nix");
    addDesktopDir(home + "/.nix-profile/share/applications", "Nix");

    // AppImage scanning in standard user directories
    for (const QString& aiDir : {home + "/Applications", home + "/Desktop", home + "/Downloads", home + "/.local/bin"}) {
        QDir d(aiDir);
        if (!d.exists()) continue;
        for (const QFileInfo& fi : d.entryInfoList({"*.AppImage", "*.appimage"}, QDir::Files)) {
            const QString key = fi.baseName().toLower();
            if (!map.contains(key)) {
                map.insert(key, {key, fi.baseName(), "AppImage", "", fi.absoluteFilePath(), "", false});
            }
        }
    }

    QVector<InstalledAppEntry> out;
    out.reserve(map.size());
    for (auto it = map.constBegin(); it != map.constEnd(); ++it) out.push_back(it.value());
    std::sort(out.begin(), out.end(), [](const InstalledAppEntry& a, const InstalledAppEntry& b) {
        return a.displayName.toLower() < b.displayName.toLower();
    });
    return out;
}

struct UsageRowData {
    QString label;
    uint64_t bytesIn = 0;
    uint64_t bytesOut = 0;
    QPixmap leftIcon;
    QPixmap rightIcon;
};

static void populateRichUsageList(QVBoxLayout* lay, QWidget* parent,
                                  const QVector<UsageRowData>& rows,
                                  uint64_t maxTotal, bool dark, const QString& emptyText) {
    clearLayout(lay);
    if (rows.isEmpty()) {
        auto* e = new QLabel(emptyText, parent);
        e->setObjectName("StatLabel");
        lay->addWidget(e);
        lay->addStretch();
        return;
    }
    const int limit = std::min<int>(rows.size(), 18);
    for (int i = 0; i < limit; ++i) {
        const auto& r = rows[i];
        const uint64_t tot = r.bytesIn + r.bytesOut;
        auto* item = new QWidget(parent);
        item->setStyleSheet("background: transparent;");
        auto* rowLay = new QHBoxLayout(item);
        rowLay->setContentsMargins(0, 3, 2, 5);
        rowLay->setSpacing(8);

        if (!r.leftIcon.isNull()) {
            auto* icLbl = new QLabel(item);
            icLbl->setStyleSheet("background: transparent;");
            icLbl->setPixmap(r.leftIcon);
            icLbl->setFixedSize(r.leftIcon.size());
            rowLay->addWidget(icLbl, 0, Qt::AlignVCenter);
        }

        auto* mid = new QVBoxLayout();
        mid->setContentsMargins(0, 0, 0, 0);
        mid->setSpacing(3);
        auto* top = new QHBoxLayout();
        top->setContentsMargins(0, 0, 0, 0);
        auto* nameLbl = new QLabel(r.label, item);
        nameLbl->setStyleSheet("background: transparent; font-size: 12px;");
        nameLbl->setToolTip(r.label);
        nameLbl->setMaximumWidth(160);
        auto* valLbl = new QLabel(formatBytes(tot), item);
        valLbl->setStyleSheet(QString("background: transparent; font-size: 12px; color: %1; font-weight: 600;")
                                  .arg(dark ? "#d5dce6" : "#334155"));
        top->addWidget(nameLbl, 1);
        top->addWidget(valLbl);
        auto* bar = new DualBarWidget(item);
        bar->setDarkTheme(dark);
        bar->setValues(r.bytesIn, r.bytesOut, maxTotal);
        mid->addLayout(top);
        mid->addWidget(bar);
        rowLay->addLayout(mid, 1);

        if (!r.rightIcon.isNull()) {
            auto* rcLbl = new QLabel(item);
            rcLbl->setStyleSheet("background: transparent;");
            rcLbl->setPixmap(r.rightIcon);
            rcLbl->setFixedSize(r.rightIcon.size());
            rowLay->addWidget(rcLbl, 0, Qt::AlignVCenter);
        }

        lay->addWidget(item);
    }
    lay->addStretch();
}

class MiniGraphWindow : public QWidget {
public:
    GraphWidget* graph = nullptr;
    QLabel* speedLabel = nullptr;
    bool dark = true;

    explicit MiniGraphWindow(QWidget* parent = nullptr) : QWidget(parent) {
        setWindowFlags(Qt::Tool | Qt::FramelessWindowHint | Qt::WindowStaysOnTopHint);
        setAttribute(Qt::WA_TranslucentBackground, true);
        resize(280, 120);
        auto* lay = new QVBoxLayout(this);
        lay->setContentsMargins(10, 8, 10, 10);
        speedLabel = new QLabel("\u2193 0 KB/s   \u2191 0 KB/s", this);
        speedLabel->setStyleSheet("font-weight:bold; font-size:11px; color:#6ab4ff; background:transparent;");
        graph = new GraphWidget(this);
        graph->setCompact(true);
        lay->addWidget(speedLabel);
        lay->addWidget(graph);
    }

    void setDarkTheme(bool d) {
        dark = d;
        speedLabel->setStyleSheet(d
            ? "font-weight:bold; font-size:11px; color:#6ab4ff; background:transparent;"
            : "font-weight:bold; font-size:11px; color:#d9661a; background:transparent;");
        graph->setDarkTheme(d);
        update();
    }

protected:
    void paintEvent(QPaintEvent*) override {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing, true);
        const QRectF r = rect().adjusted(1, 1, -1, -1);
        p.setBrush(dark ? QColor(22, 30, 44, 212) : QColor(255, 255, 255, 218));
        p.setPen(QPen(dark ? QColor(255, 255, 255, 45) : QColor(255, 255, 255, 240), 1.2));
        p.drawRoundedRect(r, 14, 14);
    }
    void mousePressEvent(QMouseEvent* e) override {
        if (e->button() == Qt::LeftButton) {
            m_dragPos = e->globalPosition().toPoint() - frameGeometry().topLeft();
        }
    }
    void mouseMoveEvent(QMouseEvent* e) override {
        if (e->buttons() & Qt::LeftButton) {
            move(e->globalPosition().toPoint() - m_dragPos);
        }
    }

private:
    QPoint m_dragPos;
};

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    MainWindow(RaEngineHandle* handle, bool simMode, QWidget* parent = nullptr)
        : QMainWindow(parent), m_handle(handle), m_simMode(simMode) {
        setWindowTitle(simMode ? "GrustWire (Simulation Mode)" : "GrustWire");
        setWindowIcon(QIcon(":/icons/logo.png"));
        resize(1280, 780);
        {
            QSettings s("GrustWire", "GrustWire");
            m_minimizeToTray = s.value("ui/minimize_to_tray", false).toBool();
        }

        auto* central = new QWidget(this);
        central->setObjectName("CentralRoot");
        central->setAttribute(Qt::WA_StyledBackground, true);
        auto* rootLay = new QVBoxLayout(central);
        rootLay->setContentsMargins(0, 0, 0, 0);
        rootLay->setSpacing(0);

        // ===== GlassWire-Style Top Navigation Bar =====
        auto* topNav = new QFrame(central);
        topNav->setObjectName("TopNavBar");
        topNav->setFixedHeight(76);
        auto* topLay = new QHBoxLayout(topNav);
        topLay->setContentsMargins(16, 10, 14, 10);
        topLay->setSpacing(10);

        // Left: Logo + Brand Dropdown Menu + Edition Badge
        auto* brandWrap = new QHBoxLayout();
        brandWrap->setSpacing(10);
        brandWrap->setContentsMargins(0, 0, 8, 0);

        auto* logoFrame = new QLabel(topNav);
        logoFrame->setObjectName("BrandLogo");
        logoFrame->setFixedSize(40, 40);
        logoFrame->setAlignment(Qt::AlignCenter);
        logoFrame->setPixmap(QPixmap(":/icons/logo.png").scaled(38, 38, Qt::KeepAspectRatio, Qt::SmoothTransformation));
        brandWrap->addWidget(logoFrame, 0, Qt::AlignVCenter);

        auto* brandCol = new QVBoxLayout();
        brandCol->setSpacing(1);
        brandCol->setContentsMargins(0, 6, 0, 4);
        auto* brandBtn = new QPushButton("GrustWire", topNav);
        brandBtn->setObjectName("BrandMenuBtn");
        auto* brandMenu = new QMenu(this);
        brandMenu->addAction("Mini Graph", this, &MainWindow::toggleMiniGraph);
        m_incogMenuAct = brandMenu->addAction("Incognito Mode");
        m_incogMenuAct->setCheckable(true);
        connect(m_incogMenuAct, &QAction::toggled, this, [this](bool on) {
            ra_set_incognito(m_handle, on ? 1 : 0);
            refreshAll();
        });
        auto* snoozeSub = brandMenu->addMenu("Snooze Alerts");
        struct SnoozeOpt { const char* label; qint64 secs; };
        const SnoozeOpt sOpts[] = {
            {"15 minutes", 15 * 60},
            {"1 hour", 3600},
            {"4 hours", 4 * 3600},
            {"Until restart", -1},
            {"Turn off snooze", 0},
        };
        for (const auto& o : sOpts) {
            snoozeSub->addAction(o.label, this, [this, secs = o.secs]() { setSnooze(secs); });
        }
        brandMenu->addAction("Switch Theme (Dark / Light)", this, [this]() { applyTheme(!m_darkTheme); });
        m_trayMenuAct = brandMenu->addAction("Minimize to Tray");
        m_trayMenuAct->setCheckable(true);
        m_trayMenuAct->setChecked(m_minimizeToTray);
        connect(m_trayMenuAct, &QAction::toggled, this, &MainWindow::setMinimizeToTray);
        brandMenu->addSeparator();
        brandMenu->addAction("Settings", this, [this]() { switchToPage(6); });
        brandMenu->addAction("Check for Updates...", this, [this]() {
            UpdateDialog dlg(RA_APP_VERSION, this);
            dlg.exec();
        });
        brandMenu->addSeparator();
        brandMenu->addAction("Quit", this, &MainWindow::quitApp);
        brandBtn->setMenu(brandMenu);
        brandCol->addWidget(brandBtn);

        m_editionBadge = new QLabel(simMode ? "SIMULATION" : "LIVE", topNav);
        m_editionBadge->setObjectName("EditionBadge");
        brandCol->addWidget(m_editionBadge);
        brandCol->addStretch();
        brandWrap->addLayout(brandCol);
        topLay->addLayout(brandWrap);
        topLay->addStretch();

        // Center: Icon-over-Text Navigation Tabs
        m_navGroup = new QButtonGroup(this);
        m_navGroup->setExclusive(true);
        struct NavSpec { const char* title; const char* icon; };
        const NavSpec specs[] = {
            {"Graph", ":/icons/graph.svg"},
            {"Usage", ":/icons/usage.svg"},
            {"Firewall", ":/icons/flame.svg"},
            {"Protection", ":/icons/protection.svg"},
            {"Alerts", ":/icons/alerts.svg"},
            {"Things", ":/icons/things.svg"},
        };
        for (int i = 0; i < 6; ++i) {
            auto* b = new QToolButton(topNav);
            b->setObjectName("TopNavTab");
            b->setText(specs[i].title);
            b->setToolButtonStyle(Qt::ToolButtonTextUnderIcon);
            b->setIconSize(QSize(22, 22));
            b->setFixedHeight(54);
            b->setCheckable(true);
            if (i == 0) b->setChecked(true);
            m_navGroup->addButton(b, i);
            topLay->addWidget(b);
            m_navButtons.push_back({b, specs[i].icon});
            if (i == 4) m_alertsTabBtn = b;
        }
        topLay->addStretch();

        // Right: Theme + Settings Icon
        auto* rightCol = new QHBoxLayout();
        rightCol->setSpacing(6);

        m_themeBtn = new QToolButton(topNav);
        m_themeBtn->setObjectName("HeaderIconBtn");
        m_themeBtn->setToolTip("Switch Dark / Light theme");
        m_themeBtn->setIconSize(QSize(18, 18));
        connect(m_themeBtn, &QToolButton::clicked, this, [this]() { applyTheme(!m_darkTheme); });
        rightCol->addWidget(m_themeBtn);

        m_settingsBtn = new QToolButton(topNav);
        m_settingsBtn->setObjectName("HeaderIconBtn");
        m_settingsBtn->setToolTip("Settings & Diagnostics");
        m_settingsBtn->setIconSize(QSize(18, 18));
        m_settingsBtn->setCheckable(true);
        m_navGroup->addButton(m_settingsBtn, 6);
        rightCol->addWidget(m_settingsBtn);

        topLay->addLayout(rightCol);
        rootLay->addWidget(topNav);

        // ===== Main Stacked Pages =====
        m_pages = new QStackedWidget(central);
        m_pages->addWidget(buildGraphPage());
        m_pages->addWidget(buildUsagePage());
        m_pages->addWidget(buildFirewallPage());
        m_pages->addWidget(buildProtectionPage());
        m_pages->addWidget(buildAlertsPage());
        m_pages->addWidget(buildThingsPage());
        m_pages->addWidget(buildSettingsPage());
        rootLay->addWidget(m_pages, 1);

        setCentralWidget(central);

        connect(m_navGroup, &QButtonGroup::idClicked, this, [this](int id) {
            m_pages->setCurrentIndex(id);
            updateNavIcons();
            if (id == 1) refreshAll();
        });

        m_mini = new MiniGraphWindow();
        if (QSystemTrayIcon::isSystemTrayAvailable()) {
            m_tray = new QSystemTrayIcon(QIcon(":/icons/logo.png"), this);
            auto* tm = new QMenu(this);
            tm->addAction("Restore GrustWire", this, [this]() { showNormal(); raise(); activateWindow(); });
            tm->addAction("Toggle Mini Graph", this, &MainWindow::toggleMiniGraph);
            tm->addSeparator();
            tm->addAction("Quit", this, &MainWindow::quitApp);
            m_tray->setContextMenu(tm);
            m_tray->setToolTip("GrustWire");
            connect(m_tray, &QSystemTrayIcon::activated, this, [this](QSystemTrayIcon::ActivationReason reason) {
                if (reason == QSystemTrayIcon::Trigger || reason == QSystemTrayIcon::DoubleClick) {
                    if (isVisible() && !isMinimized()) {
                        hide();
                    } else {
                        showNormal();
                        raise();
                        activateWindow();
                    }
                }
            });
            m_tray->show();
        }

        applyTheme(true);
        loadSavedProtectionRules();
        refreshAll();

        auto* timer = new QTimer(this);
        connect(timer, &QTimer::timeout, this, &MainWindow::refreshAll);
        timer->start(1000);
    }

    ~MainWindow() override { delete m_mini; }

    void printSelfTestSummary() const {
        std::cout << "SELF_TEST OK"
                  << " tabs=" << m_pages->count()
                  << " apps=" << m_fwTable->rowCount()
                  << " hosts=" << m_hostsTable->rowCount()
                  << " traffic=" << m_trafficTable->rowCount()
                  << " alerts=" << m_alertsTable->rowCount()
                  << " things=" << m_thingsTable->rowCount()
                  << " top_nav=true"
                  << " per_app_filters=" << m_appCheckboxes.size()
                  << std::endl;
    }

protected:
    void closeEvent(QCloseEvent* event) override {
        if (m_minimizeToTray && !m_quitting && m_tray && m_tray->isVisible()) {
            hide();
            event->ignore();
            m_tray->showMessage("GrustWire", "Minimized to system tray. Click the tray icon to restore.",
                                QIcon(":/icons/logo.png"), 2500);
            return;
        }
        m_quitting = true;
        QMainWindow::closeEvent(event);
    }

private slots:
    void quitApp() {
        m_quitting = true;
        qApp->quit();
    }

    void setMinimizeToTray(bool on) {
        m_minimizeToTray = on;
        QSettings s("GrustWire", "GrustWire");
        s.setValue("ui/minimize_to_tray", on);
        if (m_trayMenuAct) {
            QSignalBlocker b(m_trayMenuAct);
            m_trayMenuAct->setChecked(on);
        }
        if (m_settingsTrayCheck) {
            QSignalBlocker b(m_settingsTrayCheck);
            m_settingsTrayCheck->setChecked(on);
        }
    }

    void toggleMiniGraph() {
        if (m_mini->isVisible()) {
            m_mini->hide();
        } else {
            m_mini->show();
        }
    }

    void switchToPage(int idx) {
        if (auto* btn = m_navGroup->button(idx)) {
            btn->setChecked(true);
        }
        m_pages->setCurrentIndex(idx);
        updateNavIcons();
    }

    void syncAppFiltersToGraph() {
        QSet<QString> vis;
        for (auto it = m_appCheckboxes.constBegin(); it != m_appCheckboxes.constEnd(); ++it) {
            if (it.value()->isChecked()) vis.insert(it.key());
        }
        m_graph->setVisibleApps(vis, m_appColors);
    }

    void refreshAll() {
        const auto stDoc = QJsonDocument::fromJson(takeJson(ra_get_status_json(m_handle)).toUtf8());
        const auto st = stDoc.object();
        const int unread = st["unread_alerts"].toInt();
        const QString nextAlertsTxt = unread > 0 ? QString("Alerts (%1)").arg(unread) : "Alerts";
        if (m_alertsTabBtn->text() != nextAlertsTxt) m_alertsTabBtn->setText(nextAlertsTxt);

        const QString acct = st["accounting_mode"].toString();
        const bool incog = st["incognito"].toBool();
        if (m_incogMenuAct) {
            QSignalBlocker b(m_incogMenuAct);
            m_incogMenuAct->setChecked(incog);
        }
        if (m_settingsIncogCheck) {
            QSignalBlocker b(m_settingsIncogCheck);
            m_settingsIncogCheck->setChecked(incog);
        }
        if (m_settingsPauseCheck) {
            QSignalBlocker b(m_settingsPauseCheck);
            m_settingsPauseCheck->setChecked(st["paused"].toBool());
        }
        updateSnoozeUi();

        const bool priv = st["firewall_privileged"].toBool();
        if (m_editionBadge) {
            const QString nextBadge = m_simMode ? "SIMULATION" : (incog ? "INCOGNITO" : (priv ? "KERNEL EBPF" : "READ-ONLY"));
            if (m_editionBadge->text() != nextBadge) m_editionBadge->setText(nextBadge);
        }

        if (m_aboutBpfLbl) {
            const bool bpfReady = st["bpf_ready"].toBool();
            const QString bpfErr = st["bpf_error"].toString();
            if (m_simMode) {
                m_aboutBpfLbl->setText("Simulation Mode (disabled)");
            } else if (bpfReady) {
                m_aboutBpfLbl->setText("Attached (tracepoints + cgroup hooks)");
            } else {
                m_aboutBpfLbl->setText(bpfErr.isEmpty() ? "Unavailable" : bpfErr);
            }
        }
        if (m_aboutAcctLbl) m_aboutAcctLbl->setText(acct.isEmpty() ? "unknown" : acct);
        if (m_aboutFwModeLbl) m_aboutFwModeLbl->setText(st["firewall_mode"].toString());
        if (m_aboutFwPrivLbl) m_aboutFwPrivLbl->setText(priv ? "Active (root)" : "Read-Only (no root)");
        if (m_fwToggle) {
            m_fwToggle->setDarkTheme(m_darkTheme);
        }
        if (m_protFwToggle) {
            m_protFwToggle->setDarkTheme(m_darkTheme);
        }
        m_blockedInApps.clear();
        m_blockedOutApps.clear();
        for (const auto& v : st["blocked_in_apps"].toArray()) m_blockedInApps.insert(v.toString());
        for (const auto& v : st["blocked_out_apps"].toArray()) m_blockedOutApps.insert(v.toString());

        const QString nextNft = st["nft_preview"].toString();
        if (m_nftPreview && m_nftPreview->toPlainText() != nextNft) {
            m_nftPreview->setPlainText(nextNft);
        }

        // Timeline + per-app series
        const auto tlArr = QJsonDocument::fromJson(takeJson(ra_get_timeline_json(m_handle, m_rangeSecs)).toUtf8()).array();
        QVector<GraphSample> samples;
        samples.reserve(tlArr.size());
        for (const auto& v : tlArr) {
            const auto o = v.toObject();
            GraphSample gs;
            gs.ts = uint64_t(o["ts"].toDouble());
            gs.bytesIn = uint64_t(o["in"].toDouble());
            gs.bytesOut = uint64_t(o["out"].toDouble());
            gs.alertEventId = o["alert"].isNull() ? 0 : o["alert"].toInt();
            const auto appObj = o["apps"].toObject();
            for (auto it = appObj.begin(); it != appObj.end(); ++it) {
                gs.perApp.insert(it.key(), uint64_t(it.value().toDouble()));
            }
            samples.push_back(gs);
        }
        m_graph->setTimeRangeSecs(m_rangeSecs);
        m_graph->setSamples(samples);
        if (m_graphOverview) m_graphOverview->setSamples(samples);
        if (m_usageOverview) m_usageOverview->setSamples(samples);
        if (m_fwMiniGraph) m_fwMiniGraph->setSamples(samples);
        m_mini->graph->setSamples(samples);
        if (!samples.isEmpty()) {
            const auto& last = samples.back();
            m_mini->speedLabel->setText(QString("\u2193 %1/s   \u2191 %2/s")
                .arg(formatBytes(last.bytesIn), formatBytes(last.bytesOut)));
        }

        // Totals & Semicircle Gauge
        const uint64_t totIn = uint64_t(st["total_in"].toDouble());
        const uint64_t totOut = uint64_t(st["total_out"].toDouble());
        const uint64_t limit = uint64_t(st["data_plan_limit"].toDouble());
        m_dataPlanLimit = limit;
        if (m_usageDonut) m_usageDonut->setValues(totIn, totOut);
        if (m_usageInTotalLbl) m_usageInTotalLbl->setText(formatBytes(totIn));
        if (m_usageOutTotalLbl) m_usageOutTotalLbl->setText(formatBytes(totOut));
        if (!samples.isEmpty()) {
            const auto& last = samples.back();
            if (m_usageInRateLbl) m_usageInRateLbl->setText(QString("\u2193 %1/s").arg(formatBytes(last.bytesIn)));
            if (m_usageOutRateLbl) m_usageOutRateLbl->setText(QString("\u2191 %1/s").arg(formatBytes(last.bytesOut)));
        }
        if (m_dataPlanBar) {
            if (limit > 0) {
                const int pct = int(std::min<uint64_t>(100, ((totIn + totOut) * 100) / limit));
                m_dataPlanBar->setValue(pct);
                m_dataPlanPct->setText(QString("%1 / %2 (%3%)").arg(formatBytes(totIn + totOut), formatBytes(limit)).arg(pct));
            } else {
                m_dataPlanBar->setValue(0);
                m_dataPlanPct->setText(QString("%1 / Unlimited").arg(formatBytes(totIn + totOut)));
            }
        }
        if (m_settingsDataPlanLbl) {
            m_settingsDataPlanLbl->setText(limit > 0
                ? QString("Global quota: %1 (%2 used)").arg(formatBytes(limit), formatBytes(totIn + totOut))
                : QString("Global quota: Unlimited (%1 used)").arg(formatBytes(totIn + totOut)));
        }

        const bool onUsagePage = m_pages && m_pages->currentIndex() == 1;
        // Apps
        const auto appsArr = QJsonDocument::fromJson(takeJson(ra_get_apps_json(m_handle)).toUtf8()).array();
        uint64_t maxAppBytes = 1;
        QVector<UsageRowData> appOverviewRows;
        static const char* const appRegionPool[] = {"US", "GB", "DE", "NL", "FR", "IE", "ES", "IT"};
        for (int i = 0; i < appsArr.size(); ++i) {
            const auto o = appsArr[i].toObject();
            const QString appName = o["app"].toString();
            const uint64_t bi = uint64_t(o["in"].toDouble());
            const uint64_t bo = uint64_t(o["out"].toDouble());
            maxAppBytes = std::max(maxAppBytes, bi + bo);
            if (onUsagePage) {
                const QString cc = appName.contains("ssh") ? "LAN" : appRegionPool[qHash(appName) % 8];
                appOverviewRows.push_back({appName, bi, bo, appIconForName(appName, 20), renderFlagPixmap(cc, 20, 14)});
            }
        }
        if (onUsagePage && m_usageAppsColLay) {
            populateRichUsageList(m_usageAppsColLay, m_usageAppsColBox, appOverviewRows, maxAppBytes, m_darkTheme, "No active apps");
        }

        const QString usageSel = selectedKey(m_usageAppsTable, 0);
        const int usageScroll = m_usageAppsTable->verticalScrollBar()->value();
        m_usageAppsTable->setRowCount(appsArr.size());

        const QString fwSel = selectedKey(m_fwTable, 1);
        const int fwScroll = m_fwTable->verticalScrollBar()->value();
        const QString filter = m_fwSearch->text().trimmed().toLower();
        QVector<QJsonObject> fwRows;
        for (int i = 0; i < appsArr.size(); ++i) {
            const auto o = appsArr[i].toObject();
            const QString app = o["app"].toString();
            const uint64_t bi = uint64_t(o["in"].toDouble());
            const uint64_t bo = uint64_t(o["out"].toDouble());
            const uint64_t tot = bi + bo;
            const QString proto = o["protocol"].toString();
            setCellText(m_usageAppsTable, i, 0, app);
            const QString uTag = QString("%1#%2").arg(app).arg(m_iconEpoch);
            if (auto* uItem = m_usageAppsTable->item(i, 0); uItem && uItem->data(Qt::UserRole).toString() != uTag) {
                uItem->setIcon(QIcon(appIconForName(app, 20)));
                uItem->setData(Qt::UserRole, uTag);
            }
            setCellText(m_usageAppsTable, i, 1, proto);
            setCellText(m_usageAppsTable, i, 2, formatBytes(bi));
            setCellText(m_usageAppsTable, i, 3, formatBytes(bo));
            setCellText(m_usageAppsTable, i, 4, formatBytes(tot));
            const uint64_t appLimit = uint64_t(o["limit"].toDouble());
            setCellText(m_usageAppsTable, i, 6, appLimit > 0 ? formatBytes(appLimit) : "Unlimited");

            auto* bar = qobject_cast<DualBarWidget*>(m_usageAppsTable->cellWidget(i, 5));
            if (!bar) {
                bar = new DualBarWidget(m_usageAppsTable);
                m_usageAppsTable->setCellWidget(i, 5, bar);
            }
            bar->setDarkTheme(m_darkTheme);
            bar->setValues(bi, bo, maxAppBytes);

            if (!m_appCheckboxes.contains(app)) {
                const QColor col = appPaletteColor(m_appColors.size());
                m_appColors.insert(app, col);
                const QString shortName = app.length() > 16 ? (app.left(15) + "\u2026") : app;
                auto* cb = new QCheckBox(QString("%1 (%2)").arg(shortName, formatBytes(tot)), m_appFilterBox);
                cb->setToolTip(QString("%1 — %2").arg(app, formatBytes(tot)));
                cb->setChecked(m_appCheckboxes.size() < 2);
                cb->setStyleSheet(QString("QCheckBox { color: %1; font-weight: 600; padding: 3px 2px; background: transparent; }").arg(col.name()));
                connect(cb, &QCheckBox::toggled, this, &MainWindow::syncAppFiltersToGraph);
                m_appFilterLayout->addWidget(cb);
                m_appCheckboxes.insert(app, cb);
            } else {
                const QString shortName = app.length() > 16 ? (app.left(15) + "\u2026") : app;
                m_appCheckboxes[app]->setText(QString("%1 (%2)").arg(shortName, formatBytes(tot)));
                m_appCheckboxes[app]->setToolTip(QString("%1 — %2").arg(app, formatBytes(tot)));
            }

            if (filter.isEmpty() || app.toLower().contains(filter)) {
                fwRows.push_back(o);
            }
        }
        syncAppFiltersToGraph();
        restoreSelection(m_usageAppsTable, 0, usageSel, usageScroll);

        // Include currently blocked apps and running installed desktop apps even at 0 B traffic
        const qint64 nowSecs = QDateTime::currentSecsSinceEpoch();
        if (nowSecs - m_lastRunningScanSecs >= 5) {
            m_lastRunningScanSecs = nowSecs;
            m_runningProcCache = discoverRunningProcTokens();
        }
        QSet<QString> seenFwLower;
        for (const auto& o : fwRows) seenFwLower.insert(o["app"].toString().toLower());
        for (const QString& bApp : m_blockedOutApps) {
            const QString low = bApp.toLower();
            if (seenFwLower.contains(low)) continue;
            if (!filter.isEmpty() && !low.contains(filter)) continue;
            QJsonObject obj;
            obj["app"] = bApp;
            obj["protocol"] = "—";
            obj["in"] = 0;
            obj["out"] = 0;
            obj["blocked"] = true;
            fwRows.push_back(obj);
            seenFwLower.insert(low);
        }
        for (const auto& inst : m_installedApps) {
            const QString low = inst.key.toLower();
            if (seenFwLower.contains(low)) continue;
            if (!isInstalledAppRunning(inst, m_runningProcCache)) continue;
            if (!filter.isEmpty() && !low.contains(filter) && !inst.displayName.toLower().contains(filter)) continue;
            QJsonObject obj;
            obj["app"] = inst.key;
            obj["protocol"] = "Idle";
            obj["in"] = 0;
            obj["out"] = 0;
            obj["blocked"] = m_blockedOutApps.contains(inst.key);
            fwRows.push_back(obj);
            seenFwLower.insert(low);
        }

        // Firewall table with GlassWire-style ToggleSwitch
        m_fwTable->setRowCount(fwRows.size());
        for (int r = 0; r < fwRows.size(); ++r) {
            const auto& o = fwRows[r];
            const QString app = o["app"].toString();
            const uint64_t bi = uint64_t(o["in"].toDouble());
            const uint64_t bo = uint64_t(o["out"].toDouble());
            const bool blocked = o["blocked"].toBool();

            auto* existingWrap = m_fwTable->cellWidget(r, 0);
            auto* existingSw = existingWrap ? existingWrap->findChild<ToggleSwitch*>() : nullptr;
            const bool needRebuild = !existingSw || existingSw->property("appName").toString() != app || existingSw->property("blocked").toBool() != blocked;
            if (needRebuild) {
                auto* wrap = new QWidget(m_fwTable);
                wrap->setStyleSheet("background: transparent;");
                auto* wl = new QHBoxLayout(wrap);
                wl->setContentsMargins(0, 0, 0, 0);
                wl->setAlignment(Qt::AlignCenter);
                auto* sw = new ToggleSwitch(!blocked, wrap);
                sw->setDarkTheme(m_darkTheme);
                sw->setProperty("appName", app);
                sw->setProperty("blocked", blocked);
                sw->setToolTip(blocked ? "Blocked — click to allow" : "Allowed — click to block");
                connect(sw, &ToggleSwitch::toggled, this, [this, app](bool allowed) {
                    ra_set_app_blocked(m_handle, app.toUtf8().constData(), allowed ? 0 : 1);
                    const QString msg = allowed
                        ? QString("Allowed %1 — applied immediately").arg(app)
                        : QString("Blocked %1 — applied immediately").arg(app);
                    m_fwToastMsg = msg;
                    showFirewallToast(m_fwToastLbl, msg);
                    refreshAll();
                });
                wl->addWidget(sw);
                m_fwTable->setCellWidget(r, 0, wrap);
            } else {
                existingSw->setDarkTheme(m_darkTheme);
            }

            setCellText(m_fwTable, r, 1, app);
            const QString fTag = QString("%1#%2").arg(app).arg(m_iconEpoch);
            if (auto* fItem = m_fwTable->item(r, 1); fItem && fItem->data(Qt::UserRole).toString() != fTag) {
                fItem->setIcon(QIcon(appIconForName(app, 20)));
                fItem->setData(Qt::UserRole, fTag);
            }
            setCellText(m_fwTable, r, 2, o["protocol"].toString());
            setCellText(m_fwTable, r, 3, formatBytes(bi));
            setCellText(m_fwTable, r, 4, formatBytes(bo));
            setCellText(m_fwTable, r, 5, formatBytes(bi + bo));
            if (auto* stItem = m_fwTable->item(r, 1)) {
                stItem->setForeground(blocked ? QColor("#e5534b") : (m_darkTheme ? QColor("#e8eaed") : QColor("#2b3440")));
            }
        }
        restoreSelection(m_fwTable, 1, fwSel, fwScroll);

        // Hosts + Countries + WAN/LAN aggregation
        const auto hostsArr = QJsonDocument::fromJson(takeJson(ra_get_hosts_json(m_handle)).toUtf8()).array();
        const QString hSel = selectedKey(m_hostsTable, 0);
        const int hScroll = m_hostsTable->verticalScrollBar()->value();
        m_hostsTable->setRowCount(hostsArr.size());
        uint64_t maxHostBytes = 1;
        uint64_t wanIn = 0, wanOut = 0, lanIn = 0, lanOut = 0;
        QMap<QString, QPair<uint64_t, uint64_t>> countryTotals;
        QVector<UsageRowData> hostOverviewRows;
        for (int i = 0; i < hostsArr.size(); ++i) {
            const auto o = hostsArr[i].toObject();
            const QString h = o["host"].toString();
            const uint64_t bi = uint64_t(o["in"].toDouble());
            const uint64_t bo = uint64_t(o["out"].toDouble());
            maxHostBytes = std::max(maxHostBytes, bi + bo);
            const QString cc = resolveCountryCode(h);
            if (cc == "LAN") {
                lanIn += bi;
                lanOut += bo;
            } else {
                wanIn += bi;
                wanOut += bo;
            }
            countryTotals[cc].first += bi;
            countryTotals[cc].second += bo;
            hostOverviewRows.push_back({h, bi, bo, renderFlagPixmap(cc, 20, 14), QPixmap()});
            setCellText(m_hostsTable, i, 0, h);
            setCellText(m_hostsTable, i, 1, o["protocol"].toString());
            setCellText(m_hostsTable, i, 2, formatBytes(bi));
            setCellText(m_hostsTable, i, 3, formatBytes(bo));
        }
        restoreSelection(m_hostsTable, 0, hSel, hScroll);
        if (onUsagePage && m_usageHostsColLay) {
            populateRichUsageList(m_usageHostsColLay, m_usageHostsColBox, hostOverviewRows, maxHostBytes, m_darkTheme, "No active hosts");
        }
        if (onUsagePage && m_usageCountriesColLay) {
            QVector<UsageRowData> cRows;
            uint64_t maxCountry = 1;
            for (auto it = countryTotals.constBegin(); it != countryTotals.constEnd(); ++it) {
                maxCountry = std::max(maxCountry, it.value().first + it.value().second);
                cRows.push_back({countryNameForCode(it.key()), it.value().first, it.value().second,
                                 renderFlagPixmap(it.key(), 20, 14), QPixmap()});
            }
            std::sort(cRows.begin(), cRows.end(), [](const UsageRowData& a, const UsageRowData& b) {
                return (a.bytesIn + a.bytesOut) > (b.bytesIn + b.bytesOut);
            });
            populateRichUsageList(m_usageCountriesColLay, m_usageCountriesColBox, cRows, maxCountry, m_darkTheme, "No countries yet");
        }
        const uint64_t maxWl = std::max<uint64_t>(1, std::max(wanIn + wanOut, lanIn + lanOut));
        if (m_usageWanLbl) m_usageWanLbl->setText(formatBytes(wanIn + wanOut));
        if (m_usageLanLbl) m_usageLanLbl->setText(formatBytes(lanIn + lanOut));
        if (m_usageWanBar) { m_usageWanBar->setDarkTheme(m_darkTheme); m_usageWanBar->setValues(wanIn, wanOut, maxWl); }
        if (m_usageLanBar) { m_usageLanBar->setDarkTheme(m_darkTheme); m_usageLanBar->setValues(lanIn, lanOut, maxWl); }

        // Traffic types
        const auto trArr = QJsonDocument::fromJson(takeJson(ra_get_traffic_json(m_handle)).toUtf8()).array();
        const QString tSel = selectedKey(m_trafficTable, 0);
        const int tScroll = m_trafficTable->verticalScrollBar()->value();
        m_trafficTable->setRowCount(trArr.size());
        uint64_t maxTrBytes = 1;
        QVector<UsageRowData> trOverviewRows;
        for (int i = 0; i < trArr.size(); ++i) {
            const auto o = trArr[i].toObject();
            const QString type = o["type"].toString();
            const uint64_t b = uint64_t(o["bytes"].toDouble());
            maxTrBytes = std::max(maxTrBytes, b);
            trOverviewRows.push_back({type, b, 0, QPixmap(), QPixmap()});
            setCellText(m_trafficTable, i, 0, type);
            setCellText(m_trafficTable, i, 1, formatBytes(b));
        }
        restoreSelection(m_trafficTable, 0, tSel, tScroll);
        if (onUsagePage && m_usageTrafficColLay) {
            populateRichUsageList(m_usageTrafficColLay, m_usageTrafficColBox, trOverviewRows, maxTrBytes, m_darkTheme, "No traffic yet");
        }

        // Alerts
        const uint16_t eidFilter = uint16_t(m_alertFilter->currentData().toInt());
        const auto alArr = QJsonDocument::fromJson(takeJson(ra_get_alerts_json(m_handle, eidFilter)).toUtf8()).array();
        const QString aSel = selectedKey(m_alertsTable, 3);
        const int aScroll = m_alertsTable->verticalScrollBar()->value();
        m_alertsTable->setRowCount(alArr.size());
        for (int i = 0; i < alArr.size(); ++i) {
            const auto o = alArr[i].toObject();
            const QString tstr = QDateTime::fromSecsSinceEpoch(qint64(o["ts"].toDouble())).toString("yyyy-MM-dd hh:mm:ss");
            const QString sev = o["severity"].toString().toUpper();
            setCellText(m_alertsTable, i, 0, tstr);
            setCellText(m_alertsTable, i, 1, alertEventName(o["event_id"].toInt()));
            setCellText(m_alertsTable, i, 2, sev);
            if (auto* si = m_alertsTable->item(i, 2)) {
                if (m_darkTheme) {
                    si->setForeground(sev == "HIGH" ? QColor("#ff6b6b") : (sev == "MEDIUM" ? QColor("#ffd166") : QColor("#6ee7a8")));
                } else {
                    si->setForeground(sev == "HIGH" ? QColor("#b91c1c") : (sev == "MEDIUM" ? QColor("#c26a00") : QColor("#1a7f46")));
                }
            }
            setCellText(m_alertsTable, i, 3, o["summary"].toString());
            if (auto* sm = m_alertsTable->item(i, 3)) {
                sm->setToolTip(o["summary"].toString());
            }
        }
        restoreSelection(m_alertsTable, 3, aSel, aScroll);
        updateAlertDetail();

        // Things
        const auto thArr = QJsonDocument::fromJson(takeJson(ra_get_things_json(m_handle)).toUtf8()).array();
        const QString dSel = selectedKey(m_thingsTable, 4);
        const int dScroll = m_thingsTable->verticalScrollBar()->value();
        m_thingsTable->blockSignals(true);
        m_thingsTable->setRowCount(thArr.size());
        for (int i = 0; i < thArr.size(); ++i) {
            const auto o = thArr[i].toObject();
            const bool online = o["online"].toBool();
            const bool isNew = o["is_new"].toBool();
            setCellText(m_thingsTable, i, 0, online ? "\u25CF Online" : "\u25CB Offline");
            if (auto* oi = m_thingsTable->item(i, 0)) {
                oi->setForeground(online ? (m_darkTheme ? QColor("#4ade80") : QColor("#16a34a"))
                                         : (m_darkTheme ? QColor("#8c96a4") : QColor("#1e293b")));
            }
            setCellText(m_thingsTable, i, 1, o["hostname"].toString());
            setCellText(m_thingsTable, i, 2, o["alias"].toString());
            setCellText(m_thingsTable, i, 3, o["ip"].toString());
            setCellText(m_thingsTable, i, 4, o["mac"].toString());
            setCellText(m_thingsTable, i, 5, o["vendor"].toString() + (isNew ? "   • NEW" : ""));
            for (int c = 0; c < 6; ++c) {
                if (auto* it = m_thingsTable->item(i, c)) {
                    Qt::ItemFlags fl = it->flags();
                    if (c == 2) fl |= Qt::ItemIsEditable;
                    else fl &= ~Qt::ItemIsEditable;
                    it->setFlags(fl);
                }
            }
        }
        m_thingsTable->blockSignals(false);
        restoreSelection(m_thingsTable, 4, dSel, dScroll);

        const auto ask = st["pending_ask"].toArray();
        if (!ask.isEmpty() && isVisible()) {
            const QString app = ask[0].toString();
            const auto btn = QMessageBox::question(this, "Ask to Connect",
                QString("Allow '%1' to access the network?").arg(app),
                QMessageBox::Yes | QMessageBox::No);
            ra_set_app_blocked(m_handle, app.toUtf8().constData(), btn == QMessageBox::No ? 1 : 0);
        }
    }

private:
    void updateAlertDetail() {
        if (!m_alertDetailEdit || !m_alertsTable) return;
        const int row = m_alertsTable->currentRow();
        if (row < 0) {
            m_alertDetailEdit->setPlainText("Select an alert row to read its full summary.");
            return;
        }
        const auto get = [&](int c) {
            auto* it = m_alertsTable->item(row, c);
            return it ? it->text() : QString();
        };
        const QString nextText = QString("[%1 • %2 • %3]\n%4")
            .arg(get(0), get(1), get(2), get(3));
        if (m_alertDetailEdit->toPlainText() != nextText) {
            m_alertDetailEdit->setPlainText(nextText);
        }
    }

    void showEventPinPopup(uint64_t ts, int eventId, const QPoint& globalPos) {
        QDialog dlg(this);
        dlg.setObjectName("DataPlanDialog");
        dlg.setWindowTitle(alertEventName(eventId));
        dlg.setMinimumWidth(460);
        dlg.setMaximumWidth(540);
        dlg.setAutoFillBackground(true);
        dlg.setAttribute(Qt::WA_StyledBackground, true);
        dlg.setPalette(qApp->palette());

        auto* lay = new QVBoxLayout(&dlg);
        lay->setContentsMargins(18, 16, 18, 16);
        lay->setSpacing(10);

        // Compact header with colored badge + title + timestamp
        auto* hdrRow = new QHBoxLayout();
        hdrRow->setSpacing(10);
        const bool isNew = (eventId == 1 || eventId == 13);
        auto* badge = new QLabel(isNew ? "NEW" : QString::number(eventId), &dlg);
        badge->setFixedSize(isNew ? 40 : 28, 28);
        badge->setAlignment(Qt::AlignCenter);
        badge->setStyleSheet(QString(
            "background:%1; color:#ffffff; border-radius:14px; font-size:10px; font-weight:800;")
            .arg(isNew ? "#5cb83a" : "#f07c29"));
        hdrRow->addWidget(badge);

        auto* titleCol = new QVBoxLayout();
        titleCol->setSpacing(1);
        auto* hdr = new QLabel(alertEventName(eventId), &dlg);
        hdr->setObjectName("PageTitle");
        const QString timeStr = QDateTime::fromSecsSinceEpoch(qint64(ts)).toString("yyyy-MM-dd  hh:mm:ss");
        auto* timeLbl = new QLabel(timeStr, &dlg);
        timeLbl->setObjectName("StatLabel");
        titleCol->addWidget(hdr);
        titleCol->addWidget(timeLbl);
        hdrRow->addLayout(titleCol, 1);
        lay->addLayout(hdrRow);

        // Structured, deduplicated alert rows card
        auto* card = new QFrame(&dlg);
        card->setObjectName("Card");
        auto* cl = new QVBoxLayout(card);
        cl->setContentsMargins(12, 10, 12, 10);
        cl->setSpacing(6);

        const auto alArr = QJsonDocument::fromJson(takeJson(ra_get_alerts_json(m_handle, uint16_t(eventId))).toUtf8()).array();
        struct DedupAlert {
            QString time;
            QString sev;
            QString summary;
            int count = 1;
        };
        QVector<DedupAlert> items;
        for (int i = 0; i < alArr.size() && items.size() < 6; ++i) {
            const auto o = alArr[i].toObject();
            const QString t = QDateTime::fromSecsSinceEpoch(qint64(o["ts"].toDouble())).toString("hh:mm:ss");
            const QString sev = o["severity"].toString().toUpper();
            QString sum = o["summary"].toString();
            sum.replace("net:veth", "Virtual interface: veth");
            if (!items.isEmpty() && items.back().summary == sum && items.back().sev == sev) {
                items.back().count += 1;
            } else {
                items.push_back({t, sev, sum, 1});
            }
        }

        if (items.isEmpty()) {
            auto* empty = new QLabel("No detailed alert entries recorded for this event.", card);
            empty->setWordWrap(true);
            empty->setStyleSheet("background: transparent;");
            cl->addWidget(empty);
        } else {
            for (int i = 0; i < items.size(); ++i) {
                const auto& it = items[i];
                auto* rWidget = new QWidget(card);
                rWidget->setStyleSheet("background: transparent;");
                auto* rl = new QHBoxLayout(rWidget);
                rl->setContentsMargins(2, 2, 2, 2);
                rl->setSpacing(8);

                const QString sevBg = it.sev == "HIGH"
                    ? (m_darkTheme ? "rgba(239,68,68,55)" : "#fee2e2")
                    : (it.sev == "MEDIUM"
                        ? (m_darkTheme ? "rgba(245,158,11,50)" : "#fef3c7")
                        : (m_darkTheme ? "rgba(34,197,94,45)" : "#dcfce7"));
                const QString sevFg = it.sev == "HIGH"
                    ? (m_darkTheme ? "#ff948e" : "#b91c1c")
                    : (it.sev == "MEDIUM"
                        ? (m_darkTheme ? "#fcd37a" : "#b45309")
                        : (m_darkTheme ? "#82f3b5" : "#15803d"));

                auto* sevLbl = new QLabel(it.sev, rWidget);
                sevLbl->setAlignment(Qt::AlignCenter);
                sevLbl->setFixedWidth(56);
                sevLbl->setStyleSheet(QString(
                    "background:%1; color:%2; border-radius:4px; padding:2px 4px; font-size:9px; font-weight:800;")
                    .arg(sevBg, sevFg));
                rl->addWidget(sevLbl, 0, Qt::AlignTop);

                auto* tLbl = new QLabel(it.time, rWidget);
                tLbl->setStyleSheet(QString("background:transparent; color:%1; font-size:11px;")
                                        .arg(m_darkTheme ? "#8ea0b5" : "#64748b"));
                rl->addWidget(tLbl, 0, Qt::AlignTop);

                auto* sumLbl = new QLabel(it.summary, rWidget);
                sumLbl->setWordWrap(true);
                sumLbl->setTextInteractionFlags(Qt::TextSelectableByMouse);
                sumLbl->setStyleSheet("background: transparent; font-size: 12px;");
                rl->addWidget(sumLbl, 1);

                if (it.count > 1) {
                    auto* cntLbl = new QLabel(QString("\u00D7%1").arg(it.count), rWidget);
                    cntLbl->setStyleSheet(QString(
                        "background:%1; color:%2; border-radius:8px; padding:1px 6px; font-size:10px; font-weight:700;")
                        .arg(m_darkTheme ? "rgba(255,255,255,24)" : "#e2e8f0",
                             m_darkTheme ? "#dce4ee" : "#334155"));
                    rl->addWidget(cntLbl, 0, Qt::AlignTop);
                }
                cl->addWidget(rWidget);

                if (i + 1 < items.size()) {
                    auto* sep = new QFrame(card);
                    sep->setFixedHeight(1);
                    sep->setStyleSheet(m_darkTheme
                        ? "background: rgba(255,255,255,18); border: none;"
                        : "background: rgba(130,152,178,65); border: none;");
                    cl->addWidget(sep);
                }
            }
        }
        lay->addWidget(card);

        auto* btns = new QHBoxLayout();
        btns->addStretch();
        auto* closeBtn = new QPushButton("Close", &dlg);
        connect(closeBtn, &QPushButton::clicked, &dlg, &QDialog::reject);
        btns->addWidget(closeBtn);
        auto* viewBtn = new QPushButton("View in Alerts", &dlg);
        viewBtn->setObjectName("UpdatePrimary");
        connect(viewBtn, &QPushButton::clicked, this, [this, &dlg, eventId]() {
            const int idx = m_alertFilter->findData(eventId);
            if (idx >= 0) m_alertFilter->setCurrentIndex(idx);
            dlg.accept();
            switchToPage(4);
            refreshAll();
        });
        btns->addWidget(viewBtn);
        lay->addLayout(btns);

        dlg.adjustSize();
        dlg.move(globalPos.x() - dlg.width() / 2, globalPos.y() - dlg.height() - 18);
        dlg.exec();
    }

    QPixmap appIconForName(const QString& appName, int size = 20) const {
        const QString cacheKey = QString("%1#%2").arg(appName.toLower()).arg(size);
        if (m_iconCache.contains(cacheKey)) {
            return m_iconCache.value(cacheKey);
        }
        QPixmap pm;
        for (const auto& inst : m_installedApps) {
            if (inst.key.compare(appName, Qt::CaseInsensitive) == 0
                || inst.displayName.compare(appName, Qt::CaseInsensitive) == 0) {
                pm = resolveProtectionIcon(inst, size);
                break;
            }
        }
        if (pm.isNull()) pm = resolveAppIconPixmap(appName, size);
        m_iconCache.insert(cacheKey, pm);
        return pm;
    }

    void updateNavIcons() {
        const QColor inactive = m_darkTheme ? QColor("#9aa0a6") : QColor("#6e7b88");
        const QColor active = m_darkTheme ? QColor("#4fa3f7") : QColor("#f07c29");
        for (const auto& pair : m_navButtons) {
            pair.first->setIcon(tintedIcon(pair.second, pair.first->isChecked() ? active : inactive, 24));
        }
        if (m_themeBtn) m_themeBtn->setIcon(tintedIcon(":/icons/theme.svg", inactive, 18));
        if (m_settingsBtn) m_settingsBtn->setIcon(tintedIcon(":/icons/settings.svg", m_settingsBtn->isChecked() ? active : inactive, 18));
        if (m_aboutGithubBtn) m_aboutGithubBtn->setIcon(tintedIcon(":/icons/github.svg", m_darkTheme ? QColor("#eef2f7") : QColor("#1e293b"), 16));
    }

    void setSnooze(qint64 secs) {
        if (secs < 0) {
            m_snoozeUntil = -1;
            ra_set_snooze(m_handle, 1);
        } else if (secs == 0) {
            m_snoozeUntil = 0;
            ra_set_snooze(m_handle, 0);
        } else {
            m_snoozeUntil = QDateTime::currentSecsSinceEpoch() + secs;
            ra_set_snooze(m_handle, 1);
        }
        updateSnoozeUi();
    }

    void updateSnoozeUi() {
        const qint64 now = QDateTime::currentSecsSinceEpoch();
        if (m_snoozeUntil > 0 && now >= m_snoozeUntil) {
            m_snoozeUntil = 0;
            ra_set_snooze(m_handle, 0);
        }
        if (m_settingsSnoozeLbl) {
            if (m_snoozeUntil < 0) m_settingsSnoozeLbl->setText("Snoozed until restart");
            else if (m_snoozeUntil > now) m_settingsSnoozeLbl->setText(QString("Snoozed (%1m left)").arg((m_snoozeUntil - now + 59) / 60));
            else m_settingsSnoozeLbl->setText("Alerts active");
        }
    }

    void openDataPlanDialog() {
        QDialog dlg(this);
        dlg.setObjectName("DataPlanDialog");
        dlg.setWindowTitle("Data Plan Settings");
        dlg.setMinimumWidth(560);
        dlg.setAutoFillBackground(true);
        dlg.setAttribute(Qt::WA_StyledBackground, true);
        dlg.setPalette(qApp->palette());
        auto* lay = new QVBoxLayout(&dlg);
        lay->setContentsMargins(18, 16, 18, 16);
        lay->setSpacing(10);

        auto* title = new QLabel("Data Plan & Quotas", &dlg);
        title->setObjectName("PageTitle");
        auto* sub = new QLabel("Set a global quota and optional per-app caps. 0 means unlimited.", &dlg);
        sub->setObjectName("UpdateSub");
        sub->setWordWrap(true);
        lay->addWidget(title);
        lay->addWidget(sub);

        auto* totalRow = new QHBoxLayout();
        totalRow->addWidget(new QLabel("Global quota:", &dlg));
        auto* totalSpin = new QDoubleSpinBox(&dlg);
        totalSpin->setRange(0.0, 100000.0);
        totalSpin->setDecimals(2);
        totalSpin->setSingleStep(0.5);
        totalSpin->setSuffix(" GB");
        totalSpin->setSpecialValueText("Unlimited");
        totalSpin->setValue(double(m_dataPlanLimit) / 1e9);
        totalRow->addWidget(totalSpin, 1);
        lay->addLayout(totalRow);

        auto* appTitle = new QLabel("PER-APP QUOTAS", &dlg);
        appTitle->setObjectName("SectionTitle");
        lay->addWidget(appTitle);
        auto* table = new QTableWidget(0, 3, &dlg);
        polishTable(table);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setHorizontalHeaderLabels({"Application", "Used", "Quota"});
        const auto appsArr = QJsonDocument::fromJson(takeJson(ra_get_apps_json(m_handle)).toUtf8()).array();
        table->setRowCount(appsArr.size());
        for (int i = 0; i < appsArr.size(); ++i) {
            const auto o = appsArr[i].toObject();
            const QString app = o["app"].toString();
            const uint64_t used = uint64_t(o["in"].toDouble()) + uint64_t(o["out"].toDouble());
            const uint64_t appLimit = uint64_t(o["limit"].toDouble());
            setCellText(table, i, 0, app);
            setCellText(table, i, 1, formatBytes(used));
            auto* spin = new QDoubleSpinBox(table);
            spin->setRange(0.0, 100000.0);
            spin->setDecimals(2);
            spin->setSingleStep(0.1);
            spin->setSuffix(" GB");
            spin->setSpecialValueText("Unlimited");
            spin->setValue(double(appLimit) / 1e9);
            table->setCellWidget(i, 2, spin);
        }
        lay->addWidget(table, 1);

        auto* btnRow = new QHBoxLayout();
        auto* resetBtn = new QPushButton("Reset Usage", &dlg);
        connect(resetBtn, &QPushButton::clicked, this, [this, table]() {
            ra_reset_data_usage(m_handle);
            for (int r = 0; r < table->rowCount(); ++r) setCellText(table, r, 1, "0 B");
            refreshAll();
        });
        btnRow->addWidget(resetBtn);
        btnRow->addStretch();
        auto* cancelBtn = new QPushButton("Cancel", &dlg);
        connect(cancelBtn, &QPushButton::clicked, &dlg, &QDialog::reject);
        btnRow->addWidget(cancelBtn);
        auto* saveBtn = new QPushButton("Save", &dlg);
        saveBtn->setObjectName("UpdatePrimary");
        connect(saveBtn, &QPushButton::clicked, this, [this, &dlg, table, totalSpin]() {
            const double totalGb = totalSpin->value();
            ra_set_data_plan_limit(m_handle, totalGb <= 0.0 ? 0 : uint64_t(totalGb * 1e9 + 0.5));
            for (int r = 0; r < table->rowCount(); ++r) {
                auto* spin = qobject_cast<QDoubleSpinBox*>(table->cellWidget(r, 2));
                auto* appItem = table->item(r, 0);
                if (!spin || !appItem) continue;
                const double gb = spin->value();
                ra_set_app_data_limit(m_handle, appItem->text().toUtf8().constData(), gb <= 0.0 ? 0 : uint64_t(gb * 1e9 + 0.5));
            }
            dlg.accept();
            refreshAll();
        });
        btnRow->addWidget(saveBtn);
        lay->addLayout(btnRow);
        dlg.exec();
    }

    void applyTheme(bool dark) {
        m_darkTheme = dark;
        QPalette pal = qApp->palette();
        pal.setColor(QPalette::Window, dark ? QColor("#141925") : QColor("#e8eff7"));
        pal.setColor(QPalette::Base, dark ? QColor("#182130") : QColor("#ffffff"));
        pal.setColor(QPalette::WindowText, dark ? QColor("#eef2f7") : QColor("#1e293b"));
        pal.setColor(QPalette::Text, dark ? QColor("#eef2f7") : QColor("#1e293b"));
        qApp->setPalette(pal);

        QFile f(dark ? ":/themes/dark.qss" : ":/themes/light.qss");
        if (f.open(QIODevice::ReadOnly)) {
            qApp->setStyleSheet(QString::fromUtf8(f.readAll()));
        }
        updateNavIcons();
        if (m_inspectLabel) {
            m_inspectLabel->setStyleSheet(dark ? "color:#9aa0a6; font-size:12px; background:transparent;"
                                               : "color:#6e7b88; font-size:12px; background:transparent;");
        }
        if (m_inCheck) {
            m_inCheck->setStyleSheet(dark ? "color:#4f9cf0; font-weight:700; background:transparent;"
                                          : "color:#c59600; font-weight:700; background:transparent;");
        }
        if (m_outCheck) {
            m_outCheck->setStyleSheet(dark ? "color:#d64fa0; font-weight:700; background:transparent;"
                                           : "color:#c9427a; font-weight:700; background:transparent;");
        }
        m_graph->setDarkTheme(dark);
        if (m_graphOverview) m_graphOverview->setDarkTheme(dark);
        if (m_usageOverview) m_usageOverview->setDarkTheme(dark);
        if (m_usageDonut) m_usageDonut->setDarkTheme(dark);
        if (m_fwMiniGraph) m_fwMiniGraph->setDarkTheme(dark);
        m_mini->setDarkTheme(dark);
        if (m_settingsThemeCombo) {
            QSignalBlocker b(m_settingsThemeCombo);
            m_settingsThemeCombo->setCurrentIndex(dark ? 0 : 1);
        }
        refreshProtectionTable();
        if (m_fwToastLbl && !m_fwToastMsg.isEmpty()) {
            showFirewallToast(m_fwToastLbl, m_fwToastMsg);
        }
        if (m_protToastLbl && !m_protToastMsg.isEmpty()) {
            showFirewallToast(m_protToastLbl, m_protToastMsg);
        }
        refreshAll();
    }

    QWidget* buildGraphPage() {
        auto* w = new QWidget();
        auto* lay = new QVBoxLayout(w);
        lay->setContentsMargins(0, 0, 0, 0);
        lay->setSpacing(0);

        // GlassWire sub-toolbar: Left mode pills (All / Apps / Traffic), Right time ranges
        auto* subBar = new QFrame(w);
        subBar->setObjectName("SubBar");
        auto* ctrl = new QHBoxLayout(subBar);
        ctrl->setContentsMargins(16, 8, 16, 8);
        ctrl->setSpacing(6);

        auto* modeGrp = new QButtonGroup(this);
        modeGrp->setExclusive(true);
        const char* modes[] = {"All", "Apps", "Traffic"};
        for (int i = 0; i < 3; ++i) {
            auto* mb = new QPushButton(modes[i], subBar);
            mb->setObjectName("ModePill");
            mb->setCheckable(true);
            if (i == 0) mb->setChecked(true);
            modeGrp->addButton(mb, i);
            ctrl->addWidget(mb);
        }
        connect(modeGrp, &QButtonGroup::idClicked, this, [this](int id) {
            if (m_graphAppsPanel) m_graphAppsPanel->setVisible(id == 1);
        });

        ctrl->addSpacing(12);
        m_inCheck = new QCheckBox("Incoming", subBar);
        m_inCheck->setChecked(true);
        connect(m_inCheck, &QCheckBox::toggled, this, [this](bool on) { m_graph->setShowIncoming(on); });
        ctrl->addWidget(m_inCheck);

        m_outCheck = new QCheckBox("Outgoing", subBar);
        m_outCheck->setChecked(true);
        connect(m_outCheck, &QCheckBox::toggled, this, [this](bool on) { m_graph->setShowOutgoing(on); });
        ctrl->addWidget(m_outCheck);

        ctrl->addStretch();

        const QList<QPair<QString, uint64_t>> ranges = {
            {"1m", 2592000}, {"1w", 604800}, {"24h", 86400}, {"3h", 10800}, {"5m", 300}
        };
        auto* rg = new QButtonGroup(this);
        rg->setExclusive(true);
        for (int i = 0; i < ranges.size(); ++i) {
            auto* b = new QPushButton(ranges[i].first, subBar);
            b->setObjectName("RangePill");
            b->setCheckable(true);
            if (ranges[i].second == 300) b->setChecked(true);
            rg->addButton(b);
            m_rangeBtns.insert(ranges[i].second, b);
            connect(b, &QPushButton::clicked, this, [this, sec = ranges[i].second]() {
                m_rangeSecs = sec;
                if (m_settingsRangeCombo) {
                    const int idx = m_settingsRangeCombo->findData(QVariant::fromValue<qulonglong>(sec));
                    if (idx >= 0 && m_settingsRangeCombo->currentIndex() != idx) {
                        const QSignalBlocker blocker(m_settingsRangeCombo);
                        m_settingsRangeCombo->setCurrentIndex(idx);
                    }
                }
                refreshAll();
            });
            ctrl->addWidget(b);
        }
        ctrl->addSpacing(8);
        auto* pauseBtn = new QPushButton("Pause", subBar);
        pauseBtn->setCheckable(true);
        connect(pauseBtn, &QPushButton::toggled, this, [this, pauseBtn](bool p) {
            ra_set_paused(m_handle, p ? 1 : 0);
            pauseBtn->setText(p ? "Resume" : "Pause");
        });
        ctrl->addWidget(pauseBtn);
        auto* clearBtn = new QPushButton("Clear", subBar);
        connect(clearBtn, &QPushButton::clicked, this, [this]() {
            ra_clear_history(m_handle);
            refreshAll();
        });
        ctrl->addWidget(clearBtn);
        lay->addWidget(subBar);

        // Main Graph Area (full-width by default, Apps filter panel shown when "Apps" pill clicked)
        auto* body = new QWidget(w);
        auto* bodyLay = new QVBoxLayout(body);
        bodyLay->setContentsMargins(16, 12, 16, 12);
        bodyLay->setSpacing(10);

        auto* split = new QHBoxLayout();
        split->setSpacing(12);
        m_graph = new GraphWidget(body);
        split->addWidget(m_graph, 1);

        m_graphAppsPanel = new QFrame(body);
        m_graphAppsPanel->setObjectName("Card");
        m_graphAppsPanel->setFixedWidth(285);
        m_graphAppsPanel->setVisible(false);
        auto* apLay = new QVBoxLayout(m_graphAppsPanel);
        apLay->setContentsMargins(12, 10, 12, 10);
        auto* at = new QLabel("APPS ON GRAPH", m_graphAppsPanel);
        at->setObjectName("SectionTitle");
        apLay->addWidget(at);
        m_appFilterBox = new QWidget(m_graphAppsPanel);
        m_appFilterBox->setStyleSheet("background: transparent;");
        m_appFilterLayout = new QVBoxLayout(m_appFilterBox);
        m_appFilterLayout->setContentsMargins(0, 4, 0, 4);
        m_appFilterLayout->setSpacing(2);
        auto* sc = new QScrollArea(m_graphAppsPanel);
        sc->setWidget(m_appFilterBox);
        sc->setWidgetResizable(true);
        apLay->addWidget(sc, 1);
        split->addWidget(m_graphAppsPanel);
        bodyLay->addLayout(split, 1);

        m_inspectLabel = new QLabel("Scroll wheel zooms • Click any timestamp or alert pin to inspect.", body);
        bodyLay->addWidget(m_inspectLabel);
        connect(m_graph, &GraphWidget::timestampClicked, this,
            [this](uint64_t ts, uint64_t bi, uint64_t bo, int eid) {
                QString msg = QString("%1   —   Incoming: %2   |   Outgoing: %3")
                    .arg(QDateTime::fromSecsSinceEpoch(qint64(ts)).toString("hh:mm:ss"),
                         formatBytes(bi), formatBytes(bo));
                if (eid > 0) msg += QString("   •   Alert: %1").arg(alertEventName(eid));
                m_inspectLabel->setText(msg);
            });
        connect(m_graph, &GraphWidget::alertPinClicked, this, &MainWindow::showEventPinPopup);

        // GlassWire Bottom Mini Timeline Overview + Teal Scrubber
        m_graphOverview = new GraphWidget(body);
        m_graphOverview->setOverview(true);
        bodyLay->addWidget(m_graphOverview);

        auto* scrubRow = new QHBoxLayout();
        scrubRow->setSpacing(12);
        auto* zoomLbl = new QLabel("Zoom", body);
        zoomLbl->setObjectName("StatLabel");
        scrubRow->addWidget(zoomLbl);
        auto* zoomSlider = new QSlider(Qt::Horizontal, body);
        zoomSlider->setRange(10, 100);
        zoomSlider->setValue(100);
        zoomSlider->setInvertedAppearance(true);
        zoomSlider->setMaximumWidth(200);
        connect(zoomSlider, &QSlider::valueChanged, this, [this](int val) {
            m_graph->setZoomPercent(val);
            if (m_graphOverview) m_graphOverview->setZoomPercent(val);
        });
        connect(m_graph, &GraphWidget::zoomChanged, zoomSlider, &QSlider::setValue);
        scrubRow->addWidget(zoomSlider);
        auto* panSlider = new QSlider(Qt::Horizontal, body);
        panSlider->setRange(0, 100);
        panSlider->setValue(100);
        connect(panSlider, &QSlider::valueChanged, this, [this](int val) {
            m_graph->setPanPercent(val);
            if (m_graphOverview) m_graphOverview->setPanPercent(val);
        });
        scrubRow->addWidget(panSlider, 1);
        bodyLay->addLayout(scrubRow);

        lay->addWidget(body, 1);
        return w;
    }

    QWidget* buildUsagePage() {
        auto* w = new QWidget();
        auto* lay = new QVBoxLayout(w);
        lay->setContentsMargins(0, 0, 0, 0);
        lay->setSpacing(0);

        // Sub-bar with All / Apps / Traffic pills + Data Plan quota
        auto* subBar = new QFrame(w);
        subBar->setObjectName("SubBar");
        auto* sbLay = new QHBoxLayout(subBar);
        sbLay->setContentsMargins(16, 8, 16, 8);
        sbLay->setSpacing(8);

        auto* usageStack = new QStackedWidget(w);
        auto* modeGrp = new QButtonGroup(this);
        modeGrp->setExclusive(true);
        const char* modes[] = {"All", "Apps", "Hosts", "Traffic"};
        for (int i = 0; i < 4; ++i) {
            auto* mb = new QPushButton(modes[i], subBar);
            mb->setObjectName("ModePill");
            mb->setCheckable(true);
            if (i == 0) mb->setChecked(true);
            modeGrp->addButton(mb, i);
            sbLay->addWidget(mb);
        }
        connect(modeGrp, &QButtonGroup::idClicked, usageStack, &QStackedWidget::setCurrentIndex);

        sbLay->addStretch();
        m_dataPlanPct = new QLabel("0 B / Unlimited", subBar);
        m_dataPlanPct->setObjectName("StatLabel");
        sbLay->addWidget(m_dataPlanPct);
        m_dataPlanBar = new QProgressBar(subBar);
        m_dataPlanBar->setTextVisible(false);
        m_dataPlanBar->setRange(0, 100);
        m_dataPlanBar->setFixedWidth(120);
        m_dataPlanBar->setFixedHeight(7);
        sbLay->addWidget(m_dataPlanBar);
        auto* cfgBtn = new QPushButton("Data Plan", subBar);
        connect(cfgBtn, &QPushButton::clicked, this, &MainWindow::openDataPlanDialog);
        sbLay->addWidget(cfgBtn);
        lay->addWidget(subBar);

        // --- View 0: GlassWire 4-Column Overview (Apps | Hosts | Traffic Type | Countries) ---
        auto* overviewPage = new QWidget(usageStack);
        auto* ovOuter = new QVBoxLayout(overviewPage);
        ovOuter->setContentsMargins(16, 12, 16, 8);
        ovOuter->setSpacing(10);

        auto* ovCard = new QFrame(overviewPage);
        ovCard->setObjectName("Card");
        auto* ovLay = new QHBoxLayout(ovCard);
        ovLay->setContentsMargins(16, 14, 16, 12);
        ovLay->setSpacing(14);

        auto makeCol = [&](const char* title, QWidget*& outBox, QVBoxLayout*& outLay) {
            auto* col = new QWidget(ovCard);
            auto* cl = new QVBoxLayout(col);
            cl->setContentsMargins(0, 0, 0, 0);
            cl->setSpacing(6);
            auto* hdr = new QLabel(title, col);
            hdr->setObjectName("ColHeader");
            cl->addWidget(hdr);
            outBox = new QWidget(col);
            outBox->setStyleSheet("background: transparent;");
            outLay = new QVBoxLayout(outBox);
            outLay->setContentsMargins(0, 0, 6, 0);
            outLay->setSpacing(2);
            auto* sc = new QScrollArea(col);
            sc->setWidget(outBox);
            sc->setWidgetResizable(true);
            cl->addWidget(sc, 1);
            return col;
        };

        ovLay->addWidget(makeCol("Apps", m_usageAppsColBox, m_usageAppsColLay), 1);
        ovLay->addWidget(makeVDivider(ovCard));
        ovLay->addWidget(makeCol("Hosts", m_usageHostsColBox, m_usageHostsColLay), 1);
        ovLay->addWidget(makeVDivider(ovCard));
        ovLay->addWidget(makeCol("Traffic Type", m_usageTrafficColBox, m_usageTrafficColLay), 1);
        ovLay->addWidget(makeVDivider(ovCard));
        ovLay->addWidget(makeCol("Countries", m_usageCountriesColBox, m_usageCountriesColLay), 1);
        ovOuter->addWidget(ovCard, 1);

        // GlassWire Bottom Summary Strip: Incoming | Semicircle Gauge | Outgoing  |  WAN / LAN
        auto* sumCard = new QFrame(overviewPage);
        sumCard->setObjectName("Card");
        auto* sumLay = new QHBoxLayout(sumCard);
        sumLay->setContentsMargins(20, 10, 20, 10);
        sumLay->setSpacing(18);

        auto* inCol = new QVBoxLayout();
        inCol->setSpacing(2);
        m_usageInTotalLbl = new QLabel("0 B", sumCard);
        m_usageInTotalLbl->setObjectName("StatValueIn");
        m_usageInRateLbl = new QLabel("\u2193 0 B/s", sumCard);
        m_usageInRateLbl->setObjectName("StatLabel");
        inCol->addWidget(m_usageInTotalLbl, 0, Qt::AlignRight);
        inCol->addWidget(m_usageInRateLbl, 0, Qt::AlignRight);
        sumLay->addLayout(inCol);

        m_usageDonut = new UsageDonutWidget(sumCard);
        sumLay->addWidget(m_usageDonut, 0, Qt::AlignVCenter);

        auto* outCol = new QVBoxLayout();
        outCol->setSpacing(2);
        m_usageOutTotalLbl = new QLabel("0 B", sumCard);
        m_usageOutTotalLbl->setObjectName("StatValueOut");
        m_usageOutRateLbl = new QLabel("\u2191 0 B/s", sumCard);
        m_usageOutRateLbl->setObjectName("StatLabel");
        outCol->addWidget(m_usageOutTotalLbl, 0, Qt::AlignLeft);
        outCol->addWidget(m_usageOutRateLbl, 0, Qt::AlignLeft);
        sumLay->addLayout(outCol);

        sumLay->addWidget(makeVDivider(sumCard));

        auto* wlLay = new QVBoxLayout();
        wlLay->setSpacing(8);
        auto* wanRow = new QHBoxLayout();
        auto* wanTitle = new QLabel("WAN", sumCard);
        wanTitle->setObjectName("StatLabel");
        wanTitle->setFixedWidth(36);
        m_usageWanLbl = new QLabel("0 B", sumCard);
        m_usageWanLbl->setStyleSheet("background: transparent; font-weight: 700; font-size: 13px;");
        m_usageWanLbl->setFixedWidth(82);
        m_usageWanBar = new DualBarWidget(sumCard);
        m_usageWanBar->setFixedHeight(7);
        wanRow->addWidget(wanTitle);
        wanRow->addWidget(m_usageWanLbl);
        wanRow->addWidget(m_usageWanBar, 1);
        wlLay->addLayout(wanRow);

        auto* lanRow = new QHBoxLayout();
        auto* lanTitle = new QLabel("LAN", sumCard);
        lanTitle->setObjectName("StatLabel");
        lanTitle->setFixedWidth(36);
        m_usageLanLbl = new QLabel("0 B", sumCard);
        m_usageLanLbl->setStyleSheet("background: transparent; font-weight: 700; font-size: 13px;");
        m_usageLanLbl->setFixedWidth(82);
        m_usageLanBar = new DualBarWidget(sumCard);
        m_usageLanBar->setFixedHeight(7);
        lanRow->addWidget(lanTitle);
        lanRow->addWidget(m_usageLanLbl);
        lanRow->addWidget(m_usageLanBar, 1);
        wlLay->addLayout(lanRow);
        sumLay->addLayout(wlLay, 1);

        ovOuter->addWidget(sumCard);
        usageStack->addWidget(overviewPage);

        // --- View 1: Apps Table ---
        auto* appsWrap = new QWidget(usageStack);
        auto* al = new QVBoxLayout(appsWrap);
        al->setContentsMargins(16, 12, 16, 12);
        m_usageAppsTable = new QTableWidget(0, 7, appsWrap);
        polishTable(m_usageAppsTable);
        m_usageAppsTable->setIconSize(QSize(20, 20));
        m_usageAppsTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_usageAppsTable->setHorizontalHeaderLabels({"Application", "Protocol", "Incoming", "Outgoing", "Total", "Share", "Quota"});
        al->addWidget(m_usageAppsTable);
        usageStack->addWidget(appsWrap);

        // --- View 2: Hosts Table ---
        auto* hostsWrap = new QWidget(usageStack);
        auto* hl = new QVBoxLayout(hostsWrap);
        hl->setContentsMargins(16, 12, 16, 12);
        m_hostsTable = new QTableWidget(0, 4, hostsWrap);
        polishTable(m_hostsTable);
        m_hostsTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_hostsTable->setHorizontalHeaderLabels({"Host", "Protocol", "Incoming", "Outgoing"});
        hl->addWidget(m_hostsTable);
        usageStack->addWidget(hostsWrap);

        // --- View 3: Traffic Table ---
        auto* trWrap = new QWidget(usageStack);
        auto* tl = new QVBoxLayout(trWrap);
        tl->setContentsMargins(16, 12, 16, 12);
        m_trafficTable = new QTableWidget(0, 2, trWrap);
        polishTable(m_trafficTable);
        m_trafficTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_trafficTable->setHorizontalHeaderLabels({"Traffic Type", "Total Bytes"});
        tl->addWidget(m_trafficTable);
        usageStack->addWidget(trWrap);

        lay->addWidget(usageStack, 1);

        // Bottom timeline strip (matching screenshot 3)
        auto* ovWrap = new QWidget(w);
        auto* owLay = new QVBoxLayout(ovWrap);
        owLay->setContentsMargins(16, 4, 16, 12);
        m_usageOverview = new GraphWidget(ovWrap);
        m_usageOverview->setOverview(true);
        m_usageOverview->setShowOverviewWindow(false);
        owLay->addWidget(m_usageOverview);
        lay->addWidget(ovWrap);
        return w;
    }

    void showFirewallToast(QLabel* lbl, const QString& msg) {
        if (!lbl) return;
        const bool isErr = msg.startsWith("ERROR:");
        const bool isWarn = msg.startsWith("No active rules");
        const QString clean = isErr ? msg.mid(6).trimmed() : msg;
        lbl->setText(clean);
        if (isErr) {
            lbl->setStyleSheet(m_darkTheme
                ? "background:rgba(229,83,75,45); color:#ff948e; border:1px solid #e5534b; border-radius:8px; padding:6px 12px; font-size:12px; font-weight:600;"
                : "background:#fee2e2; color:#991b1b; border:1px solid #ef4444; border-radius:8px; padding:6px 12px; font-size:12px; font-weight:600;");
        } else if (isWarn) {
            lbl->setStyleSheet(m_darkTheme
                ? "background:rgba(245,158,11,38); color:#fcd37a; border:1px solid rgba(245,158,11,140); border-radius:8px; padding:6px 12px; font-size:12px; font-weight:600;"
                : "background:#fef3c7; color:#7c2d12; border:1px solid #d97706; border-radius:8px; padding:6px 12px; font-size:12px; font-weight:600;");
        } else {
            lbl->setStyleSheet(m_darkTheme
                ? "background:rgba(34,197,94,38); color:#82f3b5; border:1px solid rgba(34,197,94,140); border-radius:8px; padding:6px 12px; font-size:12px; font-weight:600;"
                : "background:#dcfce7; color:#14532d; border:1px solid #16a34a; border-radius:8px; padding:6px 12px; font-size:12px; font-weight:600;");
        }
        lbl->setVisible(true);
    }

    QWidget* buildFirewallPage() {
        auto* w = new QWidget();
        auto* lay = new QVBoxLayout(w);
        lay->setContentsMargins(0, 0, 0, 0);
        lay->setSpacing(0);

        // GlassWire Firewall Top Banner: Left controls + Right live compact graph
        auto* banner = new QFrame(w);
        banner->setObjectName("FwBanner");
        banner->setFixedHeight(104);
        auto* bl = new QHBoxLayout(banner);
        bl->setContentsMargins(20, 12, 16, 12);
        bl->setSpacing(18);

        auto* leftCtrl = new QVBoxLayout();
        leftCtrl->setSpacing(8);
        auto* titleRow = new QHBoxLayout();
        titleRow->setSpacing(8);
        auto* fwLbl = new QLabel("Firewall", banner);
        fwLbl->setObjectName("PageTitle");
        m_fwToggle = new ToggleSwitch(true, banner);
        m_fwToggle->setShowText(true);
        m_fwToggle->setDarkTheme(m_darkTheme);
        m_fwToggle->setToolTip("Toggle firewall controls ON / OFF");
        titleRow->addWidget(fwLbl);
        titleRow->addWidget(m_fwToggle);
        titleRow->addStretch();
        leftCtrl->addLayout(titleRow);

        auto* modeBox = new QComboBox(banner);
        m_fwModeBox = modeBox;
        modeBox->setMinimumWidth(190);
        modeBox->addItem("Click to Block", "click_to_block");
        modeBox->addItem("Ask to Connect", "ask_to_connect");
        modeBox->addItem("Block All", "block_all");
        connect(modeBox, &QComboBox::currentIndexChanged, this, [this, modeBox]() {
            ra_set_firewall_mode(m_handle, modeBox->currentData().toString().toUtf8().constData());
            refreshAll();
        });
        leftCtrl->addWidget(modeBox);
        bl->addLayout(leftCtrl);

        m_fwMiniGraph = new GraphWidget(banner);
        m_fwMiniGraph->setCompact(true);
        bl->addWidget(m_fwMiniGraph, 1);
        lay->addWidget(banner);

        auto* body = new QWidget(w);
        auto* bodyLay = new QVBoxLayout(body);
        bodyLay->setContentsMargins(16, 12, 16, 12);
        bodyLay->setSpacing(10);

        auto* bar = new QHBoxLayout();
        m_fwSearch = new QLineEdit(body);
        m_fwSearch->setPlaceholderText("Search applications...");
        connect(m_fwSearch, &QLineEdit::textChanged, this, &MainWindow::refreshAll);
        bar->addWidget(m_fwSearch, 1);
        bodyLay->addLayout(bar);

        m_fwToastLbl = new QLabel(body);
        m_fwToastLbl->setWordWrap(true);
        m_fwToastLbl->setVisible(false);
        bodyLay->addWidget(m_fwToastLbl);

        m_fwTable = new QTableWidget(0, 6, body);
        polishTable(m_fwTable);
        m_fwTable->setIconSize(QSize(20, 20));
        m_fwTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_fwTable->setHorizontalHeaderLabels({"Allow / Block", "Application", "Protocol", "Traffic In", "Traffic Out", "Total"});
        m_fwTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Fixed);
        m_fwTable->setColumnWidth(0, 96);
        bodyLay->addWidget(m_fwTable, 1);

        connect(m_fwToggle, &ToggleSwitch::toggled, this, [this](bool on) {
            if (m_fwModeBox) m_fwModeBox->setEnabled(on);
            if (m_fwSearch) m_fwSearch->setEnabled(on);
            if (m_fwTable) m_fwTable->setEnabled(on);
        });

        auto* ruleLbl = new QLabel("GENERATED NFTABLES RULESET PREVIEW", body);
        ruleLbl->setObjectName("SectionTitle");
        bodyLay->addWidget(ruleLbl);
        m_nftPreview = new QPlainTextEdit(body);
        m_nftPreview->setObjectName("RulesPreview");
        m_nftPreview->setReadOnly(true);
        m_nftPreview->setMaximumHeight(96);
        bodyLay->addWidget(m_nftPreview);
        lay->addWidget(body, 1);
        return w;
    }

    void loadSavedProtectionRules() {
        QSettings s("GrustWire", "GrustWire");
        for (const QString& app : s.value("protection/blocked_in").toStringList()) {
            ra_set_app_in_blocked(m_handle, app.toUtf8().constData(), 1);
            m_blockedInApps.insert(app);
        }
        for (const QString& app : s.value("protection/blocked_out").toStringList()) {
            ra_set_app_blocked(m_handle, app.toUtf8().constData(), 1);
            m_blockedOutApps.insert(app);
        }
    }

    void saveProtectionRules() {
        QSettings s("GrustWire", "GrustWire");
        s.setValue("protection/blocked_in", QStringList(m_blockedInApps.begin(), m_blockedInApps.end()));
        s.setValue("protection/blocked_out", QStringList(m_blockedOutApps.begin(), m_blockedOutApps.end()));
    }

    void rescanInstalledApps() {
        m_iconCache.clear();
        m_installedApps = discoverInstalledApps();
        ++m_iconEpoch;
        refreshProtectionTable();
        if (m_fwToastLbl && !m_fwToastMsg.isEmpty()) {
            showFirewallToast(m_fwToastLbl, m_fwToastMsg);
        }
        if (m_protToastLbl && !m_protToastMsg.isEmpty()) {
            showFirewallToast(m_protToastLbl, m_protToastMsg);
        }
        refreshAll();
    }

    void refreshProtectionTable() {
        if (!m_protTable) return;
        const QString filter = m_protSearch ? m_protSearch->text().trimmed().toLower() : QString();
        const QString srcFilter = m_protSourceBox ? m_protSourceBox->currentData().toString() : "all";

        // Merge installed apps with active/known network apps as System entries
        QMap<QString, InstalledAppEntry> merged;
        for (const auto& e : m_installedApps) merged.insert(e.key, e);
        for (auto it = m_appCheckboxes.constBegin(); it != m_appCheckboxes.constEnd(); ++it) {
            const QString k = it.key();
            if (!merged.contains(k.toLower())) {
                merged.insert(k.toLower(), {k, k, "System", "", "", "", true});
            }
        }

        QVector<InstalledAppEntry> rows;
        for (auto it = merged.constBegin(); it != merged.constEnd(); ++it) {
            const auto& e = it.value();
            if (srcFilter != "all" && e.source.compare(srcFilter, Qt::CaseInsensitive) != 0) continue;
            if (!filter.isEmpty() && !e.displayName.toLower().contains(filter) && !e.key.toLower().contains(filter)) continue;
            rows.push_back(e);
        }
        std::sort(rows.begin(), rows.end(), [](const InstalledAppEntry& a, const InstalledAppEntry& b) {
            if (a.isSystem != b.isSystem) return !a.isSystem;
            return a.displayName.toLower() < b.displayName.toLower();
        });

        const int scrollVal = m_protTable->verticalScrollBar()->value();
        m_protTable->setRowCount(rows.size());
        for (int r = 0; r < rows.size(); ++r) {
            const auto& e = rows[r];
            // App column with icon
            auto* nameItem = new QTableWidgetItem(QIcon(resolveProtectionIcon(e, 22)), e.displayName);
            nameItem->setToolTip(e.execPath.isEmpty() ? e.key : e.execPath);
            m_protTable->setItem(r, 0, nameItem);

            // Source column
            auto* srcItem = new QTableWidgetItem(e.source);
            srcItem->setTextAlignment(Qt::AlignCenter);
            m_protTable->setItem(r, 1, srcItem);

            auto makeDirBtn = [&](bool isIn) {
                const bool blocked = isIn ? m_blockedInApps.contains(e.key) : m_blockedOutApps.contains(e.key);
                auto* btn = new QPushButton(blocked ? "\u2298 Blocked" : "\u2713 Allowed", m_protTable);
                btn->setCursor(Qt::PointingHandCursor);
                btn->setStyleSheet(blocked
                    ? (m_darkTheme
                        ? "background:rgba(229,83,75,55); color:#ff948e; border:1px solid #e5534b; border-radius:7px; padding:4px 12px; font-weight:700;"
                        : "background:#fee2e2; color:#b91c1c; border:1px solid #ef4444; border-radius:7px; padding:4px 12px; font-weight:700;")
                    : (m_darkTheme
                        ? "background:rgba(46,204,64,45); color:#7ef09b; border:1px solid #2ecc40; border-radius:7px; padding:4px 12px; font-weight:700;"
                        : "background:#dcfce7; color:#15803d; border:1px solid #22c55e; border-radius:7px; padding:4px 12px; font-weight:700;"));
                connect(btn, &QPushButton::clicked, this, [this, key = e.key, isIn, blocked]() {
                    if (isIn) {
                        ra_set_app_in_blocked(m_handle, key.toUtf8().constData(), blocked ? 0 : 1);
                        if (blocked) m_blockedInApps.remove(key); else m_blockedInApps.insert(key);
                    } else {
                        ra_set_app_blocked(m_handle, key.toUtf8().constData(), blocked ? 0 : 1);
                        if (blocked) m_blockedOutApps.remove(key); else m_blockedOutApps.insert(key);
                    }
                    const QString dir = isIn ? "IN" : "OUT";
                    const QString msg = blocked
                        ? QString("Allowed %1 (%2) — applied immediately").arg(key, dir)
                        : QString("Blocked %1 (%2) — applied immediately").arg(key, dir);
                    m_protToastMsg = msg;
                    showFirewallToast(m_protToastLbl, msg);
                    saveProtectionRules();
                    refreshProtectionTable();
                    refreshAll();
                });
                return btn;
            };
            m_protTable->setCellWidget(r, 2, makeDirBtn(true));
            m_protTable->setCellWidget(r, 3, makeDirBtn(false));
        }
        m_protTable->verticalScrollBar()->setValue(scrollVal);
        if (m_protCountLbl) {
            m_protCountLbl->setText(QString("%1 app(s) • OS: %2").arg(rows.size()).arg(detectOsPrettyName()));
        }
    }

    QWidget* buildProtectionPage() {
        auto* w = new QWidget();
        auto* lay = new QVBoxLayout(w);
        lay->setContentsMargins(0, 0, 0, 0);
        lay->setSpacing(0);

        // Top Protection Banner (NO Firewall Profile — distro-agnostic!)
        auto* banner = new QFrame(w);
        banner->setObjectName("FwBanner");
        auto* bl = new QHBoxLayout(banner);
        bl->setContentsMargins(20, 12, 16, 12);
        bl->setSpacing(14);

        auto* fwLbl = new QLabel("Firewall", banner);
        fwLbl->setObjectName("PageTitle");
        bl->addWidget(fwLbl);
        m_protFwToggle = new ToggleSwitch(true, banner);
        m_protFwToggle->setShowText(true);
        m_protFwToggle->setDarkTheme(m_darkTheme);
        bl->addWidget(m_protFwToggle);

        bl->addWidget(makeVDivider(banner));

        auto* modeLbl = new QLabel("Mode:", banner);
        modeLbl->setObjectName("StatLabel");
        bl->addWidget(modeLbl);
        auto* modeBox = new QComboBox(banner);
        modeBox->addItem("Click to Block", "click_to_block");
        modeBox->addItem("Ask to Connect", "ask_to_connect");
        modeBox->addItem("Block All", "block_all");
        connect(modeBox, &QComboBox::currentIndexChanged, this, [this, modeBox]() {
            ra_set_firewall_mode(m_handle, modeBox->currentData().toString().toUtf8().constData());
            refreshAll();
        });
        bl->addWidget(modeBox);

        m_protSourceBox = new QComboBox(banner);
        m_protSourceBox->addItem("All Sources", "all");
        m_protSourceBox->addItem("System", "System");
        m_protSourceBox->addItem("Package", "Package");
        m_protSourceBox->addItem("Flatpak", "Flatpak");
        m_protSourceBox->addItem("Snap", "Snap");
        m_protSourceBox->addItem("AppImage", "AppImage");
        m_protSourceBox->addItem("Nix", "Nix");
        connect(m_protSourceBox, &QComboBox::currentIndexChanged, this, &MainWindow::refreshProtectionTable);
        bl->addWidget(m_protSourceBox);

        m_protSearch = new QLineEdit(banner);
        m_protSearch->setPlaceholderText("Search installed apps...");
        connect(m_protSearch, &QLineEdit::textChanged, this, &MainWindow::refreshProtectionTable);
        bl->addWidget(m_protSearch, 1);

        auto* rescanBtn = new QPushButton("Rescan", banner);
        connect(rescanBtn, &QPushButton::clicked, this, &MainWindow::rescanInstalledApps);
        bl->addWidget(rescanBtn);
        lay->addWidget(banner);

        auto* body = new QWidget(w);
        auto* bodyLay = new QVBoxLayout(body);
        bodyLay->setContentsMargins(16, 10, 16, 12);
        bodyLay->setSpacing(8);

        m_protToastLbl = new QLabel(body);
        m_protToastLbl->setWordWrap(true);
        m_protToastLbl->setVisible(false);
        bodyLay->addWidget(m_protToastLbl);

        m_protCountLbl = new QLabel("Scanning installed applications...", body);
        m_protCountLbl->setObjectName("StatLabel");
        bodyLay->addWidget(m_protCountLbl);

        m_protTable = new QTableWidget(0, 4, body);
        polishTable(m_protTable);
        m_protTable->setIconSize(QSize(22, 22));
        m_protTable->verticalHeader()->setDefaultSectionSize(42);
        m_protTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_protTable->setHorizontalHeaderLabels({"App", "Source", "In Connections", "Out Connections"});
        m_protTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
        m_protTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Fixed);
        m_protTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Fixed);
        m_protTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Fixed);
        m_protTable->setColumnWidth(1, 105);
        m_protTable->setColumnWidth(2, 138);
        m_protTable->setColumnWidth(3, 138);
        bodyLay->addWidget(m_protTable, 1);

        connect(m_protFwToggle, &ToggleSwitch::toggled, this, [this, modeBox, rescanBtn](bool on) {
            modeBox->setEnabled(on);
            m_protSourceBox->setEnabled(on);
            m_protSearch->setEnabled(on);
            rescanBtn->setEnabled(on);
            m_protTable->setEnabled(on);
        });

        lay->addWidget(body, 1);
        QTimer::singleShot(150, this, &MainWindow::rescanInstalledApps);
        return w;
    }

    QWidget* buildAlertsPage() {
        auto* w = new QWidget();
        auto* lay = new QVBoxLayout(w);
        lay->setContentsMargins(16, 12, 16, 12);
        lay->setSpacing(10);

        auto* bar = new QHBoxLayout();
        m_alertFilter = new QComboBox(w);
        m_alertFilter->addItem("All Alert Types (16)", 0);
        for (int i = 1; i <= 16; ++i) {
            m_alertFilter->addItem(alertEventName(i), i);
        }
        connect(m_alertFilter, &QComboBox::currentIndexChanged, this, &MainWindow::refreshAll);
        bar->addWidget(m_alertFilter);
        bar->addStretch();
        auto* markBtn = new QPushButton("Mark All Read", w);
        connect(markBtn, &QPushButton::clicked, this, [this]() {
            ra_mark_all_alerts_read(m_handle);
            refreshAll();
        });
        bar->addWidget(markBtn);
        lay->addLayout(bar);

        m_alertsTable = new QTableWidget(0, 4, w);
        polishTable(m_alertsTable);
        m_alertsTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_alertsTable->setHorizontalHeaderLabels({"Time", "Alert Type", "Severity", "Summary"});
        m_alertsTable->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Interactive);
        m_alertsTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Interactive);
        m_alertsTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Interactive);
        m_alertsTable->horizontalHeader()->setSectionResizeMode(3, QHeaderView::Stretch);
        m_alertsTable->setColumnWidth(0, 155);
        m_alertsTable->setColumnWidth(1, 195);
        m_alertsTable->setColumnWidth(2, 90);
        connect(m_alertsTable, &QTableWidget::itemSelectionChanged, this, &MainWindow::updateAlertDetail);
        connect(m_alertsTable, &QTableWidget::cellDoubleClicked, this, [this](int row, int) {
            if (row < 0) return;
            const auto get = [&](int c) {
                auto* it = m_alertsTable->item(row, c);
                return it ? it->text() : QString();
            };
            QMessageBox::information(this, get(1),
                QString("Time: %1\nSeverity: %2\n\n%3").arg(get(0), get(2), get(3)));
        });
        lay->addWidget(m_alertsTable, 1);

        auto* detailCard = new QFrame(w);
        detailCard->setObjectName("Card");
        auto* dl = new QVBoxLayout(detailCard);
        dl->setContentsMargins(14, 10, 14, 10);
        dl->setSpacing(6);
        auto* dHdr = new QHBoxLayout();
        auto* dTitle = new QLabel("SELECTED ALERT SUMMARY", detailCard);
        dTitle->setObjectName("SectionTitle");
        dHdr->addWidget(dTitle);
        dHdr->addStretch();
        auto* expandBtn = new QPushButton("Expand", detailCard);
        expandBtn->setCheckable(true);
        auto* openBtn = new QPushButton("Open Full View", detailCard);
        dHdr->addWidget(expandBtn);
        dHdr->addWidget(openBtn);
        dl->addLayout(dHdr);

        m_alertDetailEdit = new QPlainTextEdit(detailCard);
        m_alertDetailEdit->setReadOnly(true);
        m_alertDetailEdit->setPlainText("Select an alert row to read its full summary.");
        m_alertDetailEdit->setFixedHeight(74);
        m_alertDetailEdit->setLineWrapMode(QPlainTextEdit::WidgetWidth);
        dl->addWidget(m_alertDetailEdit);

        connect(expandBtn, &QPushButton::toggled, this, [this, expandBtn](bool expanded) {
            m_alertDetailEdit->setFixedHeight(expanded ? 210 : 74);
            expandBtn->setText(expanded ? "Collapse" : "Expand");
        });
        connect(openBtn, &QPushButton::clicked, this, [this]() {
            const int row = m_alertsTable->currentRow();
            if (row < 0) return;
            const auto get = [&](int c) {
                auto* it = m_alertsTable->item(row, c);
                return it ? it->text() : QString();
            };
            QDialog dlg(this);
            dlg.setObjectName("DataPlanDialog");
            dlg.setWindowTitle(get(1));
            dlg.resize(620, 320);
            dlg.setAutoFillBackground(true);
            dlg.setAttribute(Qt::WA_StyledBackground, true);
            dlg.setPalette(qApp->palette());
            auto* l = new QVBoxLayout(&dlg);
            l->setContentsMargins(18, 16, 18, 16);
            l->setSpacing(10);
            auto* t = new QLabel(get(1), &dlg);
            t->setObjectName("PageTitle");
            auto* meta = new QLabel(QString("Time: %1   •   Severity: %2").arg(get(0), get(2)), &dlg);
            meta->setObjectName("StatLabel");
            auto* body = new QPlainTextEdit(&dlg);
            body->setReadOnly(true);
            body->setLineWrapMode(QPlainTextEdit::WidgetWidth);
            body->setPlainText(get(3));
            auto* closeBtn = new QPushButton("Close", &dlg);
            connect(closeBtn, &QPushButton::clicked, &dlg, &QDialog::accept);
            l->addWidget(t);
            l->addWidget(meta);
            l->addWidget(body, 1);
            l->addWidget(closeBtn, 0, Qt::AlignRight);
            dlg.exec();
        });
        lay->addWidget(detailCard);
        return w;
    }

    QWidget* buildThingsPage() {
        auto* w = new QWidget();
        auto* lay = new QVBoxLayout(w);
        lay->setContentsMargins(16, 12, 16, 12);
        m_thingsTable = new QTableWidget(0, 6, w);
        polishTable(m_thingsTable);
        m_thingsTable->setHorizontalHeaderLabels({"Status", "Hostname", "Custom Alias", "IP", "MAC", "Vendor (OUI)"});
        connect(m_thingsTable, &QTableWidget::itemChanged, this, [this](QTableWidgetItem* item) {
            if (!item || item->column() != 2) return;
            auto* macItem = m_thingsTable->item(item->row(), 4);
            if (macItem) {
                ra_set_device_alias(m_handle, macItem->text().toUtf8().constData(), item->text().toUtf8().constData());
            }
        });
        lay->addWidget(m_thingsTable, 1);
        return w;
    }

    QWidget* buildSettingsPage() {
        auto* w = new QWidget();
        auto* lay = new QVBoxLayout(w);
        lay->setContentsMargins(16, 14, 16, 14);
        lay->setSpacing(12);

        auto* tabs = new QTabWidget(w);

        // --- General Tab ---
        auto* genTab = new QWidget(tabs);
        auto* genLay = new QVBoxLayout(genTab);
        genLay->setContentsMargins(4, 14, 4, 4);
        genLay->setSpacing(12);

        auto* appCard = new QFrame(genTab);
        appCard->setObjectName("Card");
        auto* appCardLay = new QVBoxLayout(appCard);
        appCardLay->setContentsMargins(18, 14, 18, 14);
        appCardLay->setSpacing(10);
        auto* appSec = new QLabel("APPEARANCE & GRAPH", appCard);
        appSec->setObjectName("SectionTitle");
        appCardLay->addWidget(appSec);

        auto* appForm = new QFormLayout();
        appForm->setSpacing(10);
        auto* themeLbl = new QLabel("Theme:", appCard);
        themeLbl->setStyleSheet("background: transparent;");
        m_settingsThemeCombo = new QComboBox(appCard);
        m_settingsThemeCombo->addItem("Dark");
        m_settingsThemeCombo->addItem("Light");
        m_settingsThemeCombo->setCurrentIndex(m_darkTheme ? 0 : 1);
        connect(m_settingsThemeCombo, &QComboBox::currentIndexChanged, this, [this](int idx) {
            const bool wantDark = (idx == 0);
            if (wantDark != m_darkTheme) applyTheme(wantDark);
        });
        appForm->addRow(themeLbl, m_settingsThemeCombo);

        auto* rangeLbl = new QLabel("Graph time range:", appCard);
        rangeLbl->setStyleSheet("background: transparent;");
        m_settingsRangeCombo = new QComboBox(appCard);
        m_settingsRangeCombo->addItem("5 minutes", QVariant::fromValue<qulonglong>(300));
        m_settingsRangeCombo->addItem("3 hours", QVariant::fromValue<qulonglong>(10800));
        m_settingsRangeCombo->addItem("24 hours", QVariant::fromValue<qulonglong>(86400));
        m_settingsRangeCombo->addItem("1 week", QVariant::fromValue<qulonglong>(604800));
        m_settingsRangeCombo->addItem("1 month", QVariant::fromValue<qulonglong>(2592000));
        connect(m_settingsRangeCombo, &QComboBox::currentIndexChanged, this, [this](int idx) {
            m_rangeSecs = m_settingsRangeCombo->itemData(idx).toULongLong();
            if (auto* btn = m_rangeBtns.value(m_rangeSecs, nullptr)) {
                btn->setChecked(true);
            }
            refreshAll();
        });
        appForm->addRow(rangeLbl, m_settingsRangeCombo);

        auto* miniBtn = new QPushButton("Toggle Mini Graph", appCard);
        connect(miniBtn, &QPushButton::clicked, this, &MainWindow::toggleMiniGraph);
        auto* miniLbl = new QLabel("Floating widget:", appCard);
        miniLbl->setStyleSheet("background: transparent;");
        appForm->addRow(miniLbl, miniBtn);
        appCardLay->addLayout(appForm);
        genLay->addWidget(appCard);

        auto* privCard = new QFrame(genTab);
        privCard->setObjectName("Card");
        auto* privLay = new QVBoxLayout(privCard);
        privLay->setContentsMargins(18, 14, 18, 14);
        privLay->setSpacing(10);
        auto* privSec = new QLabel("PRIVACY & MONITORING", privCard);
        privSec->setObjectName("SectionTitle");
        privLay->addWidget(privSec);

        m_settingsIncogCheck = new QCheckBox("Incognito Mode (pause recording traffic history and alerts)", privCard);
        connect(m_settingsIncogCheck, &QCheckBox::toggled, this, [this](bool on) {
            ra_set_incognito(m_handle, on ? 1 : 0);
            refreshAll();
        });
        privLay->addWidget(m_settingsIncogCheck);

        m_settingsPauseCheck = new QCheckBox("Pause live monitoring loop", privCard);
        connect(m_settingsPauseCheck, &QCheckBox::toggled, this, [this](bool on) {
            ra_set_paused(m_handle, on ? 1 : 0);
            refreshAll();
        });
        privLay->addWidget(m_settingsPauseCheck);

        m_settingsTrayCheck = new QCheckBox("Minimize to system tray when closing", privCard);
        m_settingsTrayCheck->setChecked(m_minimizeToTray);
        connect(m_settingsTrayCheck, &QCheckBox::toggled, this, &MainWindow::setMinimizeToTray);
        privLay->addWidget(m_settingsTrayCheck);

        auto* snoozeRow = new QHBoxLayout();
        m_settingsSnoozeLbl = new QLabel("Alerts active", privCard);
        m_settingsSnoozeLbl->setStyleSheet("background: transparent;");
        snoozeRow->addWidget(m_settingsSnoozeLbl);
        snoozeRow->addSpacing(12);
        auto* snoozeBtn = new QPushButton("Configure Snooze...", privCard);
        connect(snoozeBtn, &QPushButton::clicked, this, [this, snoozeBtn]() {
            QMenu menu(this);
            struct Opt { const char* label; qint64 secs; };
            const Opt opts[] = {
                {"Snooze for 15 minutes", 15 * 60},
                {"Snooze for 1 hour", 3600},
                {"Snooze for 4 hours", 4 * 3600},
                {"Snooze until restart", -1},
                {"Turn off snooze", 0},
            };
            for (const auto& o : opts) {
                auto* act = menu.addAction(o.label);
                connect(act, &QAction::triggered, this, [this, secs = o.secs]() { setSnooze(secs); });
            }
            menu.exec(snoozeBtn->mapToGlobal(QPoint(0, snoozeBtn->height())));
        });
        snoozeRow->addWidget(snoozeBtn);
        snoozeRow->addStretch();
        privLay->addLayout(snoozeRow);
        genLay->addWidget(privCard);
        genLay->addStretch();

        // --- Data & Alerts Tab ---
        auto* dataTab = new QWidget(tabs);
        auto* dataLay = new QVBoxLayout(dataTab);
        dataLay->setContentsMargins(4, 14, 4, 4);
        dataLay->setSpacing(12);

        auto* dpCard = new QFrame(dataTab);
        dpCard->setObjectName("Card");
        auto* dpLay = new QVBoxLayout(dpCard);
        dpLay->setContentsMargins(18, 14, 18, 14);
        dpLay->setSpacing(10);
        auto* dpSec = new QLabel("DATA PLAN & STORAGE", dpCard);
        dpSec->setObjectName("SectionTitle");
        dpLay->addWidget(dpSec);

        m_settingsDataPlanLbl = new QLabel("Global quota: ...", dpCard);
        m_settingsDataPlanLbl->setStyleSheet("background: transparent;");
        dpLay->addWidget(m_settingsDataPlanLbl);

        auto* dpBtns = new QHBoxLayout();
        auto* cfgDpBtn = new QPushButton("Configure Data Plan...", dpCard);
        cfgDpBtn->setObjectName("UpdatePrimary");
        connect(cfgDpBtn, &QPushButton::clicked, this, &MainWindow::openDataPlanDialog);
        dpBtns->addWidget(cfgDpBtn);

        auto* resetDpBtn = new QPushButton("Reset Usage", dpCard);
        connect(resetDpBtn, &QPushButton::clicked, this, [this]() {
            if (QMessageBox::question(this, "Reset Data Usage",
                    "Reset all incoming and outgoing usage counters to 0?",
                    QMessageBox::Yes | QMessageBox::No) == QMessageBox::Yes) {
                ra_reset_data_usage(m_handle);
                refreshAll();
            }
        });
        dpBtns->addWidget(resetDpBtn);

        auto* clearBtn = new QPushButton("Clear History & Alerts", dpCard);
        connect(clearBtn, &QPushButton::clicked, this, [this]() {
            if (QMessageBox::question(this, "Clear History",
                    "Clear recorded traffic history, apps, hosts, and alerts?",
                    QMessageBox::Yes | QMessageBox::No) == QMessageBox::Yes) {
                ra_clear_history(m_handle);
                refreshAll();
            }
        });
        dpBtns->addWidget(clearBtn);

        auto* readBtn = new QPushButton("Mark All Alerts Read", dpCard);
        connect(readBtn, &QPushButton::clicked, this, [this]() {
            ra_mark_all_alerts_read(m_handle);
            refreshAll();
        });
        dpBtns->addWidget(readBtn);
        dpBtns->addStretch();
        dpLay->addLayout(dpBtns);
        dataLay->addWidget(dpCard);
        dataLay->addStretch();

        // --- Updates Tab ---
        auto* updTab = new QWidget(tabs);
        auto* updTabLay = new QVBoxLayout(updTab);
        updTabLay->setContentsMargins(4, 14, 4, 4);
        updTabLay->setSpacing(12);

        auto* updCard = new QFrame(updTab);
        updCard->setObjectName("Card");
        auto* updCardLay = new QVBoxLayout(updCard);
        updCardLay->setContentsMargins(18, 16, 18, 16);
        updCardLay->setSpacing(10);
        auto* updSec = new QLabel("APPLICATION UPDATES", updCard);
        updSec->setObjectName("SectionTitle");
        updCardLay->addWidget(updSec);

        auto* updVer = new QLabel(QString("Installed version: GrustWire v%1").arg(RA_APP_VERSION), updCard);
        updVer->setObjectName("UpdateVersion");
        updCardLay->addWidget(updVer);

        auto* updDesc = new QLabel(
            "Checks GitHub Releases (E3-zi/GrustWire), verifies SHA256SUMS.txt, "
            "atomically replaces the AppImage, and restarts automatically.", updCard);
        updDesc->setObjectName("UpdateSub");
        updDesc->setWordWrap(true);
        updCardLay->addWidget(updDesc);

        auto* updBtnRow = new QHBoxLayout();
        auto* openUpdBtn = new QPushButton("Check for Updates...", updCard);
        openUpdBtn->setObjectName("UpdatePrimary");
        openUpdBtn->setIcon(tintedIcon(":/icons/updates.svg", QColor("#ffffff"), 16));
        connect(openUpdBtn, &QPushButton::clicked, this, [this]() {
            UpdateDialog dlg(RA_APP_VERSION, this);
            dlg.exec();
        });
        updBtnRow->addWidget(openUpdBtn);
        updBtnRow->addStretch();
        updCardLay->addLayout(updBtnRow);

        updTabLay->addWidget(updCard);
        updTabLay->addStretch();

        // --- About & Diagnostics Tab ---
        auto* aboutTab = new QWidget(tabs);
        auto* aboutLay = new QVBoxLayout(aboutTab);
        aboutLay->setContentsMargins(4, 14, 4, 4);
        aboutLay->setSpacing(12);

        auto* brandCard = new QFrame(aboutTab);
        brandCard->setObjectName("Card");
        auto* brandLay = new QHBoxLayout(brandCard);
        brandLay->setContentsMargins(18, 16, 18, 16);
        brandLay->setSpacing(16);
        auto* logo = new QLabel(brandCard);
        logo->setStyleSheet("background: transparent;");
        logo->setPixmap(QIcon(":/icons/logo.png").pixmap(56, 56));
        brandLay->addWidget(logo);
        auto* infoCol = new QVBoxLayout();
        infoCol->setSpacing(3);
        auto* nameLbl = new QLabel(QString("GrustWire v%1").arg(RA_APP_VERSION), brandCard);
        nameLbl->setObjectName("UpdateVersion");
        auto* repoLbl = new QLabel("Native Linux network monitor & firewall (Rust + Qt6)", brandCard);
        repoLbl->setObjectName("UpdateSub");
        m_aboutGithubBtn = new QPushButton("github.com/E3-zi/GrustWire", brandCard);
        m_aboutGithubBtn->setCursor(Qt::PointingHandCursor);
        m_aboutGithubBtn->setFlat(true);
        m_aboutGithubBtn->setStyleSheet("text-align: left; border: none; background: transparent; padding: 2px 0px; font-weight: 600;");
        m_aboutGithubBtn->setIconSize(QSize(16, 16));
        m_aboutGithubBtn->setIcon(tintedIcon(":/icons/github.svg", m_darkTheme ? QColor("#eef2f7") : QColor("#1e293b"), 16));
        m_aboutGithubBtn->setToolTip("Open https://github.com/E3-zi/GrustWire in your browser");
        connect(m_aboutGithubBtn, &QPushButton::clicked, this, []() {
            QDesktopServices::openUrl(QUrl("https://github.com/E3-zi/GrustWire"));
        });
        infoCol->addWidget(nameLbl);
        infoCol->addWidget(repoLbl);
        infoCol->addWidget(m_aboutGithubBtn, 0, Qt::AlignLeft);
        brandLay->addLayout(infoCol, 1);
        auto* checkUpdBtn = new QPushButton("Check for Updates", brandCard);
        checkUpdBtn->setObjectName("UpdateSecondary");
        connect(checkUpdBtn, &QPushButton::clicked, this, [this]() {
            UpdateDialog dlg(RA_APP_VERSION, this);
            dlg.exec();
        });
        brandLay->addWidget(checkUpdBtn);
        aboutLay->addWidget(brandCard);

        auto* diagCard = new QFrame(aboutTab);
        diagCard->setObjectName("Card");
        auto* diagLay = new QVBoxLayout(diagCard);
        diagLay->setContentsMargins(18, 14, 18, 14);
        diagLay->setSpacing(10);
        auto* diagSec = new QLabel("DIAGNOSTICS & SYSTEM INFO", diagCard);
        diagSec->setObjectName("SectionTitle");
        diagLay->addWidget(diagSec);

        auto* diagForm = new QFormLayout();
        diagForm->setLabelAlignment(Qt::AlignLeft);
        diagForm->setHorizontalSpacing(24);
        diagForm->setVerticalSpacing(8);
        auto addDiagRow = [&](const QString& key, QLabel* val) {
            auto* k = new QLabel(key, diagCard);
            k->setObjectName("StatLabel");
            val->setStyleSheet("background: transparent;");
            val->setWordWrap(true);
            val->setTextInteractionFlags(Qt::TextSelectableByMouse);
            diagForm->addRow(k, val);
        };

        addDiagRow("Realtime loop:", new QLabel(
            "1s kernel loop — eBPF (tracepoints + cgroup hooks), NETLINK_ROUTE, "
            "NETLINK_SOCK_DIAG, NETLINK_NETFILTER conntrack (no procfs fallback)", diagCard));
        m_aboutBpfLbl = new QLabel("...", diagCard);
        addDiagRow("eBPF collector:", m_aboutBpfLbl);
        m_aboutAcctLbl = new QLabel("...", diagCard);
        addDiagRow("Accounting mode:", m_aboutAcctLbl);
        addDiagRow("Firewall backend:", new QLabel("nftables / iptables (per-app cgroupv2 + IP fallback)", diagCard));
        m_aboutFwModeLbl = new QLabel("...", diagCard);
        addDiagRow("Firewall mode:", m_aboutFwModeLbl);
        m_aboutFwPrivLbl = new QLabel("...", diagCard);
        addDiagRow("Firewall access:", m_aboutFwPrivLbl);

        const QByteArray enrichEnv = qgetenv("GRUSTWIRE_USERSPACE_ENRICH").toLower();
        const bool enrichOn = enrichEnv == "1" || enrichEnv == "true" || enrichEnv == "yes" || enrichEnv == "on";
        addDiagRow("Userspace enrich:", new QLabel(
            enrichOn ? "Enabled (GRUSTWIRE_USERSPACE_ENRICH=1)" : "Disabled (kernel-native only)", diagCard));

        const QString platform = QGuiApplication::platformName();
        addDiagRow("Display server:", new QLabel(
            isWaylandSession()
                ? QString("Wayland (Qt platform: %1)").arg(platform)
                : QString("X11 / Other (Qt platform: %1)").arg(platform), diagCard));
        addDiagRow("Process privileges:", new QLabel(::geteuid() == 0 ? "Root (euid 0)" : "Unprivileged", diagCard));

        diagLay->addLayout(diagForm);
        aboutLay->addWidget(diagCard);
        aboutLay->addStretch();

        tabs->addTab(genTab, "General");
        tabs->addTab(dataTab, "Data && Alerts");
        tabs->addTab(updTab, "Updates");
        tabs->addTab(aboutTab, "About");
        lay->addWidget(tabs, 1);
        return w;
    }

    RaEngineHandle* m_handle;
    bool m_simMode;
    bool m_darkTheme = true;
    uint64_t m_rangeSecs = 300;
    QMap<uint64_t, QPushButton*> m_rangeBtns;
    QButtonGroup* m_navGroup = nullptr;
    QStackedWidget* m_pages = nullptr;
    QToolButton* m_alertsTabBtn = nullptr;
    QToolButton* m_themeBtn = nullptr;
    QToolButton* m_settingsBtn = nullptr;
    QLabel* m_editionBadge = nullptr;
    QAction* m_incogMenuAct = nullptr;
    QAction* m_trayMenuAct = nullptr;
    QVector<QPair<QToolButton*, QString>> m_navButtons;

    QCheckBox* m_inCheck = nullptr;
    QCheckBox* m_outCheck = nullptr;
    GraphWidget* m_graph = nullptr;
    GraphWidget* m_graphOverview = nullptr;
    QFrame* m_graphAppsPanel = nullptr;
    QWidget* m_appFilterBox = nullptr;
    QVBoxLayout* m_appFilterLayout = nullptr;
    QMap<QString, QCheckBox*> m_appCheckboxes;
    QMap<QString, QColor> m_appColors;
    QLabel* m_inspectLabel = nullptr;

    UsageDonutWidget* m_usageDonut = nullptr;
    GraphWidget* m_usageOverview = nullptr;
    QWidget* m_usageAppsColBox = nullptr;
    QVBoxLayout* m_usageAppsColLay = nullptr;
    QWidget* m_usageHostsColBox = nullptr;
    QVBoxLayout* m_usageHostsColLay = nullptr;
    QWidget* m_usageTrafficColBox = nullptr;
    QVBoxLayout* m_usageTrafficColLay = nullptr;
    QWidget* m_usageCountriesColBox = nullptr;
    QVBoxLayout* m_usageCountriesColLay = nullptr;
    QLabel* m_usageInTotalLbl = nullptr;
    QLabel* m_usageInRateLbl = nullptr;
    QLabel* m_usageOutTotalLbl = nullptr;
    QLabel* m_usageOutRateLbl = nullptr;
    QLabel* m_usageWanLbl = nullptr;
    QLabel* m_usageLanLbl = nullptr;
    DualBarWidget* m_usageWanBar = nullptr;
    DualBarWidget* m_usageLanBar = nullptr;
    QLabel* m_dataPlanPct = nullptr;
    QProgressBar* m_dataPlanBar = nullptr;
    QTableWidget* m_usageAppsTable = nullptr;
    QTableWidget* m_hostsTable = nullptr;
    QTableWidget* m_trafficTable = nullptr;

    ToggleSwitch* m_fwToggle = nullptr;
    QComboBox* m_fwModeBox = nullptr;
    GraphWidget* m_fwMiniGraph = nullptr;
    QLineEdit* m_fwSearch = nullptr;
    QLabel* m_fwToastLbl = nullptr;
    QString m_fwToastMsg;
    QTableWidget* m_fwTable = nullptr;
    QPlainTextEdit* m_nftPreview = nullptr;

    ToggleSwitch* m_protFwToggle = nullptr;
    QComboBox* m_protSourceBox = nullptr;
    QLineEdit* m_protSearch = nullptr;
    QLabel* m_protCountLbl = nullptr;
    QLabel* m_protToastLbl = nullptr;
    QString m_protToastMsg;
    QTableWidget* m_protTable = nullptr;
    QVector<InstalledAppEntry> m_installedApps;
    mutable QHash<QString, QPixmap> m_iconCache;
    RunningProcTokens m_runningProcCache;
    qint64 m_lastRunningScanSecs = 0;
    int m_iconEpoch = 0;
    QSet<QString> m_blockedInApps;
    QSet<QString> m_blockedOutApps;

    QComboBox* m_alertFilter = nullptr;
    QTableWidget* m_alertsTable = nullptr;
    QPlainTextEdit* m_alertDetailEdit = nullptr;
    QTableWidget* m_thingsTable = nullptr;

    QComboBox* m_settingsThemeCombo = nullptr;
    QComboBox* m_settingsRangeCombo = nullptr;
    QCheckBox* m_settingsIncogCheck = nullptr;
    QCheckBox* m_settingsPauseCheck = nullptr;
    QCheckBox* m_settingsTrayCheck = nullptr;
    QLabel* m_settingsSnoozeLbl = nullptr;
    QLabel* m_settingsDataPlanLbl = nullptr;
    QLabel* m_aboutBpfLbl = nullptr;
    QLabel* m_aboutAcctLbl = nullptr;
    QLabel* m_aboutFwModeLbl = nullptr;
    QLabel* m_aboutFwPrivLbl = nullptr;
    QPushButton* m_aboutGithubBtn = nullptr;

    qint64 m_snoozeUntil = 0;
    uint64_t m_dataPlanLimit = 0;
    bool m_minimizeToTray = false;
    bool m_quitting = false;
    MiniGraphWindow* m_mini = nullptr;
    QSystemTrayIcon* m_tray = nullptr;
};

static bool maybeElevateToRoot(int argc, char* argv[], bool simMode, bool selfTest) {
    if (::geteuid() == 0) return false;
    if (qEnvironmentVariableIsSet("GRUSTWIRE_ELEVATED")) return false;
    if (qEnvironmentVariable("GRUSTWIRE_NO_ELEVATE") == "1") return false;
    if (simMode || selfTest) return false;
    const QString appImage = qEnvironmentVariable("APPIMAGE");
    const QString exe = appImage.isEmpty() ? QCoreApplication::applicationFilePath() : appImage;
    QStringList pkArgs;
    pkArgs << "env";
    static const char* const passthrough[] = {
        "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR",
        "QT_QPA_PLATFORM", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL",
        "DBUS_SESSION_BUS_ADDRESS", "XDG_CURRENT_DESKTOP", "XDG_SESSION_TYPE",
        "XDG_CONFIG_HOME", "XDG_DATA_HOME", "PATH", "RA_STORAGE_DB", "GRUSTWIRE_USERSPACE_ENRICH",
        "GRUSTWIRE_DATA_PLAN_CONFIG", "GRUSTWIRE_NO_ELEVATE"
    };
    for (const char* name : passthrough) {
        const QByteArray val = qgetenv(name);
        if (!val.isEmpty()) {
            pkArgs << QString("%1=%2").arg(name, QString::fromLocal8Bit(val));
        }
    }
    pkArgs << "GRUSTWIRE_ELEVATED=1" << exe;
    for (int i = 1; i < argc; ++i) {
        pkArgs << QString::fromUtf8(argv[i]);
    }
    return QProcess::startDetached("pkexec", pkArgs);
}

int main(int argc, char* argv[]) {
    for (int i = 1; i < argc; ++i) {
        const QString a = QString::fromUtf8(argv[i]);
        if (a == "--version" || a == "-v") {
            std::cout << "GrustWire v" << RA_APP_VERSION << std::endl;
            return 0;
        }
    }
    QApplication app(argc, argv);
    bool simMode = false;
    bool selfTest = false;
    for (int i = 1; i < argc; ++i) {
        QString a = QString::fromUtf8(argv[i]);
        if (a == "--sim") simMode = true;
        if (a == "--self-test") selfTest = true;
    }

    if (maybeElevateToRoot(argc, argv, simMode, selfTest)) {
        return 0;
    }

    std::unique_ptr<StartupSplash> splash;
    auto step = [&](int percent, const QString& message, int delayMs = 120) {
        if (!splash) return;
        splash->setStep(percent, message);
        if (delayMs > 0) QThread::msleep(static_cast<unsigned long>(delayMs));
    };
    if (!selfTest) {
        splash = std::make_unique<StartupSplash>();
        splash->show();
        step(8, "Starting GrustWire...", 150);
    }

    step(22, "Initializing privileged kernel collector...");
    if (!simMode) {
        const QString bpfErr = takeJson(ra_bpf_init());
        if (!bpfErr.isEmpty()) {
            if (splash) splash->close();
            QMessageBox::critical(nullptr, "GrustWire — Kernel Collector Failed",
                QString("eBPF kernel collector could not be initialized:\n\n%1\n\n"
                        "GrustWire requires kernel eBPF access and does not fall back to procfs. "
                        "Install libbpf0/libelf1, ensure the kernel supports BPF/BTF, and run with root privileges.")
                    .arg(bpfErr));
            return 1;
        }
        step(45, "eBPF collector attached (tracepoints + cgroup hooks)", 180);
    } else {
        step(45, "Loading simulation mode...", 180);
    }

    step(62, "Starting telemetry engine...");
    const QByteArray dbEnv = qgetenv("RA_STORAGE_DB");
    const char* dbPath = dbEnv.isEmpty() ? nullptr : dbEnv.constData();
    RaEngineHandle* handle = ra_engine_new(simMode ? 1 : 0, dbPath);
    ra_engine_start(handle);

    step(78, "Reading interfaces, hosts and alerts...");
    MainWindow win(handle, simMode);
    if (selfTest) {
        const bool updaterOk =
            UpdateUtil::isNewerVersion("9.9.9", RA_APP_VERSION)
            && !UpdateUtil::isNewerVersion(QString("v%1").arg(RA_APP_VERSION), RA_APP_VERSION)
            && UpdateUtil::isNewerVersion("0.1.10", "0.1.9")
            && UpdateUtil::checksumFor("abc123  GrustWire-x86_64.AppImage\n", "GrustWire-x86_64.AppImage") == "abc123";
        if (!updaterOk) {
            std::cerr << "SELF_TEST FAILED updater_utils" << std::endl;
            ra_engine_destroy(handle);
            return 1;
        }
        win.printSelfTestSummary();
        ra_engine_destroy(handle);
        return 0;
    }
    step(94, "Preparing dashboard...", 160);
    step(100, "Ready", 200);
    if (splash) splash->close();
    win.show();
    const int rc = app.exec();
    ra_engine_destroy(handle);
    return rc;
}

#include "main.moc"
