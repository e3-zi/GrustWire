#include "updater.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QProcess>
#include <QProcessEnvironment>
#include <QPushButton>
#include <QUrl>
#include <QVBoxLayout>
#include <QVersionNumber>
#include <cerrno>
#include <sys/stat.h>
#include <unistd.h>
#include <cstdio>
#include <cstring>

#ifndef RA_APP_VERSION
#define RA_APP_VERSION "0.0.0"
#endif

namespace {
const char* kRepo = "E3-zi/GrustWire";
const char* kAppAssetName = "GrustWire-x86_64.AppImage";
const char* kSumsAssetName = "SHA256SUMS.txt";

QNetworkRequest githubRequest(const QUrl& url) {
    QNetworkRequest req(url);
    req.setRawHeader("User-Agent", QByteArray("GrustWire/") + RA_APP_VERSION);
    req.setRawHeader("Accept", "application/vnd.github+json");
    req.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::NoLessSafeRedirectPolicy);
    return req;
}

bool launchRestartedApp(const QString& appImagePath) {
    // Do not inherit the old AppImage mount's library/plugin paths, and delay
    // slightly so the old process exits and unmounts before the new one starts.
    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    env.remove("LD_LIBRARY_PATH");
    env.remove("QT_PLUGIN_PATH");
    env.remove("QT_QPA_PLATFORM_PLUGIN_PATH");
    env.remove("APPDIR");
    env.remove("APPIMAGE");
    env.insert("GRUSTWIRE_ELEVATED", "1");
    QProcess proc;
    proc.setProgram("/bin/sh");
    proc.setArguments({"-c", "sleep 1; exec \"$1\"", "grustwire-restart", appImagePath});
    proc.setProcessEnvironment(env);
    proc.setWorkingDirectory(QDir::homePath());
    return proc.startDetached();
}
}

QString UpdateUtil::cleanVersion(QString v) {
    v = v.trimmed();
    if (v.startsWith('v') || v.startsWith('V')) v.remove(0, 1);
    return v;
}

bool UpdateUtil::isNewerVersion(const QString& latest, const QString& current) {
    const QVersionNumber l = QVersionNumber::fromString(cleanVersion(latest));
    const QVersionNumber c = QVersionNumber::fromString(cleanVersion(current));
    if (l.isNull() || c.isNull()) return false;
    return QVersionNumber::compare(l, c) > 0;
}

QString UpdateUtil::checksumFor(const QString& sumsFile, const QString& fileName) {
    for (const QString& raw : sumsFile.split('\n')) {
        const QStringList parts = raw.simplified().split(' ');
        if (parts.size() < 2) continue;
        QString name = parts.last();
        if (name.startsWith('*')) name.remove(0, 1);
        if (name == fileName) return parts.first();
    }
    return QString();
}

UpdateDialog::UpdateDialog(const QString& currentVersion, QWidget* parent)
    : QDialog(parent), m_currentVersion(currentVersion) {
    m_appImagePath = qEnvironmentVariable("APPIMAGE");
    if (!m_appImagePath.isEmpty()) m_appImagePath = QFileInfo(m_appImagePath).absoluteFilePath();

    setWindowTitle("Application Updates");
    setModal(true);
    setMinimumWidth(640);
    setSizeGripEnabled(false);
    setAutoFillBackground(true);
    setAttribute(Qt::WA_StyledBackground, true);
    if (parent) setPalette(parent->palette());

    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 22, 24, 24);
    root->setSpacing(6);

    auto* title = new QLabel("Application Updates", this);
    title->setObjectName("PageTitle");
    auto* subtitle = new QLabel("Check GitHub Releases, update the AppImage atomically, and restart automatically", this);
    subtitle->setObjectName("UpdateSub");
    subtitle->setWordWrap(true);
    root->addWidget(title);
    root->addWidget(subtitle);
    root->addSpacing(12);

    auto* card = new QFrame(this);
    card->setObjectName("UpdateCard");
    auto* cardLay = new QVBoxLayout(card);
    cardLay->setContentsMargins(18, 16, 18, 18);
    cardLay->setSpacing(4);

    auto* version = new QLabel(QString("Installed Version: v%1").arg(UpdateUtil::cleanVersion(m_currentVersion)), card);
    version->setObjectName("UpdateVersion");
    auto* kind = new QLabel(m_appImagePath.isEmpty()
            ? "Development build (AppImage auto-update unavailable)"
            : "AppImage (auto-update supported)", card);
    kind->setObjectName("UpdateSub");
    cardLay->addWidget(version);
    cardLay->addWidget(kind);
    cardLay->addSpacing(10);

    auto* sep = new QFrame(card);
    sep->setObjectName("UpdateSep");
    sep->setFrameShape(QFrame::HLine);
    sep->setFixedHeight(1);
    cardLay->addWidget(sep);
    cardLay->addSpacing(12);

    auto* row = new QHBoxLayout();
    row->setSpacing(10);
    auto* statusCol = new QVBoxLayout();
    statusCol->setSpacing(4);
    auto* statusTitle = new QLabel("Update Status", card);
    statusTitle->setObjectName("UpdateStatusTitle");
    m_status = new QLabel("Click Check for Updates to query the latest release.", card);
    m_status->setObjectName("UpdateStatusText");
    m_status->setWordWrap(true);
    m_status->setMinimumWidth(250);
    statusCol->addWidget(statusTitle);
    statusCol->addWidget(m_status);
    row->addLayout(statusCol, 1);

    m_checkBtn = new QPushButton("Check for Updates", card);
    m_checkBtn->setObjectName("UpdateSecondary");
    m_checkBtn->setMinimumHeight(38);
    m_updateBtn = new QPushButton("Update && Restart", card);
    m_updateBtn->setObjectName("UpdatePrimary");
    m_updateBtn->setMinimumHeight(38);
    m_updateBtn->setEnabled(!m_appImagePath.isEmpty());
    row->addWidget(m_checkBtn, 0, Qt::AlignVCenter);
    row->addWidget(m_updateBtn, 0, Qt::AlignVCenter);
    cardLay->addLayout(row);
    root->addWidget(card);

    m_nam = new QNetworkAccessManager(this);
    connect(m_checkBtn, &QPushButton::clicked, this, [this]() { startCheck(false); });
    connect(m_updateBtn, &QPushButton::clicked, this, [this]() {
        if (m_mode != Mode::Idle) return;
        if (m_appUrl.isEmpty() || m_sumsUrl.isEmpty()) {
            startCheck(true);
        } else {
            startDownload();
        }
    });
}

UpdateDialog::~UpdateDialog() {
    cleanupTransfer();
}

void UpdateDialog::reject() {
    cleanupTransfer();
    QDialog::reject();
}

void UpdateDialog::setStatus(const QString& text) {
    m_status->setText(text);
}

void UpdateDialog::setBusy(bool busy) {
    m_checkBtn->setEnabled(!busy);
    m_updateBtn->setEnabled(!busy && !m_appImagePath.isEmpty());
}

void UpdateDialog::cleanupTransfer() {
    if (m_reply) {
        m_reply->disconnect(this);
        m_reply->abort();
        m_reply->deleteLater();
        m_reply = nullptr;
    }
    if (m_file) {
        if (m_file->isOpen()) m_file->close();
        m_file->deleteLater();
        m_file = nullptr;
    }
    if (!m_tempPath.isEmpty()) {
        QFile::remove(m_tempPath);
        m_tempPath.clear();
    }
    m_mode = Mode::Idle;
}

void UpdateDialog::fail(const QString& message) {
    cleanupTransfer();
    setBusy(false);
    setStatus(message);
}

void UpdateDialog::startCheck(bool autoDownload) {
    if (m_mode != Mode::Idle) return;
    m_autoDownload = autoDownload;
    m_mode = Mode::Check;
    m_appUrl.clear();
    m_sumsUrl.clear();
    m_appFileName.clear();
    setBusy(true);
    setStatus("Checking GitHub Releases for the latest version...");
    const QUrl url(QString("https://api.github.com/repos/%1/releases/latest").arg(kRepo));
    m_reply = m_nam->get(githubRequest(url));
    connect(m_reply, &QNetworkReply::finished, this, [this]() {
        finishCheck(m_reply);
    });
}

void UpdateDialog::finishCheck(QNetworkReply* reply) {
    if (!reply || reply != m_reply) return;
    m_reply = nullptr;
    reply->deleteLater();
    const auto err = reply->error();
    const QString errStr = reply->errorString();
    const QByteArray body = reply->readAll();
    m_mode = Mode::Idle;
    if (err != QNetworkReply::NoError) {
        fail("Check failed: " + errStr);
        return;
    }

    const auto doc = QJsonDocument::fromJson(body);
    if (!doc.isObject()) {
        fail("Could not parse the GitHub release response.");
        return;
    }
    const auto obj = doc.object();
    const QString tag = obj["tag_name"].toString();
    if (tag.isEmpty()) {
        fail("GitHub release has no version tag.");
        return;
    }
    const QString latest = UpdateUtil::cleanVersion(tag);
    m_latestVersion = latest;

    const auto assets = obj["assets"].toArray();
    for (const auto& v : assets) {
        const auto a = v.toObject();
        const QString name = a["name"].toString();
        if (name == kAppAssetName || (m_appFileName.isEmpty() && name.endsWith(".AppImage"))) {
            m_appFileName = name;
            m_appUrl = a["browser_download_url"].toString();
            m_expectedSize = a["size"].toInteger();
        } else if (name == kSumsAssetName) {
            m_sumsUrl = a["browser_download_url"].toString();
        }
    }

    if (!UpdateUtil::isNewerVersion(latest, m_currentVersion)) {
        m_appUrl.clear();
        m_sumsUrl.clear();
        m_appFileName.clear();
        m_expectedSize = 0;
        setBusy(false);
        m_updateBtn->setEnabled(false);
        setStatus(QString("You are running the latest version (v%1).").arg(UpdateUtil::cleanVersion(m_currentVersion)));
        return;
    }

    if (m_appImagePath.isEmpty()) {
        setBusy(false);
        setStatus(QString("v%1 is available. Auto-update requires the AppImage build.").arg(latest));
        return;
    }
    if (m_appUrl.isEmpty() || m_sumsUrl.isEmpty()) {
        fail(QString("v%1 is available, but the release is missing the AppImage or SHA256SUMS.txt asset.").arg(latest));
        return;
    }

    setStatus(QString("Update available: v%1 (installed v%2).")
        .arg(latest, UpdateUtil::cleanVersion(m_currentVersion)));
    setBusy(false);
    if (m_autoDownload) startDownload();
}

void UpdateDialog::startDownload() {
    if (m_mode != Mode::Idle || m_appImagePath.isEmpty()) return;
    m_expectedSha.clear();
    m_writeError = false;
    m_written = 0;
    m_tempPath = m_appImagePath + ".update.tmp";
    QFile::remove(m_tempPath);
    m_mode = Mode::Sums;
    setBusy(true);
    setStatus(QString("Fetching checksum for v%1...").arg(m_latestVersion));
    m_reply = m_nam->get(githubRequest(QUrl(m_sumsUrl)));
    connect(m_reply, &QNetworkReply::finished, this, [this]() {
        finishSums(m_reply);
    });
}

void UpdateDialog::finishSums(QNetworkReply* reply) {
    if (!reply || reply != m_reply) return;
    m_reply = nullptr;
    reply->deleteLater();
    const auto err = reply->error();
    const QString errStr = reply->errorString();
    const QByteArray body = reply->readAll();
    m_mode = Mode::Idle;
    if (err != QNetworkReply::NoError) {
        fail("Checksum download failed: " + errStr);
        return;
    }
    m_expectedSha = UpdateUtil::checksumFor(QString::fromUtf8(body), m_appFileName);
    if (m_expectedSha.isEmpty()) {
        fail(QString("%1 has no SHA-256 entry for %2.").arg(kSumsAssetName, m_appFileName));
        return;
    }
    startAppDownload();
}

void UpdateDialog::startAppDownload() {
    m_file = new QFile(m_tempPath, this);
    if (!m_file->open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        fail("Could not create the update temp file: " + m_file->errorString());
        return;
    }
    m_hash.reset();
    m_written = 0;
    m_writeError = false;
    m_mode = Mode::AppImage;
    setBusy(true);
    setStatus(QString("Downloading v%1...").arg(m_latestVersion));

    m_reply = m_nam->get(githubRequest(QUrl(m_appUrl)));
    connect(m_reply, &QNetworkReply::readyRead, this, [this]() {
        if (!m_reply || !appendChunk(m_reply->readAll())) {
            m_writeError = true;
            if (m_reply) m_reply->abort();
        }
    });
    connect(m_reply, &QNetworkReply::downloadProgress, this, [this](qint64 received, qint64 total) {
        if (m_mode != Mode::AppImage) return;
        if (total > 0) {
            setStatus(QString("Downloading v%1... %2%").arg(m_latestVersion).arg((received * 100) / total));
        } else {
            setStatus(QString("Downloading v%1... %2 MB").arg(m_latestVersion).arg(received / 1048576.0, 0, 'f', 1));
        }
    });
    connect(m_reply, &QNetworkReply::finished, this, [this]() {
        finishApp(m_reply);
    });
}

bool UpdateDialog::appendChunk(const QByteArray& data) {
    if (data.isEmpty()) return true;
    if (!m_file || m_file->write(data) != data.size()) return false;
    m_hash.addData(data);
    m_written += data.size();
    return true;
}

void UpdateDialog::finishApp(QNetworkReply* reply) {
    if (!reply || reply != m_reply) return;
    const QByteArray tail = reply->readAll();
    if (!tail.isEmpty() && !appendChunk(tail)) m_writeError = true;
    m_reply = nullptr;
    reply->deleteLater();
    const auto err = reply->error();
    const QString errStr = reply->errorString();
    m_mode = Mode::Idle;

    if (m_writeError) {
        fail("Could not write the update file.");
        return;
    }
    if (err != QNetworkReply::NoError) {
        fail("Download failed: " + errStr);
        return;
    }
    if (m_file) {
        m_file->flush();
        if (m_file->error() != QFileDevice::NoError) {
            fail("Could not write the update file: " + m_file->errorString());
            return;
        }
        m_file->close();
    }
    if (m_expectedSize > 0 && m_written != m_expectedSize) {
        fail(QString("Download size mismatch (%1 of %2 bytes).").arg(m_written).arg(m_expectedSize));
        return;
    }
    const QString actual = QString::fromLatin1(m_hash.result().toHex());
    if (actual.compare(m_expectedSha, Qt::CaseInsensitive) != 0) {
        fail("Checksum mismatch. Update aborted, installed AppImage was not modified.");
        return;
    }

    const QFileDevice::Permissions perms =
        QFile::permissions(m_appImagePath)
        | QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner
        | QFileDevice::ReadGroup | QFileDevice::ExeGroup
        | QFileDevice::ReadOther | QFileDevice::ExeOther;
    if (!QFile::setPermissions(m_tempPath, perms)) {
        fail("Could not mark the downloaded AppImage as executable.");
        return;
    }
    const QByteArray from = QFile::encodeName(m_tempPath);
    const QByteArray to = QFile::encodeName(m_appImagePath);
    // When updating from an elevated process, keep the AppImage owned by its original user.
    if (::geteuid() == 0) {
        struct stat st {};
        if (::stat(to.constData(), &st) == 0) {
            const int chown_rc = ::chown(from.constData(), st.st_uid, st.st_gid);
            (void)chown_rc;
        }
    }
    if (::rename(from.constData(), to.constData()) != 0) {
        fail(QString("Atomic replace failed: %1").arg(QString::fromLocal8Bit(std::strerror(errno))));
        return;
    }

    if (m_file) {
        m_file->deleteLater();
        m_file = nullptr;
    }
    m_tempPath.clear();
    setStatus(QString("Updated to v%1. Restarting...").arg(m_latestVersion));
    m_checkBtn->setEnabled(false);
    m_updateBtn->setEnabled(false);
    if (!launchRestartedApp(m_appImagePath)) {
        setStatus(QString("Updated to v%1. Could not launch the new version; please reopen GrustWire.").arg(m_latestVersion));
        setBusy(false);
        return;
    }
    accept();
    QCoreApplication::quit();
}
