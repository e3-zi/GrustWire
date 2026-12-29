#pragma once

#include <QDialog>
#include <QCryptographicHash>
#include <QNetworkAccessManager>

class QFile;
class QLabel;
class QNetworkReply;
class QPushButton;

namespace UpdateUtil {
QString cleanVersion(QString v);
bool isNewerVersion(const QString& latest, const QString& current);
QString checksumFor(const QString& sumsFile, const QString& fileName);
}

class UpdateDialog : public QDialog {
    Q_OBJECT
public:
    explicit UpdateDialog(const QString& currentVersion, QWidget* parent = nullptr);
    ~UpdateDialog() override;

protected:
    void reject() override;

private:
    enum class Mode { Idle, Check, Sums, AppImage };

    void startCheck(bool autoDownload);
    void startDownload();
    void startAppDownload();
    void finishCheck(QNetworkReply* reply);
    void finishSums(QNetworkReply* reply);
    void finishApp(QNetworkReply* reply);
    bool appendChunk(const QByteArray& data);
    void cleanupTransfer();
    void fail(const QString& message);
    void setBusy(bool busy);
    void setStatus(const QString& text);

    QString m_currentVersion;
    QString m_appImagePath;
    QString m_latestVersion;
    QString m_appUrl;
    QString m_sumsUrl;
    QString m_appFileName;
    QString m_expectedSha;
    qint64 m_expectedSize = 0;
    qint64 m_written = 0;
    bool m_autoDownload = false;
    bool m_writeError = false;
    Mode m_mode = Mode::Idle;

    QNetworkAccessManager* m_nam = nullptr;
    QNetworkReply* m_reply = nullptr;
    QFile* m_file = nullptr;
    QCryptographicHash m_hash{QCryptographicHash::Sha256};
    QString m_tempPath;

    QLabel* m_status = nullptr;
    QPushButton* m_checkBtn = nullptr;
    QPushButton* m_updateBtn = nullptr;
};
