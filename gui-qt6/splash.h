#pragma once

#include <QWidget>

class QLabel;
class QProgressBar;

class StartupSplash : public QWidget {
    Q_OBJECT
public:
    explicit StartupSplash(QWidget* parent = nullptr);
    void setStep(int percent, const QString& message);

private:
    QProgressBar* m_bar = nullptr;
    QLabel* m_status = nullptr;
};
