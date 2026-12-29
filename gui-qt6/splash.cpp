#include "splash.h"

#include <QCoreApplication>
#include <QEventLoop>
#include <QFrame>
#include <QLabel>
#include <QPixmap>
#include <QProgressBar>
#include <QVBoxLayout>

#ifndef RA_APP_VERSION
#define RA_APP_VERSION "0.0.0"
#endif

StartupSplash::StartupSplash(QWidget* parent) : QWidget(parent) {
    setWindowFlags(Qt::SplashScreen | Qt::FramelessWindowHint | Qt::WindowStaysOnTopHint);
    setFixedSize(520, 320);
    setStyleSheet(R"(
        StartupSplash {
            background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
                stop:0 rgba(16, 26, 42, 245),
                stop:0.5 rgba(20, 32, 49, 245),
                stop:1 rgba(28, 22, 44, 245));
            border: 1px solid rgba(255, 255, 255, 42);
            border-radius: 16px;
        }
        QLabel#SplashLogoBox {
            background: transparent;
            border: none;
        }
        QLabel#SplashTitle { color: #f4f7fb; font-size: 24px; font-weight: 800; background: transparent; }
        QLabel#SplashSub { color: #9db2c9; font-size: 12px; background: transparent; }
        QLabel#SplashStatus { color: #c7d6e6; font-size: 12px; background: transparent; }
        QLabel#SplashVersion { color: #7890aa; font-size: 11px; background: transparent; }
        QProgressBar {
            background-color: rgba(255, 255, 255, 20);
            border: 1px solid rgba(255, 255, 255, 22);
            border-radius: 5px;
            height: 8px;
        }
        QProgressBar::chunk {
            background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #4fa3f7, stop:1 #4ec2c4);
            border-radius: 4px;
        }
    )");

    auto* lay = new QVBoxLayout(this);
    lay->setContentsMargins(34, 28, 34, 24);
    lay->setSpacing(6);

    auto* logo = new QLabel(this);
    logo->setObjectName("SplashLogoBox");
    logo->setFixedSize(96, 96);
    logo->setAlignment(Qt::AlignCenter);
    logo->setPixmap(QPixmap(":/icons/logo.png").scaled(96, 96, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    lay->addWidget(logo, 0, Qt::AlignHCenter);

    auto* title = new QLabel("GrustWire", this);
    title->setObjectName("SplashTitle");
    title->setAlignment(Qt::AlignCenter);
    lay->addWidget(title);

    auto* sub = new QLabel("Kernel-native network monitor & firewall", this);
    sub->setObjectName("SplashSub");
    sub->setAlignment(Qt::AlignCenter);
    lay->addWidget(sub);
    lay->addSpacing(18);

    m_status = new QLabel("Starting...", this);
    m_status->setObjectName("SplashStatus");
    lay->addWidget(m_status);

    m_bar = new QProgressBar(this);
    m_bar->setTextVisible(false);
    m_bar->setRange(0, 100);
    m_bar->setValue(0);
    m_bar->setFixedHeight(8);
    lay->addWidget(m_bar);

    auto* version = new QLabel(QString("v%1  •  E3-zi/GrustWire").arg(RA_APP_VERSION), this);
    version->setObjectName("SplashVersion");
    version->setAlignment(Qt::AlignRight);
    lay->addWidget(version);
}

void StartupSplash::setStep(int percent, const QString& message) {
    m_bar->setValue(percent);
    m_status->setText(message);
    repaint();
    QCoreApplication::processEvents(QEventLoop::ExcludeUserInputEvents);
}
