#include "ui/settings_page.hpp"

#include <unistd.h>

#include <QComboBox>
#include <QFormLayout>
#include <QLabel>
#include <QCheckBox>
#include <QSettings>

#include "ui/backdrop.hpp"
#include <QVBoxLayout>

namespace psm::ui {

int SettingsPage::savedIntervalMs() { return QSettings().value("monitor/intervalMs", 1000).toInt(); }
bool SettingsPage::savedDark() { return QSettings().value("ui/dark", true).toBool(); }

SettingsPage::SettingsPage(QWidget* parent) : QWidget(parent) {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 20, 24, 20);
    root->setSpacing(14);
    auto* title = new QLabel("Settings");
    title->setObjectName("pageTitle");
    root->addWidget(title);

    auto* form = new QFormLayout;
    form->setLabelAlignment(Qt::AlignLeft);
    form->setHorizontalSpacing(24);

    auto* theme = new QComboBox;
    theme->addItems({"Dark", "Light"});
    theme->setCurrentIndex(savedDark() ? 0 : 1);
    form->addRow("Theme", theme);

    auto* rain = new QCheckBox("Animated \"digital rain\" background");
    rain->setChecked(BackdropStack::rainEnabled());
    rain->setToolTip("Redraws the window background about 9 times a second while the window is focused. Turn off to save a little CPU.");
    form->addRow("Effects", rain);
    connect(rain, &QCheckBox::toggled, this, [](bool on) { BackdropStack::setRainEnabled(on); });

    auto* interval = new QComboBox;
    const int values[] = {500, 1000, 2000, 5000};
    for (int v : values) interval->addItem(QString("%1 s").arg(v / 1000.0, 0, 'g', 2), v);
    int cur = savedIntervalMs();
    int idx = interval->findData(cur);
    interval->setCurrentIndex(idx < 0 ? 1 : idx);
    form->addRow("Refresh interval", interval);
    root->addLayout(form);

    connect(theme, &QComboBox::currentIndexChanged, this, [this](int i) {
        QSettings().setValue("ui/dark", i == 0);
        emit themeChanged(i == 0);
    });
    connect(interval, &QComboBox::currentIndexChanged, this, [this, interval](int i) {
        int ms = interval->itemData(i).toInt();
        QSettings().setValue("monitor/intervalMs", ms);
        emit intervalChanged(ms);
    });

    const bool root_ = geteuid() == 0;
    auto* info = new QLabel(
        QString("<b>Privileges</b><br>Running as %1 (euid %2).<br><br>%3")
            .arg(root_ ? "root" : "an unprivileged user")
            .arg(geteuid())
            .arg(root_ ? "Full process metadata is available."
                       : "Everything on the Dashboard and the process list works without elevated privileges. "
                         "For processes owned by other users, the executable path (/proc/&lt;pid&gt;/exe) is "
                         "not readable; those rows are listed with the command line only. Features planned "
                         "for later phases (packet capture, other users' file descriptors and memory maps) "
                         "will state which privileges they need."));
    info->setObjectName("infoBox");
    info->setWordWrap(true);
    info->setTextFormat(Qt::RichText);
    root->addWidget(info);
    root->addStretch(1);
}

}  // namespace psm::ui
