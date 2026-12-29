#include "ui/security_page.hpp"

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QDateTime>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QSplitter>
#include <QTabWidget>
#include <QTextBrowser>
#include <QVBoxLayout>

#include "ui/inspect_table.hpp"
#include "ui/stat_card.hpp"

namespace psm::ui {

namespace {
QString qs(const std::string& s) { return QString::fromStdString(s); }
QColor alpha(QColor c, int a) { c.setAlpha(a); return c; }
QColor sevColor(core::Severity s) {
    const Palette& p = Theme::palette();
    return s == core::Severity::Review ? p.bad : s == core::Severity::Notable ? p.warn : p.muted;
}
}  // namespace

SecurityPage::SecurityPage(QWidget* parent) : QWidget(parent) {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 20, 24, 16);
    root->setSpacing(8);
    auto* head = new QHBoxLayout;
    auto* title = new QLabel("Security Intelligence");
    title->setObjectName("pageTitle");
    head->addWidget(title);
    head->addStretch(1);
    sev_ = new QComboBox;
    sev_->addItems({"All findings", "Notable and Review", "Review only"});
    scanBtn_ = new QPushButton("Scan now");
    head->addWidget(sev_);
    head->addWidget(scanBtn_);
    root->addLayout(head);

    auto* cards = new QHBoxLayout;
    cards->setSpacing(10);
    cards->addWidget(review_ = new StatCard("Review"));
    cards->addWidget(notable_ = new StatCard("Notable"));
    cards->addWidget(info_ = new StatCard("Info"));
    cards->addWidget(scan_ = new StatCard("Last scan"));
    review_->setAccent(Theme::palette().bad);
    notable_->setAccent(Theme::palette().warn);
    info_->setAccent(Theme::palette().muted);
    root->addLayout(cards);

    auto* intro = new QLabel("Findings are facts about processes and settings that are worth a look, each with its evidence and the ordinary reasons it can be harmless. "
                             "Nothing here is a verdict: an unusual item is not called malicious unless you can show why.");
    intro->setObjectName("muted");
    intro->setWordWrap(true);
    root->addWidget(intro);
    banner_ = new QLabel;
    banner_->setWordWrap(true);
    banner_->setStyleSheet(QString("color:%1;").arg(Theme::palette().warn.name()));
    banner_->hide();
    root->addWidget(banner_);

    tabs_ = new QTabWidget;
    auto* fw = new QWidget;
    auto* fl = new QVBoxLayout(fw);
    fl->setContentsMargins(0, 6, 0, 0);
    table_ = new InspectTable({"Level", "Check", "Process", "PID", "Finding"}, {3}, "Filter findings…");
    table_->view->setSelectionMode(QAbstractItemView::SingleSelection);
    const int w[] = {80, 150, 160, 70};
    for (int i = 0; i < 4; ++i) table_->view->setColumnWidth(i, w[i]);
    table_->view->sortByColumn(-1, Qt::AscendingOrder);
    detail_ = new QTextBrowser;
    detail_->setOpenLinks(false);
    auto* bar = new QHBoxLayout;
    procBtn_ = new QPushButton("Inspect process");
    memBtn_ = new QPushButton("Inspect memory");
    copyBtn_ = new QPushButton("Copy finding");
    bar->addWidget(procBtn_);
    bar->addWidget(memBtn_);
    bar->addWidget(copyBtn_);
    bar->addStretch(1);
    auto* dw = new QWidget;
    auto* dl = new QVBoxLayout(dw);
    dl->setContentsMargins(0, 0, 0, 0);
    dl->addLayout(bar);
    dl->addWidget(detail_, 1);
    auto* split = new QSplitter(Qt::Vertical);
    split->setChildrenCollapsible(false);
    split->addWidget(table_);
    split->addWidget(dw);
    split->setSizes({300, 280});
    fl->addWidget(split, 1);
    tabs_->addTab(fw, "Findings");

    checks_ = new InspectTable({"Check", "Ran", "Findings", "What it covers / limits"}, {2}, "", false);
    checks_->view->setColumnWidth(0, 200);
    checks_->view->setColumnWidth(1, 60);
    checks_->view->setColumnWidth(2, 80);
    checks_->view->setWordWrap(true);
    checks_->view->sortByColumn(-1, Qt::AscendingOrder);
    tabs_->addTab(checks_, "Checks run");
    root->addWidget(tabs_, 1);

    connect(scanBtn_, &QPushButton::clicked, this, [this] { scanNow(); });
    connect(sev_, &QComboBox::currentIndexChanged, this, [this] { rebuild(); });
    connect(table_->filter, &QLineEdit::textChanged, this, [this] { rebuild(); });
    connect(table_->view->selectionModel(), &QItemSelectionModel::currentRowChanged, this, [this] { selectionChanged(); });
    connect(table_->view, &QTableView::doubleClicked, this, [this] { if (selPid_ > 0) emit inspectRequested(selPid_); });
    connect(procBtn_, &QPushButton::clicked, this, [this] { if (selPid_ > 0) emit inspectRequested(selPid_); });
    connect(memBtn_, &QPushButton::clicked, this, [this] { if (selPid_ > 0) emit memoryRequested(selPid_); });
    connect(copyBtn_, &QPushButton::clicked, this, [this] {
        if (!report_) return;
        for (const auto& f : report_->findings)
            if (qs(f.id) == selId_) QApplication::clipboard()->setText(plainText(f));
    });
    procBtn_->setEnabled(false);
    memBtn_->setEnabled(false);
    copyBtn_->setEnabled(false);
    detail_->setHtml("<p style='color:gray'>Press <b>Scan now</b> to examine the running system. A scan reads /proc, /sys and a few config directories; it changes nothing.</p>");
}

void SecurityPage::scanNow() {
    if (scanning_) return;
    scanning_ = true;
    scanBtn_->setEnabled(false);
    scanBtn_->setText("Scanning…");
    emit scanRequested();
}

void SecurityPage::onReport(core::SecurityReportPtr r) {
    scanning_ = false;
    scanned_ = true;
    scanBtn_->setEnabled(true);
    scanBtn_->setText("Scan now");
    report_ = r;
    int rv = 0, nt = 0, in = 0;
    for (const auto& f : r->findings) (f.severity == core::Severity::Review ? rv : f.severity == core::Severity::Notable ? nt : in)++;
    review_->setValue(QString::number(rv));
    review_->setSubtitle(rv ? "worth checking first" : "nothing in this group");
    notable_->setValue(QString::number(nt));
    notable_->setSubtitle("unusual, often benign");
    info_->setValue(QString::number(in));
    info_->setSubtitle("context and exposure");
    scan_->setValue(QDateTime::fromSecsSinceEpoch(qint64(r->timestamp)).toString("HH:mm:ss"));
    scan_->setSubtitle(QString("%1 processes · %2 ms").arg(r->processesScanned).arg(r->costMs, 0, 'f', 0));
    QStringList notes;
    if (!r->isRoot && r->processesRestricted > 0)
        notes << QString("%1 processes (other users') could not be examined without root; their executables, memory maps and environments are not covered.").arg(r->processesRestricted);
    banner_->setText(notes.join("\n"));
    banner_->setVisible(!notes.isEmpty());

    std::vector<TableModel::Row> rows;
    for (const auto& c : r->checks) {
        TableModel::Row row;
        row.key = qint64(qHash(qs(c.id)));
        row.cells = {qs(c.title), c.ran ? "yes" : "NO", QString::number(c.findings), qs(c.note)};
        row.sort = {{}, {}, c.findings, {}};
        if (!c.ran) row.tint = alpha(Theme::palette().warn, 60);
        row.tooltip = qs(c.note);
        rows.push_back(std::move(row));
    }
    checks_->model->setRows(std::move(rows));
    checks_->info->setText(QString("%1 checks · %2 could not run").arg(r->checks.size()).arg(std::count_if(r->checks.begin(), r->checks.end(), [](auto& c) { return !c.ran; })));
    rebuild();
    if (selId_.isEmpty()) selectFirst();
}

void SecurityPage::rebuild() {
    if (!report_) return;
    const int minSev = sev_->currentIndex() == 0 ? 0 : sev_->currentIndex() == 1 ? 1 : 2;
    std::vector<TableModel::Row> rows;
    for (const auto& f : report_->findings) {
        if (int(f.severity) < minSev) continue;
        TableModel::Row r;
        r.key = qint64(qHash(qs(f.id)));
        r.cells = {qs(core::severityName(f.severity)) + (f.correlated ? " ◆" : ""), qs(f.check), qs(f.process), f.pid > 0 ? QString::number(f.pid) : QString("—"), qs(f.title)};
        r.sort = {int(f.severity), {}, {}, f.pid, {}};
        if (f.severity == core::Severity::Review) r.tint = alpha(Theme::palette().bad, 50);
        else if (f.severity == core::Severity::Notable) r.tint = alpha(Theme::palette().warn, 40);
        r.tooltip = qs(f.summary) + (f.correlated ? "\n◆ Several independent checks flagged this process." : "");
        rows.push_back(std::move(r));
    }
    table_->model->setRows(std::move(rows));
    table_->view->sortByColumn(0, Qt::DescendingOrder);
    table_->info->setText(QString("%1 of %2 findings").arg(table_->proxy->rowCount()).arg(report_->findings.size()));
    if (!selId_.isEmpty()) {
        for (int i = 0; i < table_->proxy->rowCount(); ++i) {
            const auto* row = table_->model->rowAt(table_->proxy->mapToSource(table_->proxy->index(i, 0)).row());
            if (row && row->key == qint64(qHash(selId_))) {
                QSignalBlocker b(table_->view->selectionModel());
                table_->view->selectionModel()->setCurrentIndex(table_->proxy->index(i, 0), QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
                break;
            }
        }
    }
}

void SecurityPage::selectFirst() {
    if (table_->proxy->rowCount() > 0) table_->view->selectRow(0);
}

void SecurityPage::selectionChanged() {
    const QModelIndex cur = table_->view->currentIndex();
    if (!cur.isValid() || !report_) return;
    const auto* row = table_->model->rowAt(table_->proxy->mapToSource(cur).row());
    if (!row) return;
    const core::Finding* f = nullptr;
    for (const auto& x : report_->findings)
        if (qint64(qHash(qs(x.id))) == row->key) { f = &x; break; }
    if (!f) return;
    selId_ = qs(f->id);
    selPid_ = f->pid;
    procBtn_->setEnabled(f->pid > 0);
    memBtn_->setEnabled(f->pid > 0);
    copyBtn_->setEnabled(true);
    const QString col = sevColor(f->severity).name();
    QString h = QString("<h3 style='margin:0'><span style='color:%1'>[%2]</span> %3</h3><p>%4</p>")
                    .arg(col, qs(core::severityName(f->severity)), qs(f->title).toHtmlEscaped(), qs(f->summary).toHtmlEscaped());
    if (f->correlated) h += "<p><b>◆ Several independent checks flagged this process</b>, which is why it is rated Review.</p>";
    h += "<table cellspacing='4'>";
    for (const auto& e : f->evidence)
        h += QString("<tr><td style='color:gray' valign='top'>%1</td><td><code>%2</code></td></tr>").arg(qs(e.first).toHtmlEscaped(), qs(e.second).toHtmlEscaped());
    h += "</table>";
    h += QString("<p><b>How to read this</b><br>%1</p>").arg(qs(f->context).toHtmlEscaped());
    detail_->setHtml(h);
}

QString SecurityPage::plainText(const core::Finding& f) const {
    QString t = QString("[%1] %2\n%3\n").arg(qs(core::severityName(f.severity)), qs(f.title), qs(f.summary));
    for (const auto& e : f.evidence) t += QString("  %1: %2\n").arg(qs(e.first), qs(e.second));
    t += "\n" + qs(f.context) + "\n";
    return t;
}

}  // namespace psm::ui
