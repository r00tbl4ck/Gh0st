#include "ui/processes_page.hpp"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QStackedWidget>
#include <QTreeView>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QSettings>
#include <QSortFilterProxyModel>
#include <QTableView>
#include <QVBoxLayout>

#include <QShortcut>

#include "ui/freeze.hpp"
#include "ui/process_actions.hpp"
#include "ui/process_table_model.hpp"
#include "ui/process_tree_model.hpp"

namespace psm::ui {

ProcessesPage::ProcessesPage(QWidget* parent) : QWidget(parent), actions_(new ProcessActions(this)) {
    connect(actions_, &ProcessActions::finished, this, &ProcessesPage::statusMessage);
    connect(&Freeze::instance(), &Freeze::changed, this, [this](bool frozen) {
        if (!frozen && pendingSnap_) onSnapshot(pendingSnap_);
    });
    // (Delete-key shortcuts are registered once the views exist, below)
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(24, 20, 24, 16);
    root->setSpacing(10);

    auto* head = new QHBoxLayout;
    auto* title = new QLabel("Processes");
    title->setObjectName("pageTitle");
    head->addWidget(title);
    head->addSpacing(16);
    treeToggle_ = new QCheckBox("Tree view");
    treeToggle_->setToolTip("Show parent/child relationships (siblings ordered by PID). Typing a filter switches back to the flat list.");
    head->addWidget(treeToggle_);
    head->addStretch(1);
    count_ = new QLabel;
    count_->setObjectName("muted");
    head->addWidget(count_);
    search_ = new QLineEdit;
    search_->setPlaceholderText("Filter by PID, name, user, command…");
    search_->setClearButtonEnabled(true);
    search_->setFixedWidth(340);
    head->addWidget(search_);
    root->addLayout(head);

    model_ = new ProcessTableModel(this);
    proxy_ = new QSortFilterProxyModel(this);
    proxy_->setSourceModel(model_);
    proxy_->setSortRole(ProcessTableModel::SortRole);
    proxy_->setFilterRole(ProcessTableModel::SearchRole);
    proxy_->setFilterCaseSensitivity(Qt::CaseInsensitive);
    proxy_->setDynamicSortFilter(true);

    view_ = new QTableView;
    view_->setModel(proxy_);
    view_->setSortingEnabled(true);
    view_->setAlternatingRowColors(true);
    view_->setSelectionBehavior(QAbstractItemView::SelectRows);
    view_->setSelectionMode(QAbstractItemView::SingleSelection);
    view_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    view_->setShowGrid(false);
    view_->setWordWrap(false);
    view_->setContextMenuPolicy(Qt::CustomContextMenu);
    view_->verticalHeader()->setVisible(false);
    view_->verticalHeader()->setDefaultSectionSize(26);
    view_->horizontalHeader()->setHighlightSections(false);
    view_->horizontalHeader()->setSectionsMovable(true);
    view_->horizontalHeader()->setStretchLastSection(true);
    view_->horizontalHeader()->setContextMenuPolicy(Qt::CustomContextMenu);
    treeModel_ = new ProcessTreeModel(this);
    tree_ = new QTreeView;
    tree_->setModel(treeModel_);
    tree_->setAlternatingRowColors(true);
    tree_->setEditTriggers(QAbstractItemView::NoEditTriggers);
    tree_->setUniformRowHeights(true);
    tree_->setContextMenuPolicy(Qt::CustomContextMenu);
    tree_->setAnimated(false);
    tree_->setIndentation(18);
    tree_->header()->setStretchLastSection(true);
    tree_->header()->setHighlightSections(false);
    const int tw[] = {260, 70, 100, 70, 90, 70, 400};
    for (int i = 0; i < ProcessTreeModel::ColumnCount; ++i) tree_->setColumnWidth(i, tw[i]);
    stack_ = new QStackedWidget;
    stack_->addWidget(view_);
    stack_->addWidget(tree_);
    for (QWidget* w : {static_cast<QWidget*>(view_), static_cast<QWidget*>(tree_)}) {
        auto* del = new QShortcut(QKeySequence(Qt::Key_Delete), w);
        del->setContext(Qt::WidgetShortcut);
        connect(del, &QShortcut::activated, this, [this] {
            if (const core::ProcessInfo* p = selectedProcess()) actions_->sendSignal(*p, core::SignalAction::Terminate);
        });
    }
    root->addWidget(stack_, 1);

    // Default layout, overridden by saved state if present.
    const int widths[] = {70, 170, 100, 100, 70, 90, 90, 90, 70, 70, 50, 70, 140, 400};
    for (int i = 0; i < ProcessTableModel::ColumnCount; ++i) view_->setColumnWidth(i, widths[i]);
    view_->sortByColumn(ProcessTableModel::Cpu, Qt::DescendingOrder);
    QSettings s;
    if (s.contains("processes/header")) view_->horizontalHeader()->restoreState(s.value("processes/header").toByteArray());

    // Header context menu: show/hide columns.
    connect(view_->horizontalHeader(), &QHeaderView::customContextMenuRequested, this, [this](const QPoint& pos) {
        QMenu menu(this);
        for (int c = 0; c < ProcessTableModel::ColumnCount; ++c) {
            QAction* a = menu.addAction(model_->headerData(c, Qt::Horizontal, Qt::DisplayRole).toString());
            a->setCheckable(true);
            a->setChecked(!view_->isColumnHidden(c));
            connect(a, &QAction::toggled, this, [this, c](bool on) { view_->setColumnHidden(c, !on); });
        }
        menu.exec(view_->horizontalHeader()->mapToGlobal(pos));
    });
    connect(view_, &QWidget::customContextMenuRequested, this, &ProcessesPage::showContextMenu);
    connect(tree_, &QWidget::customContextMenuRequested, this, &ProcessesPage::showContextMenu);
    connect(view_, &QTableView::doubleClicked, this, [this] { if (auto* p = selectedProcess()) emit inspectRequested(p->pid); });
    connect(tree_, &QTreeView::doubleClicked, this, [this] { if (auto* p = selectedProcess()) emit inspectRequested(p->pid); });
    connect(treeToggle_, &QCheckBox::toggled, this, &ProcessesPage::setTreeMode);
    connect(search_, &QLineEdit::textChanged, this, [this](const QString& t) {
        if (!t.isEmpty() && treeToggle_->isChecked()) treeToggle_->setChecked(false);
        proxy_->setFilterFixedString(t.trimmed());
        count_->setText(QString("%1 of %2").arg(proxy_->rowCount()).arg(total_));
    });
}

ProcessesPage::~ProcessesPage() {
    QSettings().setValue("processes/header", view_->horizontalHeader()->saveState());
}

void ProcessesPage::setTreeView(bool on) { treeToggle_->setChecked(on); }

bool ProcessesPage::treeMode() const { return stack_->currentWidget() == tree_; }

void ProcessesPage::setTreeMode(bool tree) {
    stack_->setCurrentWidget(tree ? static_cast<QWidget*>(tree_) : static_cast<QWidget*>(view_));
    if (tree) {
        int pid = 0;
        if (auto* p = selectedProcess()) pid = p->pid;
        tree_->expandAll();
        QModelIndex i = treeModel_->indexForPid(pid);
        if (i.isValid()) { tree_->setCurrentIndex(i); tree_->scrollTo(i); }
    }
}

void ProcessesPage::onSnapshot(core::SnapshotPtr sp) {
    if (Freeze::active()) {   // rows stay put while Ctrl is held; the newest snapshot is applied on release
        pendingSnap_ = sp;
        return;
    }
    pendingSnap_.reset();
    const bool firstTree = treeModel_->isNewlyPopulated();
    model_->apply(*sp);
    treeModel_->apply(*sp);
    if (firstTree) tree_->expandAll();
    total_ = sp->processCount;
    count_->setText(search_->text().isEmpty() ? QString("%1 processes").arg(total_)
                                              : QString("%1 of %2").arg(proxy_->rowCount()).arg(total_));
}

const core::ProcessInfo* ProcessesPage::selectedProcess() const {
    if (treeMode()) return treeModel_->processAt(tree_->currentIndex());
    auto sel = view_->selectionModel()->selectedRows();
    if (sel.isEmpty()) return nullptr;
    return model_->processAt(proxy_->mapToSource(sel.first()).row());
}

void ProcessesPage::showContextMenu(const QPoint& pos) {
    QAbstractItemView* cur = treeMode() ? static_cast<QAbstractItemView*>(tree_) : static_cast<QAbstractItemView*>(view_);
    QModelIndex idx = cur->indexAt(pos);
    if (!idx.isValid()) return;
    if (treeMode()) tree_->setCurrentIndex(idx.siblingAtColumn(0));
    else view_->selectRow(idx.row());
    const core::ProcessInfo* p = selectedProcess();
    if (!p) return;

    const QString pid = QString::number(p->pid);
    const QString name = QString::fromStdString(p->name);
    const QString cmd = QString::fromStdString(p->cmdline);
    const QString exe = QString::fromStdString(p->exePath);

    QMenu menu(this);
    auto addCopy = [&](const QString& label, const QString& text, bool enabled = true) {
        QAction* a = menu.addAction(label);
        a->setEnabled(enabled && !text.isEmpty());
        connect(a, &QAction::triggered, this, [text] { QApplication::clipboard()->setText(text); });
    };
    QAction* inspect = menu.addAction("Inspect…");
    connect(inspect, &QAction::triggered, this, [this, p = p->pid] { emit inspectRequested(p); });
    QAction* mem = menu.addAction("Inspect memory…");
    connect(mem, &QAction::triggered, this, [this, p = p->pid] { emit memoryRequested(p); });
    menu.addSeparator();
    {   // process management: every action asks for confirmation; unavailable ones say why
        const QString why = actions_->unavailableReason(*p);
        const core::ProcessInfo copy = *p;
        auto addAct = [&](const QString& label, bool enabled, auto fn) {
            QAction* a = menu.addAction(label);
            a->setEnabled(enabled && why.isEmpty());
            if (!why.isEmpty()) a->setToolTip(why);
            connect(a, &QAction::triggered, this, fn);
        };
        const bool stopped = p->state == 'T' || p->state == 't';
        addAct("Terminate…	Del", true, [this, copy] { actions_->sendSignal(copy, core::SignalAction::Terminate); });
        addAct("Kill (force)…", true, [this, copy] { actions_->sendSignal(copy, core::SignalAction::Kill); });
        addAct("Suspend…", !stopped, [this, copy] { actions_->sendSignal(copy, core::SignalAction::Suspend); });
        addAct("Resume", stopped, [this, copy] { actions_->sendSignal(copy, core::SignalAction::Resume); });
        addAct("Set priority…", true, [this, copy] { actions_->changePriority(copy); });
        addAct("Set CPU affinity…", true, [this, copy] { actions_->changeAffinity(copy); });
        if (!why.isEmpty()) {
            QAction* w = menu.addAction("Unavailable: " + why);
            w->setEnabled(false);
        }
    }
    menu.addSeparator();
    addCopy("Copy PID", pid);
    addCopy("Copy name", name);
    addCopy("Copy command line", cmd);
    addCopy(p->metadataRestricted ? "Copy executable path (access denied)" : "Copy executable path", exe);
    menu.exec(cur->viewport()->mapToGlobal(pos));
}

}  // namespace psm::ui
