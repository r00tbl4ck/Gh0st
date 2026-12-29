// Drives ProcessActions' real dialogs offscreen: a timer finds the modal dialog and answers it.
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <QApplication>
#include <QDialog>
#include <QInputDialog>
#include <QMessageBox>
#include <QPushButton>
#include <QTimer>
#include <cstdio>
#include <thread>

#include "ui/process_actions.hpp"

static int g_fail = 0, g_n = 0;
#define CHECK(c) do { ++g_n; if (!(c)) { ++g_fail; std::printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)

using namespace psm;

struct Answer { enum Kind { Yes, Cancel, Text } kind; QString text; };

// Answers the next modal dialog that appears; returns the dialog's class name for inspection.
static QString* g_seen = nullptr;
static void answerNext(Answer a) {
    QTimer::singleShot(150, [a] {
        QWidget* w = QApplication::activeModalWidget();
        if (!w) { answerNext(a); return; }
        if (g_seen) *g_seen = QString::fromLatin1(w->metaObject()->className()) + "|" + w->windowTitle();
        if (auto* mb = qobject_cast<QMessageBox*>(w)) {
            CHECK(mb->defaultButton() == mb->button(QMessageBox::Cancel));          // safe default
            mb->button(a.kind == Answer::Yes ? QMessageBox::Yes : QMessageBox::Cancel)->click();
        } else if (auto* id = qobject_cast<QInputDialog*>(w)) {
            id->setTextValue(a.text);
            if (a.kind == Answer::Cancel) id->reject(); else id->accept();
        } else {
            static_cast<QDialog*>(w)->reject();
        }
    });
}

static core::ProcessInfo infoFor(pid_t pid, const char* name, unsigned uid) {
    core::ProcessInfo p;
    p.pid = pid;
    p.ppid = int(getpid());
    p.uid = uid;
    p.name = name;
    p.user = "test";
    auto ctl = core::createProcessController();
    p.startEpoch = ctl->startTime(pid);
    return p;
}

static bool alive(pid_t p) {
    int st;
    return waitpid(p, &st, WNOHANG) == 0;
}

int main(int argc, char** argv) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    QWidget parent;
    psm::ui::ProcessActions actions(&parent);
    QString lastMsg;
    bool lastOk = false;
    QObject::connect(&actions, &psm::ui::ProcessActions::finished, [&](QString m, bool ok) { lastMsg = m; lastOk = ok; });
    QString seen;
    g_seen = &seen;

    pid_t c = fork();
    if (c == 0) for (;;) pause();
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    auto p = infoFor(c, "sleeper", geteuid());

    // Cancel -> nothing happens
    answerNext({Answer::Cancel, {}});
    actions.sendSignal(p, core::SignalAction::Terminate);
    CHECK(seen.startsWith("QMessageBox"));
    CHECK(lastMsg.isEmpty() && alive(c));

    // Yes -> terminated
    answerNext({Answer::Yes, {}});
    actions.sendSignal(p, core::SignalAction::Terminate);
    CHECK(lastOk && lastMsg.contains("SIGTERM"));
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CHECK(!alive(c));

    // Critical process (by name): needs the name typed; wrong name -> nothing; the target is a real child so a wrong action would be visible
    pid_t d = fork();
    if (d == 0) for (;;) pause();
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    auto crit = infoFor(d, "plasmashell", geteuid());
    lastMsg.clear();
    answerNext({Answer::Text, "wrong"});
    actions.sendSignal(crit, core::SignalAction::Kill);
    CHECK(seen.startsWith("QInputDialog"));
    CHECK(lastMsg.isEmpty() && alive(d));
    answerNext({Answer::Text, "plasmashell"});
    actions.sendSignal(crit, core::SignalAction::Kill);
    CHECK(lastOk);
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    CHECK(!alive(d));

    // Self and kernel threads are refused without any dialog
    seen.clear();
    core::ProcessInfo self = infoFor(getpid(), "gh0st", geteuid());
    actions.sendSignal(self, core::SignalAction::Kill);
    CHECK(!lastOk && lastMsg.startsWith("Not allowed") && seen.isEmpty());
    core::ProcessInfo kt = infoFor(c, "kworker/0:1", 0);
    kt.pid = 77777;
    kt.ppid = 2;
    actions.sendSignal(kt, core::SignalAction::Terminate);
    CHECK(!lastOk && lastMsg.startsWith("Not allowed") && seen.isEmpty());

    // Resume needs no confirmation (it is not destructive)
    pid_t e = fork();
    if (e == 0) for (;;) pause();
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    auto pe = infoFor(e, "sleeper", geteuid());
    answerNext({Answer::Yes, {}});
    actions.sendSignal(pe, core::SignalAction::Suspend);
    CHECK(lastOk);
    seen.clear();
    actions.sendSignal(pe, core::SignalAction::Resume);
    CHECK(lastOk && seen.isEmpty());
    kill(e, SIGKILL);
    waitpid(e, nullptr, 0);

    // PID reuse guard through the UI path: stale start time is refused after confirmation
    pid_t f = fork();
    if (f == 0) for (;;) pause();
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    auto pf = infoFor(f, "sleeper", geteuid());
    pf.startEpoch += 50;
    answerNext({Answer::Yes, {}});
    actions.sendSignal(pf, core::SignalAction::Kill);
    CHECK(!lastOk && lastMsg.contains("changed") && alive(f));
    kill(f, SIGKILL);
    waitpid(f, nullptr, 0);

    std::printf("%d checks, %d failed\n", g_n, g_fail);
    return g_fail ? 1 : 0;
}
