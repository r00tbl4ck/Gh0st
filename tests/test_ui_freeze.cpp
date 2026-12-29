// Holding Ctrl must freeze live tables and releasing it must apply the newest data.
#include <QApplication>
#include <QKeyEvent>
#include <QTest>
#include <cstdio>

#include "ui/freeze.hpp"
#include "ui/table_model.hpp"

static int g_fail = 0, g_n = 0;
#define CHECK(c) do { ++g_n; if (!(c)) { ++g_fail; std::printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)
using namespace psm::ui;

static std::vector<TableModel::Row> rows(std::initializer_list<const char*> names) {
    std::vector<TableModel::Row> v;
    qint64 k = 0;
    for (const char* n : names) {
        TableModel::Row r;
        r.key = k++;
        r.cells = {n};
        v.push_back(r);
    }
    return v;
}

int main(int argc, char** argv) {
    qputenv("QT_QPA_PLATFORM", "offscreen");
    QApplication app(argc, argv);
    QWidget w;
    w.show();
    TableModel m({"Name"});
    Freeze::instance();
    int changes = 0;
    QObject::connect(&Freeze::instance(), &Freeze::changed, [&](bool) { ++changes; });

    m.setRows(rows({"a", "b"}));
    CHECK(m.rowCount() == 2);

    QTest::keyPress(&w, Qt::Key_Control);
    CHECK(Freeze::active());
    m.setRows(rows({"a", "b", "c"}));            // arrives while frozen: not applied
    CHECK(m.rowCount() == 2);
    m.setRows(rows({"x", "y", "z", "w"}));        // a newer update replaces the pending one
    CHECK(m.rowCount() == 2 && m.rowAt(0)->cells[0] == "a");
    QTest::keyRelease(&w, Qt::Key_Control);
    CHECK(!Freeze::active());
    CHECK(m.rowCount() == 4 && m.rowAt(0)->cells[0] == "x");   // newest data applied on release

    // second freeze cycle works the same (the single-shot hook re-arms)
    QTest::keyPress(&w, Qt::Key_Control);
    m.setRows(rows({"p"}));
    CHECK(m.rowCount() == 4);
    QTest::keyRelease(&w, Qt::Key_Control);
    CHECK(m.rowCount() == 1 && m.rowAt(0)->cells[0] == "p");

    // a freeze with no update leaves nothing behind
    QTest::keyPress(&w, Qt::Key_Control);
    QTest::keyRelease(&w, Qt::Key_Control);
    m.setRows(rows({"q", "r"}));
    CHECK(m.rowCount() == 2);

    // losing the window while Ctrl is down releases the freeze, so a missed key-up cannot stick
    QTest::keyPress(&w, Qt::Key_Control);
    CHECK(Freeze::active());
    m.setRows(rows({"s"}));
    QEvent deact(QEvent::WindowDeactivate);
    QApplication::sendEvent(&w, &deact);
    CHECK(!Freeze::active() && m.rowCount() == 1);
    QTest::keyRelease(&w, Qt::Key_Control);
    CHECK(changes >= 8);

    std::printf("%d checks, %d failed\n", g_n, g_fail);
    return g_fail ? 1 : 0;
}
