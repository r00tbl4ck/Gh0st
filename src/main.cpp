#include <QApplication>
#include <QCommandLineParser>
#include <QTimer>
#include <QPixmap>

#include "ui/icons.hpp"
#include "ui/main_window.hpp"
#include "ui/settings_page.hpp"
#include "ui/theme.hpp"

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    QApplication::setOrganizationName("Gh0st");
    QApplication::setApplicationName("Gh0st");
    QApplication::setApplicationVersion("0.1.0");
    QApplication::setDesktopFileName("gh0st");
    QApplication::setWindowIcon(QIcon(psm::ui::appPixmap(256)));

    QCommandLineParser cli;
    cli.setApplicationDescription("Advanced system monitor and process intelligence suite");
    cli.addHelpOption();
    cli.addVersionOption();
    QCommandLineOption exportIcon("export-icon", "Write the application icon (256x256 PNG) to <file> and exit.", "file");
    QCommandLineOption grab("grab", "Render the window to <file> after a short delay, then exit (for testing/docs).", "file");
    QCommandLineOption grabDelay("grab-delay", "Milliseconds to wait before --grab/--export (default 4500).", "ms", "4500");
    QCommandLineOption page("page", "Page index to show with --grab (0=Dashboard, 1=Processes, 2=Details, 3=Network, 4=Connections, 5=Ports, 6=DNS Monitor, 7=Packet Inspector, 8=Memory, 9=Disk, 10=Services, 11=Timers & Sockets, 12=Security, 13=Timeline, 14=Settings).", "n", "0");
    QCommandLineOption exportOpt("export", "Write the --page table to <file> (.json or .csv) after a short delay, then exit.", "file");
    QCommandLineOption exportRaw("export-raw", "With --export and a .csv file: raw numbers instead of displayed text.");
    QCommandLineOption inspectOpt("inspect", "With --grab: inspect this PID on the details page.", "pid");
    QCommandLineOption tab("tab", "With --inspect: details tab index (0-5).", "n", "0");
    QCommandLineOption tree("tree", "Start the Processes page in tree view.");
    QCommandLineOption proto("proto", "With --page 4: protocol filter index (0=Internet, 1=TCP, 2=UDP, 3=Raw, 4=Unix, 5=All).", "n");
    QCommandLineOption dnsTab("dns-tab", "With --page 6: tab index (0=Query log, 1=Resolvers and DNS sockets).", "n");
    QCommandLineOption dnsStart("dns-start", "Start the DNS capture immediately (needs CAP_NET_RAW; failures are shown on the DNS page).");
    QCommandLineOption pcap("pcap", "Open this capture file on the Packet Inspector at startup.", "file");
    QCommandLineOption pktStart("packets-start", "Start a capture on the Packet Inspector at startup (needs CAP_NET_RAW).");
    QCommandLineOption svcSel("service", "With --page 10: select this service unit, e.g. sshd.service.", "unit");
    QCommandLineOption traceOpt("trace-exec", "Start real-time exec tracing on the Timeline page.");
    QCommandLineOption scanOpt("scan", "With --page 12: run a security scan at startup.");
    QCommandLineOption memPid("mem-pid", "With --page 8: inspect the address space of this PID.", "pid");
    QCommandLineOption memTab("mem-tab", "With --page 8: tab index (0=System, 1=Process address space).", "n");
    QCommandLineOption diskTab("disk-tab", "With --page 9: tab index (0=Devices, 1=Filesystems, 2=Processes).", "n");
    QCommandLineOption light("light", "Use the light theme for this run.");
    cli.addOption(grab);
    cli.addOption(grabDelay);
    cli.addOption(exportOpt);
    cli.addOption(exportRaw);
    cli.addOption(page);
    cli.addOption(proto);
    cli.addOption(dnsTab);
    cli.addOption(dnsStart);
    cli.addOption(pcap);
    cli.addOption(pktStart);
    cli.addOption(svcSel);
    cli.addOption(scanOpt);
    cli.addOption(traceOpt);
    cli.addOption(memPid);
    cli.addOption(memTab);
    cli.addOption(diskTab);
    cli.addOption(light);
    cli.addOption(inspectOpt);
    cli.addOption(exportIcon);
    cli.addOption(tab);
    cli.addOption(tree);
    cli.process(app);

    if (cli.isSet(exportIcon)) return psm::ui::appPixmap(256).save(cli.value(exportIcon)) ? 0 : 1;

    psm::ui::Theme::apply(app, cli.isSet(light) ? false : psm::ui::SettingsPage::savedDark());

    psm::ui::MainWindow w;
    w.showPage(cli.value(page).toInt());
    if (cli.isSet(inspectOpt)) w.inspectPid(cli.value(inspectOpt).toInt(), cli.value(tab).toInt());
    if (cli.isSet(tree)) w.setProcessTree(true);
    if (cli.isSet(proto)) w.setConnectionsProtocol(cli.value(proto).toInt());
    if (cli.isSet(dnsStart)) w.startDnsCapture();
    if (cli.isSet(pktStart)) w.startPacketCapture();
    if (cli.isSet(scanOpt)) w.scanSecurity();
    if (cli.isSet(traceOpt)) w.enableExecTrace();
    if (cli.isSet(svcSel)) QTimer::singleShot(3000, &w, [&] { w.selectService(cli.value(svcSel)); });
    if (cli.isSet(pcap)) w.openPcap(cli.value(pcap));
    if (cli.isSet(memPid) || cli.isSet(memTab)) w.showMemoryProcess(cli.value(memPid).toInt(), cli.isSet(memTab) ? cli.value(memTab).toInt() : 1);
    if (cli.isSet(diskTab)) w.setDiskTab(cli.value(diskTab).toInt());
    if (cli.isSet(dnsTab)) w.setDnsTab(cli.value(dnsTab).toInt());
    w.show();

    if (cli.isSet(exportOpt)) {
        QTimer::singleShot(cli.value(grabDelay).toInt(), &app, [&] {
            QString err;
            const bool ok = w.exportCurrentTo(cli.value(exportOpt), cli.isSet(exportRaw), &err);
            if (!ok) fprintf(stderr, "export failed: %s\n", qPrintable(err));
            QApplication::exit(ok ? 0 : 1);
        });
    }
    if (cli.isSet(grab)) {
        const QString file = cli.value(grab);
        QTimer::singleShot(cli.value(grabDelay).toInt(), &app, [&] {
            const bool ok = w.grab().save(file);
            QApplication::exit(ok ? 0 : 1);
        });
    }
    return app.exec();
}
