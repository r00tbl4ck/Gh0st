cmake_minimum_required(VERSION 3.21)
project(Gh0st VERSION 0.6.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)   # keeps the `linux` macro out of our namespaces
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

option(PSM_BUILD_TESTS "Build unit tests" ON)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  message(FATAL_ERROR "Gh0st currently supports Linux only (Windows backend is planned).")
endif()

find_package(Qt6 6.2 REQUIRED COMPONENTS Widgets Test)
find_package(PkgConfig REQUIRED)
pkg_check_modules(PCAP REQUIRED IMPORTED_TARGET libpcap)
qt_standard_project_setup()

add_compile_options(-Wall -Wextra -Wpedantic -Wshadow)

# ---- platform-neutral core + Linux backend (no Qt dependency) -------------
add_library(psm_core STATIC
  src/core/format.cpp
  src/core/ip.cpp
  src/core/dns.cpp
  src/core/packet.cpp
  src/platform/linux/procfs.cpp
  src/platform/linux/net_parse.cpp
  src/platform/linux/net_owner.cpp
  src/platform/linux/linux_net.cpp
  src/platform/linux/linux_dns_capture.cpp
  src/platform/linux/linux_packet_capture.cpp
  src/platform/linux/sys_parse.cpp
  src/platform/linux/linux_memory.cpp
  src/platform/linux/linux_disk.cpp
  src/platform/linux/exec.cpp
  src/platform/linux/service_parse.cpp
  src/platform/linux/linux_services.cpp
  src/platform/linux/unit_parse.cpp
  src/platform/linux/linux_units.cpp
  src/platform/linux/exec_parse.cpp
  src/platform/linux/linux_exectrace.cpp
  src/platform/linux/linux_security.cpp
  src/core/timeline.cpp
  src/core/export.cpp
  src/core/proccontrol.cpp
  src/platform/linux/linux_proccontrol.cpp
  src/platform/linux/linux_sampler.cpp
  src/platform/linux/linux_inspector.cpp
  src/platform/linux/sampler_factory.cpp
)
target_include_directories(psm_core PUBLIC src)
target_link_libraries(psm_core PUBLIC PkgConfig::PCAP)

# ---- GUI application ------------------------------------------------------
qt_add_executable(gh0st
  src/main.cpp
  src/ui/theme.cpp
  src/ui/icons.cpp
  src/ui/backdrop.cpp
  src/ui/system_monitor.cpp
  src/ui/graph_widget.cpp
  src/ui/stat_card.cpp
  src/ui/dashboard_page.cpp
  src/ui/process_table_model.cpp
  src/ui/processes_page.cpp
  src/ui/process_tree_model.cpp
  src/ui/table_model.cpp
  src/ui/freeze.cpp
  src/ui/details_page.cpp
  src/ui/settings_page.cpp
  src/ui/net_util.cpp
  src/ui/network_monitor.cpp
  src/ui/network_page.cpp
  src/ui/connections_page.cpp
  src/ui/ports_page.cpp
  src/ui/dns_page.cpp
  src/ui/packet_monitor.cpp
  src/ui/memory_monitor.cpp
  src/ui/disk_monitor.cpp
  src/ui/packet_page.cpp
  src/ui/memory_page.cpp
  src/ui/disk_page.cpp
  src/ui/intel_monitors.cpp
  src/ui/export_util.cpp
  src/ui/process_actions.cpp
  src/ui/services_page.cpp
  src/ui/units_page.cpp
  src/ui/security_page.cpp
  src/ui/timeline_page.cpp
  src/ui/main_window.cpp
)
target_link_libraries(gh0st PRIVATE psm_core Qt6::Widgets)

install(TARGETS gh0st RUNTIME DESTINATION bin)
# App icon (rendered by the program itself, offscreen) + desktop entry so launchers such as KRunner find it.
add_custom_command(OUTPUT ${CMAKE_BINARY_DIR}/gh0st.png
  COMMAND ${CMAKE_COMMAND} -E env QT_QPA_PLATFORM=offscreen $<TARGET_FILE:gh0st> --export-icon ${CMAKE_BINARY_DIR}/gh0st.png
  DEPENDS gh0st VERBATIM)
add_custom_target(gh0st_icon ALL DEPENDS ${CMAKE_BINARY_DIR}/gh0st.png)
install(FILES ${CMAKE_BINARY_DIR}/gh0st.png DESTINATION share/icons/hicolor/256x256/apps)
install(FILES packaging/gh0st.desktop packaging/gh0st-root.desktop DESTINATION share/applications)
install(PROGRAMS packaging/gh0st-root DESTINATION bin)
install(FILES README.md DESTINATION share/doc/gh0st)

# ---- tests ----------------------------------------------------------------
if(PSM_BUILD_TESTS)
  enable_testing()
  add_executable(psm_core_tests tests/test_core.cpp)
  find_package(Threads REQUIRED)
  target_link_libraries(psm_core_tests PRIVATE psm_core Threads::Threads)
  add_test(NAME core COMMAND psm_core_tests)
  add_executable(psm_net_tests tests/test_net.cpp)
  target_link_libraries(psm_net_tests PRIVATE psm_core Threads::Threads)
  add_test(NAME net COMMAND psm_net_tests)
  add_executable(psm_system_tests tests/test_system.cpp)
  target_link_libraries(psm_system_tests PRIVATE psm_core Threads::Threads)
  add_test(NAME system COMMAND psm_system_tests WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
  add_executable(psm_intel_tests tests/test_intel.cpp)
  target_link_libraries(psm_intel_tests PRIVATE psm_core Threads::Threads)
  add_test(NAME intel COMMAND psm_intel_tests WORKING_DIRECTORY ${CMAKE_BINARY_DIR})
  add_executable(psm_export_tests tests/test_export.cpp)
  target_link_libraries(psm_export_tests PRIVATE psm_core Threads::Threads)
  add_test(NAME export COMMAND psm_export_tests WORKING_DIRECTORY ${CMAKE_BINARY_DIR})

  add_executable(psm_exec_tests tests/test_exec.cpp)
  target_link_libraries(psm_exec_tests PRIVATE psm_core Threads::Threads)
  add_test(NAME exec COMMAND psm_exec_tests)

  qt_add_executable(psm_ui_action_tests tests/test_ui_actions.cpp src/ui/process_actions.cpp)
  target_include_directories(psm_ui_action_tests PRIVATE src)
  target_link_libraries(psm_ui_action_tests PRIVATE psm_core Qt6::Widgets)
  add_test(NAME ui_actions COMMAND psm_ui_action_tests)
  set_tests_properties(ui_actions PROPERTIES TIMEOUT 60 LABELS ui)

  qt_add_executable(psm_ui_freeze_tests tests/test_ui_freeze.cpp src/ui/table_model.cpp src/ui/freeze.cpp)
  target_include_directories(psm_ui_freeze_tests PRIVATE src)
  target_link_libraries(psm_ui_freeze_tests PRIVATE Qt6::Widgets Qt6::Test)
  add_test(NAME ui_freeze COMMAND psm_ui_freeze_tests)
  set_tests_properties(ui_freeze PROPERTIES TIMEOUT 60 LABELS ui)

  # GUI smoke tests: every page is created, filled with live data, rendered offscreen and must not log Qt warnings.
  file(MAKE_DIRECTORY ${CMAKE_BINARY_DIR}/smoke)
  foreach(PAGE RANGE 0 14)
    add_test(NAME ui_page_${PAGE} COMMAND gh0st --page ${PAGE} --grab ${CMAKE_BINARY_DIR}/smoke/page${PAGE}.png)
    set_tests_properties(ui_page_${PAGE} PROPERTIES
      ENVIRONMENT "QT_QPA_PLATFORM=offscreen;HOME=${CMAKE_BINARY_DIR}/smoke"
      FAIL_REGULAR_EXPRESSION "QObject::|QSocketNotifier|QBasicTimer|Unhandled|ASSERT|QML|Cannot|qt.qpa.*fail"
      TIMEOUT 60 LABELS ui)
  endforeach()
  add_test(NAME ui_export_csv COMMAND gh0st --page 1 --export ${CMAKE_BINARY_DIR}/smoke/processes.csv)
  add_test(NAME ui_export_json COMMAND gh0st --page 1 --export ${CMAKE_BINARY_DIR}/smoke/processes.json)
  set_tests_properties(ui_export_csv ui_export_json PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen;HOME=${CMAKE_BINARY_DIR}/smoke" TIMEOUT 60 LABELS ui)
endif()
