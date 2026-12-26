find_package(GTest QUIET)
if(NOT GTest_FOUND)
  include(FetchContent)
  FetchContent_Declare(googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG v1.15.2)
  FetchContent_MakeAvailable(googletest)
endif()
include(GoogleTest)

add_executable(periphery_tests
  parse_test.cpp deauth_burst_test.cpp alert_manager_test.cpp fixture_test.cpp)
target_link_libraries(periphery_tests PRIVATE periphery_core GTest::gtest_main)
target_compile_definitions(periphery_tests PRIVATE
  FIXTURE_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
gtest_discover_tests(periphery_tests)

# Runs the real program and checks it prints exactly one alert line.
add_test(NAME cli_prints_one_alert
  COMMAND periphery --pcap ${CMAKE_CURRENT_SOURCE_DIR}/fixtures/deauth.pcap)
set_tests_properties(cli_prints_one_alert PROPERTIES
  PASS_REGULAR_EXPRESSION "Deauth burst detected"
  FAIL_REGULAR_EXPRESSION "Deauth burst.*Deauth burst;error:")
add_test(NAME cli_rejects_bad_threshold
  COMMAND periphery --pcap x --threshold 0)
set_tests_properties(cli_rejects_bad_threshold PROPERTIES WILL_FAIL TRUE)
