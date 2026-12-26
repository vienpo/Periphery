find_path(PCAP_INCLUDE_DIR pcap.h REQUIRED)
find_library(PCAP_LIBRARY pcap REQUIRED)

add_library(periphery_core
  src/parse/radiotap.cpp
  src/parse/mgmt.cpp
  src/detect/deauth_burst.cpp
  src/alert/alert_manager.cpp
  src/sources/pcap_source.cpp
  src/engine.cpp)
target_include_directories(periphery_core PUBLIC include)
target_include_directories(periphery_core SYSTEM PRIVATE ${PCAP_INCLUDE_DIR})
target_link_libraries(periphery_core PRIVATE ${PCAP_LIBRARY})

add_executable(periphery src/main.cpp)
target_link_libraries(periphery PRIVATE periphery_core)

if(BUILD_TESTING)
  add_subdirectory(tests)
endif()

if(PERIPHERY_FUZZ)
  add_executable(fuzz_parse fuzz/fuzz_parse.cpp
    src/parse/radiotap.cpp src/parse/mgmt.cpp)
  target_include_directories(fuzz_parse PRIVATE include)
  target_compile_options(fuzz_parse PRIVATE -fsanitize=fuzzer)
  target_link_options(fuzz_parse PRIVATE -fsanitize=fuzzer)
endif()
