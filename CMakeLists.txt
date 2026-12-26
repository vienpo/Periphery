cmake_minimum_required(VERSION 3.20)
project(periphery LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(PERIPHERY_SANITIZE "Build with AddressSanitizer and UBSan" ON)
option(PERIPHERY_FUZZ "Build the libFuzzer target (needs Clang with libFuzzer)" OFF)

add_compile_options(-Wall -Wextra -Wpedantic -Wshadow -Wconversion)
if(PERIPHERY_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all
                      -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

include(CTest)
add_subdirectory(engine)
