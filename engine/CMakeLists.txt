cmake_minimum_required(VERSION 3.16)
project(sentinel_engine CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

set(CORE_SOURCES
  src/json.cpp
  src/hash_table.cpp
  src/trie.cpp
  src/graph.cpp
  src/dataset.cpp
  src/engine.cpp
  src/analysis.cpp
  src/lab.cpp)

add_library(sentinel_core STATIC ${CORE_SOURCES})
target_include_directories(sentinel_core PUBLIC include)
if(MSVC)
  target_compile_options(sentinel_core PRIVATE /W4)
else()
  target_compile_options(sentinel_core PRIVATE -Wall -Wextra)
endif()

add_executable(sentinel_engine src/main.cpp)
target_link_libraries(sentinel_engine PRIVATE sentinel_core)

add_executable(sentinel_tests tests/test_main.cpp)
target_link_libraries(sentinel_tests PRIVATE sentinel_core)

enable_testing()
add_test(NAME sentinel_tests COMMAND sentinel_tests)
