cmake_minimum_required(VERSION 3.16)
project(edge_telemetry_gateway VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(ETG_BUILD_TESTS "Build unit and integration tests" ON)
option(ETG_BUILD_BENCH "Build benchmarks" ON)
option(ETG_WERROR "Treat warnings as errors" OFF)
option(ETG_FUZZ "Build libFuzzer targets (requires Clang)" OFF)
option(ETG_TLS "OpenSSL 3: mutual TLS for TCP and authenticated UDP frames" ON)
set(ETG_SANITIZER "" CACHE STRING "Sanitizer: address, thread, undefined, or empty")

# ---- warnings and sanitizers ------------------------------------------------
add_library(etg_options INTERFACE)
target_compile_options(etg_options INTERFACE -Wall -Wextra -Wpedantic -Wshadow -Wnon-virtual-dtor
                                             -Wcast-align -Wunused -Woverloaded-virtual)
if(ETG_WERROR)
  target_compile_options(etg_options INTERFACE -Werror)
endif()

if(ETG_SANITIZER STREQUAL "address")
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
  add_link_options(-fsanitize=address,undefined)
elseif(ETG_SANITIZER STREQUAL "thread")
  add_compile_options(-fsanitize=thread -fno-omit-frame-pointer)
  add_link_options(-fsanitize=thread)
elseif(ETG_SANITIZER STREQUAL "undefined")
  add_compile_options(-fsanitize=undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
  add_link_options(-fsanitize=undefined)
elseif(NOT ETG_SANITIZER STREQUAL "")
  message(FATAL_ERROR "Unknown ETG_SANITIZER '${ETG_SANITIZER}'")
endif()

if(ETG_FUZZ)
  if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "ETG_FUZZ needs Clang (libFuzzer)")
  endif()
  # Coverage instrumentation for everything, plus ASan and UBSan, so the
  # fuzzer is guided by the library code and catches memory and UB errors.
  add_compile_options(-fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=all -g)
  add_link_options(-fsanitize=address,undefined)
endif()

find_package(Threads REQUIRED)
if(ETG_TLS)
  # macOS ships LibreSSL, not OpenSSL 3; use Homebrew's openssl@3 if no
  # OPENSSL_ROOT_DIR was given.
  if(APPLE AND NOT OPENSSL_ROOT_DIR)
    execute_process(COMMAND brew --prefix openssl@3 OUTPUT_VARIABLE _brew_openssl
                    OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
    if(_brew_openssl)
      set(OPENSSL_ROOT_DIR "${_brew_openssl}")
    endif()
  endif()
  find_package(OpenSSL 3.0)
  if(NOT OPENSSL_FOUND)
    message(FATAL_ERROR "ETG_TLS needs OpenSSL 3 (Debian/Ubuntu: apt install libssl-dev; "
                        "macOS: brew install openssl@3). Or configure with -DETG_TLS=OFF.")
  endif()
endif()

# ---- library ----------------------------------------------------------------
add_library(etg STATIC
  src/protocol.cpp
  src/transport.cpp
  src/gateway.cpp
  src/collector.cpp
  src/chaos_proxy.cpp
  src/mqtt.cpp
  src/mqtt_bridge.cpp
  src/tls.cpp
  src/udp_auth.cpp
  src/metrics.cpp
  src/loadgen.cpp
  src/event_loop.cpp)
target_include_directories(etg PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
# One version for everything, from project() above: --version prints it.
target_compile_definitions(etg PUBLIC ETG_VERSION="${PROJECT_VERSION}")
target_link_libraries(etg PUBLIC Threads::Threads PRIVATE etg_options)
if(ETG_TLS)
  target_compile_definitions(etg PUBLIC ETG_HAVE_TLS=1)
  target_link_libraries(etg PUBLIC OpenSSL::SSL OpenSSL::Crypto)
else()
  target_compile_definitions(etg PUBLIC ETG_HAVE_TLS=0)
endif()

# ---- programs ---------------------------------------------------------------
add_executable(etg-gateway src/gateway_main.cpp)
target_link_libraries(etg-gateway PRIVATE etg etg_options)

add_executable(etg-collector src/collector_main.cpp)
target_link_libraries(etg-collector PRIVATE etg etg_options)

add_executable(etg-chaos-proxy src/chaos_proxy_main.cpp)
target_link_libraries(etg-chaos-proxy PRIVATE etg etg_options)
add_executable(etg-loadgen src/loadgen_main.cpp)
target_link_libraries(etg-loadgen PRIVATE etg etg_options)

# ---- benchmarks -------------------------------------------------------------
if(ETG_BUILD_BENCH)
  add_executable(bench_ring bench/bench_ring.cpp)
  target_link_libraries(bench_ring PRIVATE etg etg_options)
endif()

# ---- tests ------------------------------------------------------------------
if(ETG_BUILD_TESTS)
  enable_testing()

  string(REPLACE "." "[.]" _version_regex "${PROJECT_VERSION}")
  foreach(program etg-gateway etg-collector etg-chaos-proxy etg-loadgen)
    add_test(NAME Version.${program} COMMAND ${program} --version)
    set_tests_properties(Version.${program} PROPERTIES
      PASS_REGULAR_EXPRESSION "^${program} ${_version_regex}\r?\n?$" TIMEOUT 60)
  endforeach()

  # Use a system GoogleTest when there is one for this target; otherwise
  # (e.g. when cross-compiling for aarch64) build it from source.
  find_package(GTest 1.10 QUIET)
  if(NOT GTest_FOUND)
    include(FetchContent)
    # Pinned to the v1.14.0 commit, so a moved tag cannot change what we build.
    FetchContent_Declare(googletest
      GIT_REPOSITORY https://github.com/google/googletest.git
      GIT_TAG f8d7d77c06936315286eb55f8de22cd23c188571  # v1.14.0
      GIT_SHALLOW FALSE)
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    set(BUILD_GMOCK OFF CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googletest)
    if(NOT TARGET GTest::gtest_main)
      add_library(GTest::gtest_main ALIAS gtest_main)
    endif()
  endif()
  include(GoogleTest)

  add_executable(etg_tests
    tests/test_ring_buffer.cpp
    tests/test_crc32.cpp
    tests/test_protocol.cpp
    tests/test_transport.cpp
    tests/test_retransmit_window.cpp
    tests/test_end_to_end.cpp
    tests/test_chaos.cpp
    tests/test_mqtt_codec.cpp
    tests/test_mqtt_client.cpp
    tests/test_mqtt_bridge.cpp
    tests/test_metrics.cpp
    tests/test_loadgen.cpp
    tests/test_event_loop.cpp
    tests/test_sessions.cpp)
  if(ETG_TLS)
    target_sources(etg_tests PRIVATE tests/test_tls.cpp tests/test_udp_auth.cpp)
  endif()
  target_link_libraries(etg_tests PRIVATE etg etg_options GTest::gtest_main)
  gtest_discover_tests(etg_tests DISCOVERY_MODE PRE_TEST PROPERTIES TIMEOUT 60)

  # Counts every operator new in the process, so it lives in its own binary.
  add_executable(etg_no_alloc_tests tests/test_no_alloc.cpp)
  target_link_libraries(etg_no_alloc_tests PRIVATE etg etg_options GTest::gtest_main)
  # Replacing global operator new trips ASan's new/free pairing check (its
  # runtime ships its own operator new), so that one check is off for this
  # binary only. Every other ASan check stays on.
  gtest_discover_tests(etg_no_alloc_tests DISCOVERY_MODE PRE_TEST
    PROPERTIES TIMEOUT 60 ENVIRONMENT "ASAN_OPTIONS=alloc_dealloc_mismatch=0")
endif()

# ---- fuzzing ------------------------------------------------------------------
if(ETG_FUZZ)
  set(_fuzz_targets frame stream mqtt)
  if(ETG_TLS)
    list(APPEND _fuzz_targets udp_auth)
  endif()
  foreach(target ${_fuzz_targets})
    add_executable(fuzz_${target} fuzz/fuzz_${target}.cpp)
    target_link_libraries(fuzz_${target} PRIVATE etg)
    target_link_options(fuzz_${target} PRIVATE -fsanitize=fuzzer)
  endforeach()
endif()
