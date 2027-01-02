# ==============================================================================
# PROJECT: CTS Zero Trust Engine (ZTE) - Layer 7 mTLS Gateway & SDUI Aggregator
# VENDOR:  Cel-Tech-Serv Pty Ltd (https://celtechserv.com)
# LICENSE: GNU Affero General Public License v3.0 or later (AGPL-3.0-or-later)
# ==============================================================================
cmake_minimum_required(VERSION 3.16...3.30)
project(CTSZeroTrustEngine
    VERSION 1.2.0
    DESCRIPTION "Cel-Tech-Serv Pty Ltd - CTS Zero Trust Engine mTLS API Gateway"
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(INCLUDE_DIR "${CMAKE_CURRENT_BINARY_DIR}/third_party")
file(MAKE_DIRECTORY "${INCLUDE_DIR}/nlohmann")

if(NOT EXISTS "${INCLUDE_DIR}/nlohmann/json.hpp")
    file(DOWNLOAD
        "https://github.com/nlohmann/json/releases/download/v3.11.3/json.hpp"
        "${INCLUDE_DIR}/nlohmann/json.hpp"
        TLS_VERIFY ON
    )
endif()

if(NOT EXISTS "${INCLUDE_DIR}/httplib.h")
    file(DOWNLOAD
        "https://raw.githubusercontent.com/yhirose/cpp-httplib/v0.14.1/httplib.h"
        "${INCLUDE_DIR}/httplib.h"
        TLS_VERIFY ON
    )
endif()

find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(libpqxx CONFIG REQUIRED)
find_package(PkgConfig REQUIRED)

pkg_check_modules(SODIUM REQUIRED IMPORTED_TARGET libsodium)
pkg_check_modules(PQ REQUIRED IMPORTED_TARGET libpq)

set(CTS_SOURCES
    src/main.cpp
    src/zero_trust_engine.cpp
    src/db_engine.cpp
    src/emailer.cpp
    src/sdui.cpp
    src/plugin_api.cpp
)

# Auto-discover compiled-in C++20 endpoint expansion plugins from ../plugins
set(CTS_PLUGIN_SOURCES "")
set(CTS_ROOT_PLUGINS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../plugins")
if(EXISTS "${CTS_ROOT_PLUGINS_DIR}")
    file(GLOB_RECURSE CTS_DISCOVERED_PLUGINS CONFIGURE_DEPENDS
        "${CTS_ROOT_PLUGINS_DIR}/*.cpp"
    )
    list(APPEND CTS_PLUGIN_SOURCES ${CTS_DISCOVERED_PLUGINS})
endif()

foreach(PLUGIN_SRC IN LISTS CTS_PLUGIN_SOURCES)
    message(STATUS "[Cel-Tech-Serv ZTE] Compiling endpoint plugin: ${PLUGIN_SRC}")
endforeach()

add_executable(cts_api ${CTS_SOURCES} ${CTS_PLUGIN_SOURCES})

target_compile_definitions(cts_api PRIVATE
    CPPHTTPLIB_OPENSSL_SUPPORT
    CPPHTTPLIB_THREAD_POOL_COUNT=64
    CTS_ENGINE_VENDOR="Cel-Tech-Serv Pty Ltd"
    CTS_ENGINE_NAME="CTS Zero Trust Engine"
    CTS_ENGINE_LICENSE="AGPL-3.0-or-later"
    CTS_ENGINE_VERSION="${PROJECT_VERSION}"
)

target_compile_options(cts_api PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Wconversion
    -Wsign-conversion
)

target_include_directories(cts_api SYSTEM PRIVATE
    ${INCLUDE_DIR}
)

target_include_directories(cts_api PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

if(EXISTS "${CTS_ROOT_PLUGINS_DIR}")
    target_include_directories(cts_api PRIVATE "${CTS_ROOT_PLUGINS_DIR}")
endif()

target_link_libraries(cts_api PRIVATE
    Threads::Threads
    OpenSSL::SSL
    OpenSSL::Crypto
    libpqxx::pqxx
    PkgConfig::PQ
    PkgConfig::SODIUM
    PocoNetSSL
    PocoNet
    PocoCrypto
    PocoFoundation
    PocoUtil
)

include(GNUInstallDirs)
install(TARGETS cts_api RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
install(DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/public/"
    DESTINATION "${CMAKE_INSTALL_DATADIR}/cts_api/public"
)