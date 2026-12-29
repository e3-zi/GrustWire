cmake_minimum_required(VERSION 3.16)
project(ra-app LANGUAGES CXX)

file(READ "${CMAKE_CURRENT_SOURCE_DIR}/../rust-anything/Cargo.toml" RA_CARGO_TOML)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/../rust-anything/Cargo.toml")
string(REGEX MATCH "version = \"([0-9]+\\.[0-9]+\\.[0-9]+)\"" _RA_VER_MATCH "${RA_CARGO_TOML}")
set(RA_APP_VERSION "${CMAKE_MATCH_1}")
if(NOT RA_APP_VERSION)
    set(RA_APP_VERSION "0.0.0")
endif()
message(STATUS "GrustWire version: ${RA_APP_VERSION}")

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)

find_package(Qt6 REQUIRED COMPONENTS Core Gui Widgets Svg Network)

set(RA_FFI_LIB "${CMAKE_CURRENT_SOURCE_DIR}/../rust-anything/target/release/libra_ffi.a")
if(NOT EXISTS "${RA_FFI_LIB}")
    message(FATAL_ERROR "libra_ffi.a not found at ${RA_FFI_LIB}. Run cargo build --release --workspace first.")
endif()

add_executable(ra-app
    main.cpp
    splash.h
    splash.cpp
    graph_widget.h
    graph_widget.cpp
    updater.h
    updater.cpp
    ra_ffi.h
    themes.qrc
)

target_include_directories(ra-app PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
target_compile_definitions(ra-app PRIVATE RA_APP_VERSION="${RA_APP_VERSION}")
target_link_libraries(ra-app PRIVATE
    Qt6::Core
    Qt6::Gui
    Qt6::Widgets
    Qt6::Svg
    Qt6::Network
    "${RA_FFI_LIB}"
    sqlite3
    pthread
    dl
    m
)
