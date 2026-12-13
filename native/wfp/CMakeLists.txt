cmake_minimum_required(VERSION 3.24)
project(aegis_wfp VERSION 2.0.0 LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "aegis_wfp targets Windows x64 exclusively.")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(aegis_wfp SHARED
    src/wfp_engine.cpp
    src/wfp_exports.def
)

target_include_directories(aegis_wfp
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)

target_compile_definitions(aegis_wfp
    PRIVATE
        AEGIS_WFP_EXPORTS
        UNICODE
        _UNICODE
        WIN32_LEAN_AND_MEAN
        NOMINMAX
        _WIN32_WINNT=0x0A00
)

if(MSVC)
    target_compile_options(aegis_wfp PRIVATE
        /W4
        /WX
        /permissive-
        /sdl
        /guard:cf
        /Qspectre-
        /EHsc
        /utf-8
    )
    target_link_options(aegis_wfp PRIVATE
        /GUARD:CF
        /DYNAMICBASE
        /NXCOMPAT
        /HIGHENTROPYVA
        /OPT:REF
        /OPT:ICF
    )
    set_property(TARGET aegis_wfp PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

target_link_libraries(aegis_wfp PRIVATE
    fwpuclnt
    iphlpapi
    rpcrt4
    advapi32
    ws2_32
)

set_target_properties(aegis_wfp PROPERTIES
    OUTPUT_NAME "aegis_wfp"
    PREFIX ""
    SUFFIX ".dll"
)

# Native unit test binary exercising policy planner & ABI invariants without requiring admin
add_executable(aegis_wfp_tests
    tests/wfp_planner_tests.cpp
    src/wfp_engine.cpp
)

target_include_directories(aegis_wfp_tests PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_definitions(aegis_wfp_tests PRIVATE
    AEGIS_WFP_EXPORTS
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _WIN32_WINNT=0x0A00
)

if(MSVC)
    target_compile_options(aegis_wfp_tests PRIVATE /W4 /WX /permissive- /EHsc /utf-8)
    set_property(TARGET aegis_wfp_tests PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

target_link_libraries(aegis_wfp_tests PRIVATE
    fwpuclnt
    iphlpapi
    rpcrt4
    advapi32
    ws2_32
)
