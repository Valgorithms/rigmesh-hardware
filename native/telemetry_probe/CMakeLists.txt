cmake_minimum_required(VERSION 3.16)
project(rigmesh_telemetry_probe LANGUAGES C)

add_executable(telemetry_probe telemetry_probe.c)
target_compile_features(telemetry_probe PRIVATE c_std_11)
set_target_properties(telemetry_probe PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS OFF
)

if(MSVC)
    target_compile_options(telemetry_probe PRIVATE /W4 /WX)
else()
    target_compile_options(telemetry_probe PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(WIN32)
    target_link_libraries(telemetry_probe PRIVATE kernel32)
endif()
