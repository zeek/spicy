# Copyright (c) 2020-now by the Zeek Project. See LICENSE for details.

# One file and module per benchmark. Each file is compiled in its own call: Spicy IR falls back for a
# whole compilation, and legacy cannot compile two modules that share a bytes literal in one call.
set(BENCH_SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/unit-vector-size.spicy"
    "${CMAKE_CURRENT_SOURCE_DIR}/unit-vector-lookahead.spicy"
    "${CMAKE_CURRENT_SOURCE_DIR}/regex.spicy"
    "${CMAKE_CURRENT_SOURCE_DIR}/unit-switch.spicy"
    "${CMAKE_CURRENT_SOURCE_DIR}/unit-nested.spicy"
    "${CMAKE_CURRENT_SOURCE_DIR}/unit-bytes.spicy"
)
set(BENCH_MODULE
    Benchmark
    BenchmarkLookahead
    BenchmarkRegex
    BenchmarkSwitch
    BenchmarkNested
    BenchmarkBytes
)
set(SPICY_IR_BENCH_SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/unit-vector-size.spicy"
    "${CMAKE_CURRENT_SOURCE_DIR}/unit-vector-lookahead.spicy"
    "${CMAKE_CURRENT_SOURCE_DIR}/unit-nested.spicy"
    "${CMAKE_CURRENT_SOURCE_DIR}/unit-bytes.spicy"
    "${CMAKE_CURRENT_SOURCE_DIR}/unit-switch.spicy"
    "${CMAKE_CURRENT_SOURCE_DIR}/regex.spicy"
)

set(_generated_sources)
set(_legacy_commands)
foreach(_source _module IN ZIP_LISTS BENCH_SOURCES BENCH_MODULE)
    get_filename_component(_name "${_source}" NAME_WE)
    string(MAKE_C_IDENTIFIER "${_name}" _name)
    list(
        APPEND _generated_sources
        Benchmark_${_name}_${_module}.cc
        Benchmark_${_name}___linker__.cc
    )
    list(
        APPEND _legacy_commands
        COMMAND
        spicyc
        -x
        ${CMAKE_CURRENT_BINARY_DIR}/Benchmark_${_name}
        "${_source}"
    )
endforeach()

set(_ir_generated_sources)
foreach(_source IN LISTS SPICY_IR_BENCH_SOURCES)
    get_filename_component(_name "${_source}" NAME_WE)
    string(MAKE_C_IDENTIFIER "${_name}" _name)
    list(
        APPEND _ir_generated_sources
        IRBench_${_name}__r__spicy_ir_backend.cc
        IRBench_${_name}___linker__.cc
    )
endforeach()

if(CMAKE_VERSION VERSION_GREATER_EQUAL "3.27")
    set_source_files_properties(
        ${_generated_sources}
        ${_ir_generated_sources}
        PROPERTIES SKIP_LINTING ON
    )
endif()

if(BUILD_TOOLCHAIN)
    add_custom_command(
        OUTPUT ${_generated_sources} ${_legacy_commands}
        DEPENDS spicyc ${BENCH_SOURCES}
        COMMENT "Generating C++ code for Benchmark"
    )

    add_executable(spicy-rt-parsing-benchmark EXCLUDE_FROM_ALL parsing.cc ${_generated_sources})
    if(NOT MSVC)
        target_compile_options(spicy-rt-parsing-benchmark PRIVATE -Wall -Wno-error)
    endif()
    target_link_libraries(
        spicy-rt-parsing-benchmark
        PRIVATE $<IF:$<CONFIG:Debug>,spicy-rt-debug,spicy-rt>
    )
    target_link_libraries(
        spicy-rt-parsing-benchmark
        PRIVATE $<IF:$<CONFIG:Debug>,hilti-rt-debug,hilti-rt>
    )
    target_link_libraries(spicy-rt-parsing-benchmark PRIVATE benchmark::benchmark)

    set(_ir_commands)
    foreach(_source IN LISTS SPICY_IR_BENCH_SOURCES)
        get_filename_component(_name "${_source}" NAME_WE)
        string(MAKE_C_IDENTIFIER "${_name}" _name)
        list(
            APPEND _ir_commands
            COMMAND
            ${CMAKE_COMMAND}
            -DSPICYC=$<TARGET_FILE:spicyc>
            -DSOURCE=${_source}
            -P
            ${CMAKE_CURRENT_SOURCE_DIR}/verify-ir-route.cmake
            COMMAND
            spicyc
            --experimental-ir
            -W
            no-unused-field
            -x
            ${CMAKE_CURRENT_BINARY_DIR}/IRBench_${_name}
            "${_source}"
        )
    endforeach()

    add_custom_command(
        OUTPUT ${_ir_generated_sources} ${_ir_commands}
        DEPENDS spicyc ${SPICY_IR_BENCH_SOURCES} ${CMAKE_CURRENT_SOURCE_DIR}/verify-ir-route.cmake
        COMMENT "Generating C++ code for the IR benchmarks"
    )

    add_executable(
        spicy-rt-parsing-ir-benchmark
        EXCLUDE_FROM_ALL
        parsing.cc
        ${_ir_generated_sources}
    )
    target_compile_definitions(spicy-rt-parsing-ir-benchmark PRIVATE SPICY_IR_BENCHMARK)
    if(NOT MSVC)
        target_compile_options(
            spicy-rt-parsing-ir-benchmark
            PRIVATE -Wall -Wno-error -Wno-invalid-offsetof
        )
    endif()
    target_link_libraries(
        spicy-rt-parsing-ir-benchmark
        PRIVATE $<IF:$<CONFIG:Debug>,spicy-rt-debug,spicy-rt>
    )
    target_link_libraries(
        spicy-rt-parsing-ir-benchmark
        PRIVATE $<IF:$<CONFIG:Debug>,hilti-rt-debug,hilti-rt>
    )
    target_link_libraries(spicy-rt-parsing-ir-benchmark PRIVATE benchmark::benchmark)
endif()
