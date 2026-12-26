cmake_minimum_required(VERSION 3.16)
project(fpe LANGUAGES C)

include(GNUInstallDirs)
find_package(PkgConfig REQUIRED)
pkg_check_modules(JSONC REQUIRED IMPORTED_TARGET json-c)

pkg_check_modules(MNL REQUIRED IMPORTED_TARGET libmnl)
pkg_check_modules(LIBBPF REQUIRED IMPORTED_TARGET libbpf)
find_package(Threads REQUIRED)

if(NOT EXISTS "${FPE_NDPI_ROOT}/lib/libndpi.a" OR
   NOT EXISTS "${FPE_NDPI_ROOT}/include/ndpi/ndpi_api.h")
  message(FATAL_ERROR "Set FPE_NDPI_ROOT to the pinned libnDPI install prefix")
endif()

set(FPE_BUILD_VERSION "" CACHE STRING "Package or release version of this build")
set(FPE_SOURCE_REVISION "" CACHE STRING "Verified FPE source commit or revision of this build")
set(FPE_NDPI_COMMIT "" CACHE STRING "Source commit of the linked libnDPI prefix")

set(FLOWDSCP_MATCHER "${CMAKE_CURRENT_SOURCE_DIR}/src/flowpolicy/policy.c")
set_source_files_properties("${FLOWDSCP_MATCHER}" PROPERTIES COMPILE_DEFINITIONS "policy_load=flowdscp_policy_load")
add_executable(fped "${FLOWDSCP_MATCHER}" src/main.c src/ownership.c src/conntrack.c src/enforce.c src/policy.c src/tc_backend.c src/early_policy.c
  src/native_dpi.c src/native_ring.c src/native_policy.c src/native_profile.c src/native_query.c src/native_runtime.c src/native_replay.c src/native_placement.c src/native_evidence.c)
target_compile_features(fped PRIVATE c_std_11)
target_compile_options(fped PRIVATE -Wall -Wextra -Wpedantic)
target_compile_definitions(fped PRIVATE FPE_TC_BPF FPE_NATIVE_DPI
  FPE_BUILD_VERSION="${FPE_BUILD_VERSION}" FPE_SOURCE_REVISION="${FPE_SOURCE_REVISION}"
  FPE_NDPI_COMMIT="${FPE_NDPI_COMMIT}")
target_include_directories(fped SYSTEM PRIVATE "${FPE_NDPI_ROOT}/include/ndpi")
target_link_libraries(fped PRIVATE PkgConfig::JSONC PkgConfig::MNL PkgConfig::LIBBPF
  "${FPE_NDPI_ROOT}/lib/libndpi.a" m Threads::Threads)

option(FPE_NATIVE_PARALLEL "Enable the parallel native runtime" ON)
if(FPE_NATIVE_PARALLEL)
  target_compile_definitions(fped PRIVATE FPE_NATIVE_PARALLEL)
  target_sources(fped PRIVATE src/native_parallel.c src/native_workers.c)
endif()
install(TARGETS fped RUNTIME DESTINATION ${CMAKE_INSTALL_SBINDIR})

option(FPE_BUILD_BPF "Build and install the TC BPF object using clang" ON)
if(FPE_BUILD_BPF OR FPE_NATIVE_PARALLEL)
  find_program(FPE_BPF_CLANG NAMES clang-19 clang-18 clang-17 clang-16 clang)
  if(NOT FPE_BPF_CLANG)
    message(FATAL_ERROR "Set FPE_BPF_CLANG to a clang executable with the BPF target")
  endif()
  set(FPE_BPF_TARGET "" CACHE STRING "Explicit clang BPF target for a cross-toolchain")
  set(bpf_target "${FPE_BPF_TARGET}")
  if(NOT bpf_target)
    include(TestBigEndian)
    test_big_endian(FPE_BIG_ENDIAN)
    if(FPE_BIG_ENDIAN)
      set(bpf_target bpfeb)
    else()
      set(bpf_target bpfel)
    endif()
  endif()
  set(FPE_BPF_INCLUDE_DIRS "" CACHE STRING "Additional Linux UAPI header directories for clang")
  set(bpf_headers ${LIBBPF_INCLUDE_DIRS} ${FPE_BPF_INCLUDE_DIRS})
  if(CMAKE_LIBRARY_ARCHITECTURE AND IS_DIRECTORY "${CMAKE_SYSROOT}/usr/include/${CMAKE_LIBRARY_ARCHITECTURE}")
    list(APPEND bpf_headers "${CMAKE_SYSROOT}/usr/include/${CMAKE_LIBRARY_ARCHITECTURE}")
  endif()
  set(bpf_includes "")
  foreach(directory IN LISTS bpf_headers)
    list(APPEND bpf_includes "-I${directory}")
  endforeach()
  function(fpe_compile_bpf target source output)
    add_custom_command(OUTPUT "${output}"
      COMMAND "${FPE_BPF_CLANG}" -target ${bpf_target} -O2 -g -Wall -Wextra -Werror
        ${bpf_includes} -c "${source}" -o "${output}"
      DEPENDS "${source}" ${ARGN}
      VERBATIM)
    add_custom_target(${target} ALL DEPENDS "${output}")
  endfunction()
  if(FPE_BUILD_BPF)
    set(mark_source "${CMAKE_CURRENT_SOURCE_DIR}/bpf/mark.bpf.c")
    set(mark_object "${CMAKE_CURRENT_BINARY_DIR}/fpe-mark.bpf.o")
    fpe_compile_bpf(fpe_mark_bpf "${mark_source}" "${mark_object}"
      "${CMAKE_CURRENT_SOURCE_DIR}/bpf/mark.h"
      "${CMAKE_CURRENT_SOURCE_DIR}/bpf/early.h")
    add_dependencies(fped fpe_mark_bpf)
    install(FILES "${mark_object}" DESTINATION "${CMAKE_INSTALL_LIBDIR}/bpf")
    option(FPE_BUILD_MARK_CT "Build optional IPv4/IPv6 conntrack marker" OFF)
    if(FPE_BUILD_MARK_CT)
      set(ct_object "${CMAKE_CURRENT_BINARY_DIR}/mark_ct.bpf.o")
      fpe_compile_bpf(fpe_mark_ct "${CMAKE_CURRENT_SOURCE_DIR}/bpf/mark_ct.bpf.c" "${ct_object}"
        "${mark_source}" bpf/mark.h bpf/ct_lookup.h bpf/early.h)
      add_dependencies(fped fpe_mark_ct)
      install(FILES "${ct_object}" DESTINATION "${CMAKE_INSTALL_LIBDIR}/bpf")
    endif()
  endif()
  if(FPE_NATIVE_PARALLEL)
    set(pair_source "${CMAKE_CURRENT_SOURCE_DIR}/bpf/pair.bpf.c")
    set(pair_object "${CMAKE_CURRENT_BINARY_DIR}/fpe-pair.bpf.o")
    fpe_compile_bpf(fpe_pair_bpf "${pair_source}" "${pair_object}"
      "${CMAKE_CURRENT_SOURCE_DIR}/src/flow_owner.h")
    add_dependencies(fped fpe_pair_bpf)
    install(FILES "${pair_object}" DESTINATION "${CMAKE_INSTALL_LIBDIR}/bpf")
  endif()
endif()

add_executable(fpe-performance src/performance_helper.c)
target_compile_features(fpe-performance PRIVATE c_std_11)
target_compile_definitions(fpe-performance PRIVATE
  FPE_BUILD_VERSION="${FPE_BUILD_VERSION}" FPE_SOURCE_REVISION="${FPE_SOURCE_REVISION}")
target_compile_options(fpe-performance PRIVATE -Wall -Wextra -Wpedantic)
target_link_libraries(fpe-performance PRIVATE PkgConfig::JSONC)
install(TARGETS fpe-performance RUNTIME DESTINATION ${CMAKE_INSTALL_SBINDIR})

option(FPE_HARDENING "Enable compiler and linker security hardening flags" ON)
if(FPE_HARDENING)
  set_target_properties(fped fpe-performance PROPERTIES POSITION_INDEPENDENT_CODE ON)
  foreach(hardened_target IN ITEMS fped fpe-performance)
    target_compile_options(${hardened_target} PRIVATE
      -fstack-protector-strong
      $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-U_FORTIFY_SOURCE>
      $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-D_FORTIFY_SOURCE=2>)
    target_link_options(${hardened_target} PRIVATE -pie -Wl,-z,relro,-z,now)
  endforeach()
endif()

include(CTest)
if(BUILD_TESTING AND NOT CMAKE_CROSSCOMPILING)
  # Only the test targets below rely on assert() for checks and fixture setup.
  add_compile_options(-UNDEBUG)
  add_test(NAME fpe_starter_policy
    COMMAND $<TARGET_FILE:fped> --check-policy "${CMAKE_CURRENT_SOURCE_DIR}/policies/default-starter.json")
  add_test(NAME fpe_runtime_policy_fixture
    COMMAND $<TARGET_FILE:fped> --check-policy "${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/runtime-policy.json")
  add_test(NAME fpe_native_profile
    COMMAND $<TARGET_FILE:fped> --check-native-profile)
  add_test(NAME fpe_version
    COMMAND $<TARGET_FILE:fped> --version)

  add_executable(test_compiled_policy tests/compiled_policy.c "${FLOWDSCP_MATCHER}")
  target_compile_features(test_compiled_policy PRIVATE c_std_11)
  target_compile_definitions(test_compiled_policy PRIVATE policy_load=flowdscp_policy_load)
  target_include_directories(test_compiled_policy PRIVATE src/flowpolicy)
  target_link_libraries(test_compiled_policy PRIVATE PkgConfig::JSONC Threads::Threads)
  add_test(NAME fpe_compiled_policy COMMAND test_compiled_policy)

  add_executable(test_ipv6_options tests/ipv6_options.c)
  target_compile_features(test_ipv6_options PRIVATE c_std_11)
  target_link_libraries(test_ipv6_options PRIVATE PkgConfig::LIBBPF)
  add_test(NAME fpe_ipv6_options COMMAND test_ipv6_options)

  add_executable(test_l3_marking tests/l3_marking.c)
  target_compile_features(test_l3_marking PRIVATE c_std_11)
  target_link_libraries(test_l3_marking PRIVATE PkgConfig::LIBBPF)
  add_test(NAME fpe_l3_marking COMMAND test_l3_marking)

  add_executable(test_bpf_a2_logic tests/bpf_a2_logic.c src/early_policy.c src/policy.c "${FLOWDSCP_MATCHER}")
  target_compile_features(test_bpf_a2_logic PRIVATE c_std_11)
  target_include_directories(test_bpf_a2_logic PRIVATE src)
  target_link_libraries(test_bpf_a2_logic PRIVATE PkgConfig::LIBBPF PkgConfig::JSONC Threads::Threads)
  add_test(NAME fpe_bpf_a2_logic COMMAND test_bpf_a2_logic)

  add_executable(test_bpf_ct_a2_logic tests/bpf_ct_a2_logic.c)
  target_compile_features(test_bpf_ct_a2_logic PRIVATE c_std_11)
  target_link_libraries(test_bpf_ct_a2_logic PRIVATE PkgConfig::LIBBPF)
  add_test(NAME fpe_bpf_ct_a2_logic COMMAND test_bpf_ct_a2_logic)

  add_executable(test_conntrack_resilience tests/conntrack_resilience.c)
  target_compile_features(test_conntrack_resilience PRIVATE c_std_11)
  target_compile_definitions(test_conntrack_resilience PRIVATE FPE_NATIVE_DPI)
  target_link_options(test_conntrack_resilience PRIVATE
    -Wl,--wrap=mnl_socket_sendto,--wrap=mnl_socket_recvfrom,--wrap=mnl_socket_get_portid,--wrap=mnl_socket_get_fd)
  target_link_libraries(test_conntrack_resilience PRIVATE PkgConfig::MNL)
  add_test(NAME fpe_conntrack_resilience COMMAND test_conntrack_resilience)

  add_executable(test_retention tests/retention.c src/enforce.c src/native_runtime.c)
  target_compile_features(test_retention PRIVATE c_std_11)
  target_compile_definitions(test_retention PRIVATE FPE_TC_BPF FPE_NATIVE_DPI)
  target_compile_options(test_retention PRIVATE -ffunction-sections)
  target_link_options(test_retention PRIVATE -Wl,--wrap=clock_gettime,--gc-sections)
  target_link_libraries(test_retention PRIVATE PkgConfig::JSONC)
  add_test(NAME fpe_retention COMMAND test_retention)

  add_executable(test_mirror_scoping tests/mirror_scoping.c src/native_dpi.c src/conntrack.c)
  target_compile_features(test_mirror_scoping PRIVATE c_std_11)
  target_compile_definitions(test_mirror_scoping PRIVATE FPE_NATIVE_DPI)
  target_include_directories(test_mirror_scoping SYSTEM PRIVATE "${FPE_NDPI_ROOT}/include/ndpi")
  target_link_libraries(test_mirror_scoping PRIVATE "${FPE_NDPI_ROOT}/lib/libndpi.a" PkgConfig::MNL m Threads::Threads)
  add_test(NAME fpe_mirror_scoping COMMAND test_mirror_scoping)

  add_executable(test_mirror_fallback tests/mirror_fallback.c src/enforce.c src/native_query.c
    src/native_evidence.c src/native_policy.c src/policy.c "${FLOWDSCP_MATCHER}")
  target_compile_features(test_mirror_fallback PRIVATE c_std_11)
  target_compile_definitions(test_mirror_fallback PRIVATE FPE_NATIVE_DPI FPE_TC_BPF
    FPE_BUILD_VERSION="" FPE_SOURCE_REVISION="" FPE_NDPI_COMMIT="")
  target_compile_options(test_mirror_fallback PRIVATE -ffunction-sections -fdata-sections)
  target_link_options(test_mirror_fallback PRIVATE -Wl,--gc-sections)
  target_include_directories(test_mirror_fallback PRIVATE src)
  target_link_libraries(test_mirror_fallback PRIVATE PkgConfig::JSONC)
  add_test(NAME fpe_mirror_fallback COMMAND test_mirror_fallback)

  add_executable(test_mirror_fallback_parallel tests/mirror_fallback_parallel.c src/enforce.c
    src/native_query.c src/native_evidence.c src/native_policy.c src/policy.c "${FLOWDSCP_MATCHER}")
  target_compile_features(test_mirror_fallback_parallel PRIVATE c_std_11)
  target_compile_definitions(test_mirror_fallback_parallel PRIVATE FPE_NATIVE_DPI FPE_TC_BPF FPE_NATIVE_PARALLEL)
  target_compile_options(test_mirror_fallback_parallel PRIVATE -ffunction-sections -fdata-sections)
  target_link_options(test_mirror_fallback_parallel PRIVATE -Wl,--gc-sections)
  target_include_directories(test_mirror_fallback_parallel PRIVATE src)
  target_link_libraries(test_mirror_fallback_parallel PRIVATE PkgConfig::JSONC Threads::Threads)
  add_test(NAME fpe_mirror_fallback_parallel COMMAND test_mirror_fallback_parallel)

  add_executable(test_native_dpi_hardening tests/native_dpi_hardening.c src/conntrack.c)
  target_compile_features(test_native_dpi_hardening PRIVATE c_std_11)
  target_compile_definitions(test_native_dpi_hardening PRIVATE FPE_NATIVE_DPI)
  target_include_directories(test_native_dpi_hardening SYSTEM PRIVATE "${FPE_NDPI_ROOT}/include/ndpi")
  target_link_libraries(test_native_dpi_hardening PRIVATE "${FPE_NDPI_ROOT}/lib/libndpi.a" PkgConfig::MNL m Threads::Threads)
  add_test(NAME fpe_native_dpi_hardening COMMAND test_native_dpi_hardening)

  add_executable(test_parallel_resilience tests/parallel_resilience.c src/enforce.c
    src/native_query.c src/native_evidence.c src/native_policy.c src/policy.c "${FLOWDSCP_MATCHER}")
  target_compile_features(test_parallel_resilience PRIVATE c_std_11)
  target_compile_definitions(test_parallel_resilience PRIVATE FPE_NATIVE_DPI FPE_TC_BPF FPE_NATIVE_PARALLEL)
  target_compile_options(test_parallel_resilience PRIVATE -ffunction-sections -fdata-sections)
  target_link_options(test_parallel_resilience PRIVATE -Wl,--gc-sections)
  target_include_directories(test_parallel_resilience PRIVATE src)
  target_link_libraries(test_parallel_resilience PRIVATE PkgConfig::JSONC Threads::Threads)
  add_test(NAME fpe_parallel_resilience COMMAND test_parallel_resilience)

  find_package(Python3 COMPONENTS Interpreter)
  if(Python3_FOUND)
    add_test(NAME fpe_check_policy_cli
      COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_policy_cli.py" $<TARGET_FILE:fped>)
    add_test(NAME fpe_native_replay
      COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/native-replay.py" $<TARGET_FILE:fped>)
    if(FPE_BUILD_BPF)
      set(stock_check --objects-only)
      if(NOT FPE_NATIVE_PARALLEL)
        set(stock_check --marker-only)
      endif()
      add_test(NAME fpe_stock_bpf_objects
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/stock-compatibility.py"
          "${CMAKE_CURRENT_BINARY_DIR}" ${stock_check})
    endif()
  endif()
endif()
