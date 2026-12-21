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
option(FPE_NATIVE_WORKER_PROOF "Build the isolated native worker prototype" OFF)
if(FPE_NATIVE_PARALLEL)
  target_compile_definitions(fped PRIVATE FPE_NATIVE_PARALLEL)
  target_sources(fped PRIVATE src/native_parallel.c src/native_workers.c)
endif()
install(TARGETS fped RUNTIME DESTINATION ${CMAKE_INSTALL_SBINDIR})

option(FPE_BUILD_BPF "Build and install the TC BPF object using clang" ON)
if(FPE_BUILD_BPF OR FPE_NATIVE_WORKER_PROOF OR FPE_NATIVE_PARALLEL)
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
  if(FPE_NATIVE_WORKER_PROOF OR FPE_NATIVE_PARALLEL)
    set(pair_source "${CMAKE_CURRENT_SOURCE_DIR}/bpf/pair.bpf.c")
    set(pair_object "${CMAKE_CURRENT_BINARY_DIR}/fpe-pair.bpf.o")
    fpe_compile_bpf(fpe_pair_bpf "${pair_source}" "${pair_object}"
      "${CMAKE_CURRENT_SOURCE_DIR}/src/flow_owner.h")
    if(FPE_NATIVE_PARALLEL)
      add_dependencies(fped fpe_pair_bpf)
      install(FILES "${pair_object}" DESTINATION "${CMAKE_INSTALL_LIBDIR}/bpf")
    endif()
  endif()
  if(FPE_NATIVE_WORKER_PROOF)
    add_executable(fpe-worker-proof experimental/native-workers/check.c src/native_dpi.c src/native_ring.c src/native_workers.c src/native_placement.c)
    target_compile_features(fpe-worker-proof PRIVATE c_std_11)
    target_compile_options(fpe-worker-proof PRIVATE -Wall -Wextra -Wpedantic)
    target_include_directories(fpe-worker-proof PRIVATE src)
    target_include_directories(fpe-worker-proof SYSTEM PRIVATE "${FPE_NDPI_ROOT}/include/ndpi")
    target_link_libraries(fpe-worker-proof PRIVATE PkgConfig::LIBBPF PkgConfig::JSONC
      "${FPE_NDPI_ROOT}/lib/libndpi.a" Threads::Threads m)
    add_dependencies(fpe-worker-proof fpe_pair_bpf)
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
      $<$<NOT:$<CONFIG:Debug>>:-U_FORTIFY_SOURCE>
      $<$<NOT:$<CONFIG:Debug>>:-D_FORTIFY_SOURCE=2>)
    target_link_options(${hardened_target} PRIVATE -pie -Wl,-z,relro,-z,now)
  endforeach()
endif()
