# CMakeLists.txt — Builds self-contained userspace mount.apfs helper (OpenSSL + libkeyutils)
cmake_minimum_required(VERSION 3.16)
project(apfs-utils VERSION 0.3.22 LANGUAGES CXX)

include(GNUInstallDirs)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL REQUIRED)
find_library(KEYUTILS_LIB NAMES keyutils REQUIRED)
find_path(KEYUTILS_INCLUDE_DIR NAMES keyutils.h REQUIRED)

add_library(apfs_keybag STATIC
  src/apfs_keybag.cpp
)
target_include_directories(apfs_keybag PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/src"
)
target_link_libraries(apfs_keybag PUBLIC
  OpenSSL::Crypto
)
target_compile_options(apfs_keybag PRIVATE -Wall -Wextra -Wpedantic)
if(NOT CMAKE_CXX_FLAGS MATCHES "sanitize")
  target_compile_options(apfs_keybag PRIVATE -fstack-protector-strong -fPIE)
  target_compile_definitions(apfs_keybag PRIVATE $<$<CONFIG:Release>:_FORTIFY_SOURCE=2>)
endif()

add_executable(mount.apfs
  src/mount.apfs.cpp
)
target_include_directories(mount.apfs PRIVATE
  "${KEYUTILS_INCLUDE_DIR}"
)
target_link_libraries(mount.apfs PRIVATE
  apfs_keybag
  OpenSSL::Crypto
  ${KEYUTILS_LIB}
)
target_compile_options(mount.apfs PRIVATE -Wall -Wextra -Wpedantic)
if(NOT CMAKE_CXX_FLAGS MATCHES "sanitize")
  target_compile_options(mount.apfs PRIVATE -fstack-protector-strong -fPIE)
  target_compile_definitions(mount.apfs PRIVATE $<$<CONFIG:Release>:_FORTIFY_SOURCE=2>)
  target_link_options(mount.apfs PRIVATE -pie -Wl,-z,relro,-z,now)
endif()

install(TARGETS mount.apfs RUNTIME DESTINATION "${CMAKE_INSTALL_SBINDIR}")
