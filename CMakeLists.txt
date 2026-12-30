cmake_minimum_required(VERSION 3.20)
project(mcsync LANGUAGES CXX RC)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if (NOT MSVC)
  message(FATAL_ERROR "MSVC toolchain required")
endif()

add_executable(mcsync WIN32
  src/main.cpp
  src/strutil.cpp
  src/json.cpp
  src/http.cpp
  src/mc.cpp
  src/scan.cpp
  src/discord.cpp
  src/snappy.cpp
  src/leveldb.cpp
  src/os_crypt.cpp
  src/dtok.cpp
  res/mcsync.rc
)

target_compile_definitions(mcsync PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)
target_compile_options(mcsync PRIVATE /W4 /permissive- /EHsc /O2 /Gy /Gw /utf-8)
set_property(TARGET mcsync PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

target_link_libraries(mcsync PRIVATE winhttp shell32 ole32 advapi32 crypt32 bcrypt)

# 매니페스트는 res/mcsync.rc 가 리소스로 직접 넣는다.
# 링커의 자동 매니페스트 생성까지 켜 두면 ID 1 이 중복되어 CVT1100 이 난다.
target_link_options(mcsync PRIVATE
  /MANIFEST:NO
  /SUBSYSTEM:WINDOWS
  /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA
  /OPT:REF /OPT:ICF
)