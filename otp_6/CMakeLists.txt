cmake_minimum_required(VERSION 3.16)
project(otp_auth CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)
find_package(SQLite3 REQUIRED)

include(FetchContent)
set(JSON_BuildTests OFF CACHE INTERNAL "")
FetchContent_Declare(httplib
  GIT_REPOSITORY https://github.com/yhirose/cpp-httplib.git
  GIT_TAG v0.18.3)          # 最新タグに変更可
FetchContent_Declare(json
  GIT_REPOSITORY https://github.com/nlohmann/json.git
  GIT_TAG v3.11.3)
FetchContent_Declare(qrcodegen
  GIT_REPOSITORY https://github.com/nayuki/QR-Code-generator.git
  GIT_TAG v1.8.0)
FetchContent_MakeAvailable(httplib json qrcodegen)

add_executable(otp_auth
  src/main.cpp src/crypto.cpp src/otp.cpp src/qr.cpp src/db.cpp
  ${qrcodegen_SOURCE_DIR}/cpp/qrcodegen.cpp)

target_include_directories(otp_auth PRIVATE src ${qrcodegen_SOURCE_DIR}/cpp)
target_compile_definitions(otp_auth PRIVATE CPPHTTPLIB_OPENSSL_SUPPORT)
target_link_libraries(otp_auth PRIVATE
  httplib::httplib nlohmann_json::nlohmann_json
  OpenSSL::SSL OpenSSL::Crypto SQLite::SQLite3 Threads::Threads)