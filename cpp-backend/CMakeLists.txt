cmake_minimum_required(VERSION 3.20)
project(waves_knowledge_hub_cpp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

include(FetchContent)

# HTTP server and JSON dependencies are fetched at build time.
FetchContent_Declare(
    cpp_httplib
    GIT_REPOSITORY https://github.com/yhirose/cpp-httplib.git
    GIT_TAG v0.18.3
    GIT_SHALLOW TRUE
)
FetchContent_MakeAvailable(cpp_httplib)

FetchContent_Declare(
    nlohmann_json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG v3.12.0
    GIT_SHALLOW TRUE
)
FetchContent_MakeAvailable(nlohmann_json)

find_package(PostgreSQL REQUIRED)
find_package(OpenSSL REQUIRED)

add_executable(waves-cpp-api src/main.cpp)
target_link_libraries(waves-cpp-api PRIVATE
    httplib::httplib
    nlohmann_json::nlohmann_json
    PostgreSQL::PostgreSQL
    OpenSSL::Crypto
)

if(UNIX AND NOT APPLE)
    target_link_libraries(waves-cpp-api PRIVATE pthread)
endif()
