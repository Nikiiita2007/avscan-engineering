# Header-only library plus the ./build/server executable and its tests.
add_library(httpd INTERFACE)
target_include_directories(httpd INTERFACE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(httpd INTERFACE Threads::Threads)

add_executable(httpd_server ${CMAKE_SOURCE_DIR}/apps/httpd_main.cpp)
target_link_libraries(httpd_server PRIVATE httpd)
set_target_properties(httpd_server PROPERTIES OUTPUT_NAME server RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})

add_executable(httpd_tests ${CMAKE_SOURCE_DIR}/tests/httpd_test.cpp)
target_link_libraries(httpd_tests PRIVATE httpd)
add_test(NAME httpd COMMAND httpd_tests)
