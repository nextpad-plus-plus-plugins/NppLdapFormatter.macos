cmake_minimum_required(VERSION 3.20)
project(NppLdapFormatter VERSION 1.0.0 LANGUAGES CXX OBJCXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_OBJCXX_STANDARD 20)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_OSX_DEPLOYMENT_TARGET "11.0")
set(CMAKE_OSX_ARCHITECTURES "arm64;x86_64")
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

# Host plugin interface + Scintilla headers (read-only; NO host changes).
set(NPP_MACOS_DIR      "${CMAKE_SOURCE_DIR}/../../notepad-plus-plus-macos")
set(NPP_PLUGIN_INCLUDE "${NPP_MACOS_DIR}/src")
set(SCINTILLA_INCLUDE  "${NPP_MACOS_DIR}/scintilla/include")

# include/ and src/LdapParser.cpp, src/CoreBudget.cpp are the upstream core, unmodified.
add_library(NppLdapFormatter SHARED src/NppLdapFormatter.mm src/LdapParser.cpp src/CoreBudget.cpp)
target_include_directories(NppLdapFormatter PRIVATE include ${NPP_PLUGIN_INCLUDE} ${SCINTILLA_INCLUDE})
target_link_libraries(NppLdapFormatter PRIVATE "-framework Cocoa")
target_compile_options(NppLdapFormatter PRIVATE
    -Wall -Wno-unused-parameter -fvisibility=hidden
    $<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc>)
set_target_properties(NppLdapFormatter PROPERTIES PREFIX "" SUFFIX ".dylib")
target_link_options(NppLdapFormatter PRIVATE "-Wl,-current_version,${PROJECT_VERSION}")
target_compile_definitions(NppLdapFormatter PRIVATE LDAPF_VERSION_STR="${PROJECT_VERSION}")

# The upstream core test suite, unmodified: ctest or ./build/ldap_parser_tests
enable_testing()
add_executable(ldap_parser_tests tests/LdapParserTests.cpp src/LdapParser.cpp src/CoreBudget.cpp)
target_include_directories(ldap_parser_tests PRIVATE include)
add_test(NAME ldap_parser_tests COMMAND ldap_parser_tests)

# Install layout (loader rule: <folder>/<folder>.dylib).
set(PLUGIN_INSTALL_DIR "$ENV{HOME}/Library/Application Support/Nextpad++/plugins/NppLdapFormatter"
    CACHE PATH "Install folder of the plugin")
install(TARGETS NppLdapFormatter DESTINATION "${PLUGIN_INSTALL_DIR}")
install(FILES "${CMAKE_SOURCE_DIR}/LICENSE" DESTINATION "${PLUGIN_INSTALL_DIR}")
