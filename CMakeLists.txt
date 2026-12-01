cmake_minimum_required(VERSION 3.25)

set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT Embedded)
cmake_policy(SET CMP0141 NEW)
if ("${CMAKE_SYSTEM_NAME}" STREQUAL "iOS" OR IOS)
    add_definitions(-DTARGET_PLATFORM_IOS)
else()
    add_definitions(-DTARGET_PLATFORM_MAC)
endif()

project(TulipHookRoot LANGUAGES CXX C)

if (NOT COMMAND CPMAddPackage)
    include(cmake/CPM.cmake)
endif()

option(TULIP_LINK_SOURCE "Link to TulipHook source files, including external libs" OFF)
option(TULIP_BUILD_DYNAMIC "Build TulipHook as a dynamic library" OFF)

if(TULIP_LINK_SOURCE OR PROJECT_IS_TOP_LEVEL)
	if(ANDROID OR UNIX OR APPLE)
		add_subdirectory(libraries/dobby)
	endif()
	add_subdirectory(src)
endif()

if(PROJECT_IS_TOP_LEVEL AND NOT TULIP_DONT_BUILD_TESTS)
	add_subdirectory(test)
endif()

if (NOT TARGET GeodeResult)
	CPMAddPackage("gh:geode-sdk/result#1668d22e")
endif()

add_library(TulipHookInclude INTERFACE)
target_include_directories(TulipHookInclude INTERFACE
	${TulipHookRoot_SOURCE_DIR}/include
)

target_link_libraries(TulipHookInclude INTERFACE GeodeResult)
