cmake_minimum_required(VERSION 3.4...3.18)
project(postquant_mlkem)

# Add pybind11 subdirectory
add_subdirectory(pybind11)

# Set C/C++ standards
set(CMAKE_C_STANDARD 99)
set(CMAKE_CXX_STANDARD 11)

# ==============================================================================
# Find liboqs
# ==============================================================================
# First try to find liboqs using pkg-config
find_package(PkgConfig)
if(PkgConfig_FOUND)
    pkg_check_modules(LIBOQS liboqs)
endif()

# If pkg-config didn't find it, try standard CMake find
if(NOT LIBOQS_FOUND)
    find_path(LIBOQS_INCLUDE_DIR 
        NAMES oqs/oqs.h
        PATHS 
            /usr/include
            /usr/local/include
            $ENV{HOME}/.local/include
            ${CMAKE_INSTALL_PREFIX}/include
    )
    
    find_library(LIBOQS_LIBRARY
        NAMES oqs
        PATHS
            /usr/lib
            /usr/local/lib
            $ENV{HOME}/.local/lib
            ${CMAKE_INSTALL_PREFIX}/lib
    )
    
    if(LIBOQS_INCLUDE_DIR AND LIBOQS_LIBRARY)
        set(LIBOQS_FOUND TRUE)
        set(LIBOQS_INCLUDE_DIRS ${LIBOQS_INCLUDE_DIR})
        set(LIBOQS_LIBRARIES ${LIBOQS_LIBRARY})
        message(STATUS "Found liboqs: ${LIBOQS_LIBRARY}")
    else()
        message(FATAL_ERROR "liboqs not found! Please install it first:
        
    git clone https://github.com/open-quantum-safe/liboqs.git
    cd liboqs
    mkdir build && cd build
    cmake -DCMAKE_INSTALL_PREFIX=$HOME/.local ..
    make -j$(nproc)
    make install
    
Then set environment variable:
    export PKG_CONFIG_PATH=$HOME/.local/lib/pkgconfig:$PKG_CONFIG_PATH
        ")
    endif()
endif()

# ==============================================================================
# Compiler Flags
# ==============================================================================
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

if(MSVC)
    add_compile_options(/W4)
else()
    add_compile_options(-Wall -Wextra -O3)
endif()

# ==============================================================================
# Create Python Module
# ==============================================================================
pybind11_add_module(postquantume src/main.cpp)

# Include directories
target_include_directories(postquantume PRIVATE
    ${LIBOQS_INCLUDE_DIRS}
)

# Link libraries
target_link_libraries(postquantume PRIVATE
    ${LIBOQS_LIBRARIES}
)

# EXAMPLE_VERSION_INFO is defined by setup.py
target_compile_definitions(postquantume
    PRIVATE VERSION_INFO=${EXAMPLE_VERSION_INFO}
)

# ==============================================================================
# Platform-specific Configuration
# ==============================================================================
# Link against system libraries if needed
if(UNIX AND NOT APPLE)
    target_link_libraries(postquantume PRIVATE m)
endif()

# ==============================================================================
# Installation
# ==============================================================================
install(TARGETS postquantume LIBRARY DESTINATION .)
