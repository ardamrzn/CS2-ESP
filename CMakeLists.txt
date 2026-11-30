cmake_minimum_required(VERSION 3.20)
project(cs2esp CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} /SUBSYSTEM:WINDOWS")

add_executable(cs2esp WIN32
    main.cpp
)

target_link_libraries(cs2esp PRIVATE
    dwmapi
    psapi
)

# single self-contained exe — no extra DLLs needed (all system libs)
set_target_properties(cs2esp PROPERTIES
    OUTPUT_NAME "cs2esp"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_SOURCE_DIR}/bin"
)

# strip debug info from release build to reduce size
target_compile_options(cs2esp PRIVATE
    $<$<CONFIG:Release>:/O2 /GL /GS->
)
target_link_options(cs2esp PRIVATE
    $<$<CONFIG:Release>:/LTCG /OPT:REF /OPT:ICF>
)
