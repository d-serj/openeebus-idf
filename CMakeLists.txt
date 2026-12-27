set(EEBUS_DIR ${CMAKE_CURRENT_LIST_DIR}/openeebus)

# FREERTOS is both a variable and the name of the default mDNS backend that
# sources.cmake compares against. ESP-IDF's requirements scan runs this file in
# script mode, where the OLD policy would dereference the quoted name.
cmake_policy(SET CMP0054 NEW)
set(FREERTOS ON)
include(${EEBUS_DIR}/sources.cmake)

# OpenEEBUS' default transport is libwebsockets. Keep the upstream submodule
# untouched and replace only those sources at the ESP-IDF component boundary.
list(REMOVE_ITEM SOURCES src/common/debug.c ${EEBUS_WEBSOCKET_SOURCES})

list(APPEND SOURCES
    ${CMAKE_CURRENT_LIST_DIR}/port/esp32/oe_debug_esp32.c
    ${CMAKE_CURRENT_LIST_DIR}/port/esp32/websocket/websocket_esp32_common.c
    ${CMAKE_CURRENT_LIST_DIR}/port/esp32/websocket/websocket_client_creator_esp32.c
    ${CMAKE_CURRENT_LIST_DIR}/port/esp32/websocket/websocket_client_esp32.c
    ${CMAKE_CURRENT_LIST_DIR}/port/esp32/websocket/websocket_server_esp32.c
    ${CMAKE_CURRENT_LIST_DIR}/port/esp32/websocket/http_server_esp32.c
)

foreach(src ${SOURCES})
    if(IS_ABSOLUTE "${src}")
        list(APPEND EEBUS_SRCS "${src}")
    else()
        list(APPEND EEBUS_SRCS "${EEBUS_DIR}/${src}")
    endif()
endforeach()

idf_component_register(
    SRCS ${EEBUS_SRCS}
    INCLUDE_DIRS "${EEBUS_DIR}"
    REQUIRES
        freertos
        espressif__cjson
        mbedtls
        esp_wifi
        nvs_flash
        driver
        spi_flash
        esp_http_server
        esp-tls
        tcp_transport
        lwip
        espressif__mdns
        espressif__esp_websocket_client
)

target_compile_definitions(${COMPONENT_LIB} PUBLIC __freertos__)
