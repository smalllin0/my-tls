file(GLOB SOURCES
    "src/*.cc"
)

idf_component_register(
    SRCS
        ${SOURCES}
    INCLUDE_DIRS
        "include"
    REQUIRES
        "my-asynctcp"
    PRIV_REQUIRES
        "mbedtls"
        "lwip"
        "esp_timer"
)
