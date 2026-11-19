file(GLOB SOURCES
    src/*.cc
)

idf_component_register(
    SRCS
        ${SOURCES}
    INCLUDE_DIRS
        "include"
    EMBED_TXTFILES
        "ca/default_key.pem"    # 默认服务端私钥（自签名，签发给 192.168.4.1）
        "ca/default_cert.pem"   # 默认服务端证书
    REQUIRES
        "my-asynctcp"
    PRIV_REQUIRES
        "mbedtls"
        "lwip"
        "esp_timer"
)
