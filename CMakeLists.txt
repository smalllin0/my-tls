# 显式列出，不用 file(GLOB)：IDF 预扫描阶段带 CONFIGURE_DEPENDS 的 GLOB 会报
# "invalid for script and find package modes"；不带的则新增 .cc 不进构建，
# 症状是链接期 undefined reference。
idf_component_register(
    SRCS
        "src/my_tls.cc"
        "src/tls_alert.cc"
        "src/tls_RecordEngine.cc"
        "src/TlsTransport.cc"   # TlsConnection → net::ITransport 适配器
        "src/TlsClientStage.cc" # TLS 客户端握手 → AsyncClient 的第二阶段
        "src/AsyncTlsClient.cc" # 一条 TLS 连接的门面（stage + AsyncClient 装配）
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
