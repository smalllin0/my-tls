#ifndef _MY_TLS_IMPL_H_
#define _MY_TLS_IMPL_H_


#include <atomic>
#include <cstddef>
#include "sdkconfig.h"
#include "mbedtls/build_info.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/pk.h"
#include "freertos/semphr.h"

#include "my_tls.h"

/// @brief 服务端 / 客户端共用的控制面骨架
/// @note 两端的差别只有三处，都落在"谁来填"上：
///         1. ssl_config_defaults 的角色（IS_SERVER / IS_CLIENT）；
///         2. 自己出示的证书（服务端必填；客户端只有 mTLS 才填）；
///         3. 用来校验对端的 CA（客户端要用；服务端 authmode=NONE 不用）。
///       握手闸门、连接计数、明文环容量这些两端完全一样，所以合在一起，
///       免得两个 Impl 各写一遍、日后改一处漏一处。
struct TlsCore {
    mbedtls_ssl_config    ssl_conf;                 // 连接共享的 SSL 配置模板
    mbedtls_x509_crt      own_cert;                 // 本端出示的证书
    mbedtls_pk_context    own_key;                  // 本端私钥
    mbedtls_x509_crt      ca_chain;                 // 校验对端用的 CA 链（客户端）

    SemaphoreHandle_t     handshake_slots{nullptr}; // 并发握手限流（计数信号量）
    bool                  ready{false};             // 是否可用
    std::atomic<uint16_t> live_conns{0};            // 当前活跃 TLS 连接数
    size_t                tx_capacity{1024 * CONFIG_MYTLS_TX_BUFFER_SIZE};  // 明文待发环容量

    /// @brief 初始化 mbedTLS 的 ssl config / x509 / pk 上下文
    void InitContexts() {
        mbedtls_ssl_config_init(&ssl_conf);
        mbedtls_x509_crt_init(&own_cert);
        mbedtls_pk_init(&own_key);
        mbedtls_x509_crt_init(&ca_chain);
    }

    /// @brief 释放全部上下文并复位为初始态
    void FreeContexts() {
        mbedtls_ssl_config_free(&ssl_conf);  mbedtls_ssl_config_init(&ssl_conf);
        mbedtls_x509_crt_free(&own_cert);    mbedtls_x509_crt_init(&own_cert);
        mbedtls_pk_free(&own_key);           mbedtls_pk_init(&own_key);
        mbedtls_x509_crt_free(&ca_chain);    mbedtls_x509_crt_init(&ca_chain);
        ready = false;
    }

    /// @brief 销毁握手许可信号量（幂等）
    /// @warning 调用前必须确保所有 TlsConnection 已关闭，否则还在等槽位
    ///          或还持有槽位的连接会踩到已删除的句柄（UAF）。
    void DestroyHandshakeSlots() {
        if (handshake_slots) {
            vSemaphoreDelete(handshake_slots);
            handshake_slots = nullptr;
        }
    }
};

/// @brief TLS 服务端实现
struct TlsServer::Impl : TlsCore {};

/// @brief TLS 客户端实现
struct TlsClient::Impl : TlsCore {
    /// @brief **默认** SNI / 校验名。拷贝着存：调用方传进来的多半是字面量，
    ///        但没理由假设它一定长期有效。
    /// @note 单条连接的覆盖值不存这里——它随 Attach 的 hostname 参数直接
    ///       交给该连接的 mbedtls_ssl_context，所以多域名互不影响。
    ///       长度上限见 my_tls.h 的 kTlsHostMax（128）：IPv6 字面量最长 45，
    ///       域名最长 253，设备连的都是短域名，超了直接报错而不是截断。
    static constexpr size_t kHostMax = kTlsHostMax;
    char hostname[kHostMax]{};
    bool verify{true};             // 是否校验证书链 + 名字
    bool require_hostname{true};   // verify 时是否强制每条连接都有名字
    bool use_bundle{false};        // CA 来自 IDF 内置证书包
};

#endif  // _MY_TLS_IMPL_H_
