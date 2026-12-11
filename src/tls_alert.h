#ifndef _TLS_ALERT_H_
#define _TLS_ALERT_H_


struct mbedtls_ssl_context;

/// @brief 获取最后一次发生 fatal alert 时的描述码（详见：RFC 8446 第6节）
/// @return 0 表示"没有待处理的 alert"；未定义状态返回 0 由调用方按 unknown 处理
/// @note 应当在 mbedtls_ssl_* 返回 MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE 之后尽快调用
unsigned char TlsFatalAlertType(const mbedtls_ssl_context& ssl);

#endif  // _TLS_ALERT_H_
