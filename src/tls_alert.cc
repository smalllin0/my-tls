// tls_alert.cc —— 组件唯一允许开 MBEDTLS_ALLOW_PRIVATE_ACCESS 的编译单元
//
// 这个宏必须在**包含任何 mbedtls 头之前**定义，因为 MBEDTLS_PRIVATE 的
// 展开结果在头文件里就固化了。所以它不能放在函数里、也不能放在别的 TU。
//
// 只做一件事：把 mbedtls_ssl_context 的 in_fatal_alert_type 读出来。
// 具体理由见 tls_alert.h 顶部。

#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#include "mbedtls/build_info.h"
#include "mbedtls/ssl.h"
#include "tls_alert.h"


unsigned char TlsFatalAlertType(const mbedtls_ssl_context& ssl) {
    return ssl.in_fatal_alert_type;
}
