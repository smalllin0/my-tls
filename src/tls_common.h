#ifndef _TLS_COMMON_H_
#define _TLS_COMMON_H_


#include <cstddef>
#include <cstdint>
#include "lwip/err.h"   


// 全局！！！：并发连接下 LastError() 只能保证"不是垃圾"，
// 不保证是本连接的错误。
// 长度 160：错误串里有中文（UTF-8 每字 3 字节）与 mbedtls 十六进制码，
// 64 字节会让 -Wformat-truncation 直接报错，诊断信息也被砍半。
extern char last_error_info[160];

/// @brief 把 stage 与 mbedtls 返回码格式化为 "stage (mbedtls -0xXXXX)" 写入 last_error_info
void SetLastError(const char* stage, int mbedtls_ret);

/// @brief TLS 警告（RFC 8446 §6 / RFC 5246 §7.2）
inline const char* AlertName(unsigned char type) {
    switch (type) {
        case 0:   return "close_notify";
        case 10:  return "unexpected_message";
        case 20:  return "bad_record_mac";
        case 21:  return "decryption_failed";
        case 22:  return "record_overflow";
        case 40:  return "handshake_failure";
        case 42:  return "bad_certificate";
        case 43:  return "unsupported_certificate";
        case 44:  return "certificate_revoked";
        case 45:  return "certificate_expired";
        case 46:  return "certificate_unknown";
        case 47:  return "illegal_parameter";
        case 48:  return "unknown_ca";
        case 49:  return "access_denied";
        case 50:  return "decode_error";
        case 51:  return "decrypt_error";
        case 70:  return "protocol_version";
        case 71:  return "insufficient_security";
        case 80:  return "internal_error";
        case 86:  return "inappropriate_fallback";
        case 90:  return "user_canceled";
        case 109: return "missing_extension";
        case 110: return "unsupported_extension";
        case 112: return "unrecognized_name";
        default:  return "unknown";
    }
}



/// @brief 向业务层上报"连接被中止"用的 err_t
constexpr err_t kErrAbort = static_cast<err_t>(-1);


/// @brief 明文待发环的最小容量
constexpr size_t kMinTxCapacity = 512;

#endif  // _TLS_COMMON_H_