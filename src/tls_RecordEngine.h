#ifndef _TLS_SESSION_H_
#define _TLS_SESSION_H_

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include "mbedtls/build_info.h"
#include "mbedtls/ssl.h"
#include "tls_buffer.h"
#include "tls_common.h"

class AsyncConnection;


/// @brief TLS 记录层处理引擎
/// @note 功能：数据加解密，推进mbedTLS状态机
class TlsRecordEngine {
public:
    /// @brief 记录层向宿主（TlsConnection）上报事件的出口
    /// @note 构造期次一注入
    struct Events {
        /// @brief 传递给回调的上下文（TlsConnection*)
        void* ctx{nullptr};  

        /// @brief 握手完成回调
        /// @note 握手完成后，需要发送握手期间积累的明文再才 on_established
        void (*on_handshaked)(void* ctx){nullptr};

        /// @brief 握手完成回调
        /// @note 用于握手完成且积压明文已入队 -> 宿主通知业务 OnHandshake
        void (*on_established)(void* ctx){nullptr};

        /// @brief 数据解密完成回调
        void (*on_decrypted_data)(void* ctx, const uint8_t* data, size_t len){nullptr};

        /// @brief 记录层硬错误 -> 宿主依次派发 OnTlsError / OnError 并关闭
        void (*on_fatal)(void* ctx, int mbedtls_err){nullptr};

        /// @brief 已发 close_notify 并关闭底层 TCP -> 宿主派发业务 OnClose
        void (*on_closed)(void* ctx){nullptr};
    };

    TlsRecordEngine();
    ~TlsRecordEngine();

    TlsRecordEngine(const TlsRecordEngine&) = delete;
    TlsRecordEngine& operator=(const TlsRecordEngine&) = delete;

    // ---------------- 初始化 ----------------
    /// @brief 绑定事件处理接口，完成上报功能
    void BindEvents(const Events& events) { events_ = events; }
    bool Init(AsyncConnection* tcp, mbedtls_ssl_config* conf, size_t tx_cap);
    /// @brief 设置对端名字（SNI + 证书名校验）；nullptr = 服务端不设，"" = 客户端显式不验名字
    bool SetHostname(const char* host);
    void MarkHandshakeStart();


    bool Append(const void* data, size_t len, uint8_t flags = 0, TlsChunkDoneCb cb = nullptr, void* ctx = nullptr);
    void FlushPendingPlain();
    void ReclaimSecRing();
    void Pump();
    void Shutdown();

    // ---------------- 只读查询接口 ----------------
    bool IsClosed()        const { return closed_.load(); }
    bool IsHandshakeDone() const { return handshake_done_.load(); }
    bool HasPendingPlain() const { return !tx_ring_.Empty(); }
    AsyncConnection* tcp() const { return tcp_; }

    size_t FlushTcp();

    /// @brief 全库唯一一把锁，保护回调表
    std::recursive_mutex& Mtx() { return mtx_; }

private:
    static int BioSend(void* ctx, const unsigned char* buf, size_t len);
    static int BioRecv(void* ctx, unsigned char* buf, size_t len);

    void PumpCore();
    size_t SubmitSecRing();
    void ReportFatal(int mbedtls_err, const char* stage);

    AsyncConnection*     tcp_{nullptr};                 // 底层tcp_连接
    mbedtls_ssl_context  ssl_;                          // SSL 记录层上下文
    ChunkedBuffer        tx_ring_;                      // 明文待发队列（copy 块拷进环，nocopy 块只登记指针）
    ByteRing             tx_sec_ring_;                  // 密文待发环形缓冲（BIO 出口）
    uint8_t              rx_plain_[1024 * CONFIG_MYTLS_DECRYPT_BUFFER_SIZE]{}; // 解密数据缓冲区
    size_t               sec_inflight_{0};              // 密文环里已提交 SendPool、尚未被 ACK 的长度
    std::recursive_mutex mtx_;                          // 全库唯一一把锁

    bool                in_ssl_read_{false};            // mbedtls_ssl_read 运行标志，防止Append时重入造成乱序
    bool                send_when_closed_{false};       // 仅 Shutdown 发 close_notify 期间放行

    std::atomic<bool>   handshake_done_{false};         // 握手是否完成
    std::atomic<bool>   closed_{false};                 // 连接是否关闭

    int64_t             handshake_begin_us_{0};         // 握手开始时刻（Accept 里记录）
    int64_t             mbedtls_time_us_{0};            // mbedTLS 自身累计耗时（不含 IO 等待）

    Events              events_;
};

#endif  // _TLS_SESSION_H_