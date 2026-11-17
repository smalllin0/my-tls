#ifndef MY_TLS_H_
#define MY_TLS_H_

#include <cstddef>
#include <cstdint>

#include "AsyncConnection.h"

// ============================================================
// ------------------------------------------------------------
// 内存模型（本版不改 mbedTLS 配置）
// ------------------------------------------------------------
// 保持 mbedTLS 默认 IN=OUT=16384 时，单连接峰值 ≈ 46KB：
//   rx  4KB      （环形缓冲，与 IN_CONTENT_LEN 无关）
//   tx  4KB      （环形缓冲）
//   plain 2KB    （解密输出，与 IN_CONTENT_LEN 无关）
//   ssl in_buf  ≈18KB（mbedTLS 内部，= IN + 头部余量）
//   ssl out_buf ≈17KB（mbedTLS 内部，= OUT + 头部余量）
//   Impl 其它   <1KB
//
// 通过 CONFIG_MAX_CONCURRENT_HANDSHAKES=1 严格串行握手，
// TLS 峰值内存 ≈ 46KB，避免多连接同时 malloc 大块导致的
// MBEDTLS_ERR_SSL_ALLOC_FAILED (-0x008D)。
//
// 关于 rx 容量：
//   本组件的 BIO 是"从环形缓冲拉取"模型，不是"直接对接 pbuf"。
//   rx 不需要容纳一整条 TLS 记录 —— mbedTLS 自己的 in_buf 才是
//   完整记录缓冲。FeedCipher 用 loop + Drive 逐段喂入，每段
//   都被 mbedTLS 立刻拷进 in_buf，rx 随即腾空。
//   因此 rx_capacity = 4096 在 IN_CONTENT_LEN=16384 下也完全正确。
//
// ------------------------------------------------------------
// 并发模型
// ------------------------------------------------------------
//   - Accept 入口用计数信号量限制"同时持有 ssl_context 的连接数"。
//   - 槽位在以下任一时刻归还：
//       a) 握手成功
//       b) 连接进入关闭
//       c) 对象析构（兜底）
//       d) Accept 的失败路径
//   - 超出上限时 Accept 返回 nullptr，调用方（AsyncWebServer）应关闭
//     裸 TCP 连接。浏览器会把 TCP RST 视作"服务器繁忙"并降速重试。
//   - 并发=1 时 TLS 握手严格串行；浏览器 6 并发时第 6 个连接
//     会等前 5 个完成。若响应性不可接受，把宏调到 2 即可（内存翻倍）。
//
// ------------------------------------------------------------
// 线程模型与生命周期
// ------------------------------------------------------------
//   - 所有 mbedTLS 调用发生在 MyBackground 线程。
//   - 公开方法内部用 recursive_mutex 串行化，并配合原子引用计数，
//     从其他线程调用 Append/Close 是安全的。
//   - 对象销毁只会发生在最后一个退出公开方法的线程里。
//
// ------------------------------------------------------------
// 使用流程
// ------------------------------------------------------------
//   1. TlsServerConfig cfg;
//      cfg.cert_pem = ...; cfg.key_pem = ...;
//      TlsServer::GetInstance().Begin(cfg);
//   2. 裸 TCP accept 后：
//        TlsConnection* tls = TlsServer::GetInstance().Accept(raw);
//        if (!tls) { raw->Close(); return; }
//   3. 注册业务回调（OnData / OnHandshake / OnClose / OnTlsError）。
//   4. 发送：tls->Append(...) + tls->Flush()
//   5. 结束时 tls->Close()；auto_release=true 时对象由框架回收。
//
// ------------------------------------------------------------
// 重要约束
// ------------------------------------------------------------
//   - OnData/OnHandshake 回调里可以调用 Append/Close；Append 在
//     mbedtls_ssl_read 栈内会被延迟到读循环结束后统一加密发送。
//   - TLS 下 CompeleteCb 不保证逐块回调，传 nullptr。
//   - auto_release=false 时所有权在调用方，必须在底层连接完全关闭
//     后自行 delete 或调用 Release()。
//   - End() 调用前必须确保所有 TlsConnection 已关闭，否则会删除
//     信号量造成 UAF。
// ============================================================



struct TlsServerConfig {
    const char* cert_pem{nullptr};
    const char* key_pem{nullptr};
    size_t      rx_capacity{CONFIG_TLS_RX_CAPACITY};   ///< 0 = 使用默认值
    size_t      tx_capacity{CONFIG_TLS_TX_CAPACITY};   
};

class TlsConnection;

class TlsServer {
public:
    static TlsServer& GetInstance();

    bool Begin(const TlsServerConfig& cfg);
    TlsConnection* Accept(AsyncConnection* conn, bool auto_release = true);
    void End();
    const char* LastError() const;

private:
    TlsServer();
    ~TlsServer();
    TlsServer(const TlsServer&) = delete;
    TlsServer& operator=(const TlsServer&) = delete;

    struct Impl;
    Impl* impl_;
};

class TlsConnection {
public:
    using HandshakeCb = void (*)(void* arg, TlsConnection* tls);
    using CloseCb     = void (*)(void* arg);
    using TlsErrorCb  = void (*)(void* arg, int mbedtls_err);

    ~TlsConnection();

    void Release();

    bool Append(const void* data, size_t len, uint8_t flags = 0,
                CompeleteCb cb = nullptr, void* ctx = nullptr);
    size_t Flush();
    void Close();

    void OnData(DataCb cb, void* arg = nullptr);
    void OnHandshake(HandshakeCb cb, void* arg = nullptr);
    void OnError(ErrorCb cb, void* arg = nullptr);
    void OnTlsError(TlsErrorCb cb, void* arg = nullptr);
    void OnClose(CloseCb cb, void* arg = nullptr);
    void OnDrain(DrainCb cb, void* arg = nullptr);

    void SetRxTimeout(uint16_t second);

    bool IsHandshaken() const;
    bool IsClosed() const;
    AsyncConnection* Tcp() const;

private:
    friend class TlsServer;
    friend struct TlsCallbacks;

    TlsConnection(AsyncConnection* conn, size_t rx_cap, size_t tx_cap);

    TlsConnection(const TlsConnection&) = delete;
    TlsConnection& operator=(const TlsConnection&) = delete;

    void FeedCipher(const void* data, size_t len);
    void OnTcpDrain();
    void OnTcpError(err_t err);

    struct Impl;
    Impl* impl_;
};

#endif  // MY_TLS_H_