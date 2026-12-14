#ifndef MY_TLS_H_
#define MY_TLS_H_


#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include "AsyncClient.h"      // AsyncTlsClient 的组合成员；顺带带来 AsyncConnection / ITransport
#include "AsyncConnection.h"
#include "ITransport.h"      

/* ---- 默认 TLS 证书 ---- */
// 签发给：IP: 192.168.4.1
extern const char default_key_pem[]  asm("_binary_default_key_pem_start");
extern const char default_cert_pem[] asm("_binary_default_cert_pem_start");

struct mbedtls_ssl_config;
struct TlsCore;
class TlsRecordEngine;
class TlsConnection;

namespace net {

/// @brief 把已握手的 TlsConnection 包装成通用字节流接口（net::ITransport）
ITransport* WrapTls(TlsConnection* tls, AsyncConnection* tcp);

}  // namespace net

/// @brief TLS 服务端配置
struct TlsServerConfig {
    const char* cert_pem{nullptr};
    const char* key_pem{nullptr};
    size_t      tx_capacity{0};   // 0 表示沿用 CONFIG_MYTLS_TX_BUFFER_SIZE
};

/// @brief TLS 服务端(唯一的 TLS 控制面)
class TlsServer {
public:
    static TlsServer& GetInstance();

    /// @brief 解析证书/私钥、初始化 PSA、创建握手许可信号量。失败可重试。
    bool Begin(const TlsServerConfig& cfg);

    /// @brief 把一条已建立的裸 TCP 连接升级为 TLS 连接
    /// @return 以下三种情况返回 nullptr，调用方应直接 raw->Close()：
    ///         1) 存活连接数达到 CONFIG_MYTLS_MAX_CONNECTIONS
    ///         2) 握手并发数达到 CONFIG_MYTLS_MAX_HANDSHAKE_CONNS
    ///         3) 内存不足（mbedtls_ssl_setup 失败，常见 -0x008D）
    /// @note 两道闸门都以非阻塞方式判定，绝不在后台线程上排队等待——
    ///       所有连接共用一条 MyBackground 线程，在这里阻塞等于让
    ///       全部连接一起停摆。浏览器把 RST 视作"服务器繁忙"，稍后自行重连。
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

/// @brief 单个 hostname（域名或 IP 字面量）的长度上限，含结尾 '\0'
/// @note IPv6 字面量最长 45 字节、域名最长 253；设备连的都是短域名，
///       超限直接报错而不是静默截断（截断后校验的是另一个名字，更难查）。
static constexpr size_t kTlsHostMax = 128;

/// @brief 客户端一次性配置（Begin 之后可以连任意多条、任意多个域名）
struct TlsClientConfig {
    /// @brief 用来校验对端的 CA（PEM，可以拼接多张）
    /// @note 为空时看 use_crt_bundle：默认走 IDF 内置根证书包，
    ///       连公网 HTTPS 时这张表什么都不用配。
    const char* ca_pem{nullptr};
    /// @brief ca_pem 为空时是否用 IDF 证书包（CONFIG_MBEDTLS_CERTIFICATE_BUNDLE）
    bool        use_crt_bundle{true};
    /// @brief mTLS：客户端证书与私钥，两个都给才生效
    const char* cert_pem{nullptr};
    const char* key_pem{nullptr};
    /// @brief **默认** hostname（SNI + "证书是不是发给这个名字"），域名或 IP 字面量
    /// @note 这是默认值而不是唯一值：TlsClient::Attach 的第三个参数、以及
    ///       TlsClientStage::SetHostname 都能给**单条连接**另指一个名字，
    ///       所以一个进程里可以同时连 a.example.com 和 b.example.org。
    ///       为空表示"没有默认名字"，此时每条连接必须自带 hostname。
    const char* hostname{nullptr};
    /// @brief verify=true 时是否要求每条连接都有 hostname
    /// @note mbedTLS 4.x 客户端在 VERIFY_REQUIRED 下若从未调用过
    ///       mbedtls_ssl_set_hostname()，握手会直接失败
    ///       （CERTIFICATE_VERIFICATION_WITHOUT_HOSTNAME）。置 false 表示
    ///       "只验链、不验名字"——内部会显式 set_hostname(NULL) 打开这条路径，
    ///       仅用于调试或对端证书没有 SAN 的场景；产品里应为 true。
    bool        require_hostname{true};
    /// @brief 是否校验对端证书链（含名字）。false = 谁都能冒充，只用于调试
    bool        verify{true};
    size_t      tx_capacity{0};   // 0 表示沿用 CONFIG_MYTLS_TX_BUFFER_SIZE
};

/// @brief 客户端控制面
class TlsClient {
public:
    static TlsClient& GetInstance();

    /// @brief 解析 CA/证书、创建客户端配置模板与握手闸门。失败可重试
    bool Begin(const TlsClientConfig& cfg);

    /// @brief 把已建链的裸 TCP 升级为 TLS **客户端**（用 Begin 的默认 hostname）
    /// @param conn 已建链（state = k_Established）的明文连接
    /// @param auto_release true：连接被回收时顺带 Release 掉这个 TlsConnection；
    ///        false：由调用方保证最终调一次 Release()（TlsClientStage 用这个，
    ///        因为它要在"连接没了"时先做自己的收尾）
    /// @param hostname 这条连接专属的 SNI / 证书名：
    ///        - nullptr（默认）→ 沿用 Begin 里的默认 hostname；
    ///        - ""            → 这条连接**不带名字**（只在 verify=false 或
    ///                          require_hostname=false 时允许）；
    ///        - 其他          → 用它覆盖默认值，长度须 < kTlsHostMax。
    /// @return nullptr 表示没占上资源（连接数/握手并发到顶、内存不足、
    ///         hostname 缺失或超长），调用方应直接 conn->Close()，
    ///         原因看 LastError()
    /// @note 返回即"握手已发起"，但推进它靠底层 TCP 的事件（OnRxWake /
    ///       OnDrain），所以调用方必须让连接处于正常扫描状态。
    ///       hostname 存在这条连接自己的 ssl 上下文里（不是共享的 ssl_config），
    ///       所以不同域名的连接可以并发，互不干扰。
    TlsConnection* Attach(AsyncConnection* conn, bool auto_release = true,
                          const char* hostname = nullptr);

    /// @brief 追加一张 CA（PEM；一个 buffer 里可以拼多张，效果相同）
    /// @param ca_pem PEM 文本
    /// @return false = 未 Begin / verify=false / 正在用 IDF 证书包 /
    ///         已有连接在跑 / 解析失败
    /// @note 用途是"要连的几个域名由不同私有 CA 签发"。必须在 Begin 之后、
    ///       第一条 Attach 之前调用：CA 链是连接共享的，一旦有连接在握手
    ///       或收发就不能再改（会与正在遍历链的 mbedTLS 竞争）。
    ///       用 IDF 内置证书包时（ca_pem 留空 + use_crt_bundle）没有可追加的
    ///       自建链；要公网 CA + 私有 CA 同时可用，请把公网根证书与自己的 CA
    ///       一起拼进 Begin 的 ca_pem，并关掉 use_crt_bundle。
    bool AddCa(const char* ca_pem);

    void End();
    const char* LastError() const;

private:
    TlsClient();
    ~TlsClient();
    TlsClient(const TlsClient&) = delete;
    TlsClient& operator=(const TlsClient&) = delete;

    struct Impl;
    Impl* impl_;
};

// ------------------------------------------------------------
// TlsClientStage —— 把 TLS 握手接成 AsyncClient 的第二阶段
// ------------------------------------------------------------
// 为什么不是"多一个包装函数"就完事：TCP 建链和 TLS 握手是两次异步，
// 而 AsyncClient 的 TransportFn 只能在建链那一刻同步返回一个 transport。
// 直接返回"还要握手"的 transport，上层拿到的 OnReady 就是假的。
// 所以这里用 net::StageSink：握手完成才 ready，失败就 failed。
//
// 用法（一条连接一个实例，跟 AsyncClient"一次一条"对齐）：
//     TlsClientStage stage;
//     client.SetStage(&TlsClientStage::Run, &stage);
//     client.OnReady(...);   // 此刻 ITransport 已经能收发
//     client.OnFail(...);    // 证书不对 / 超时 / 被关
//     client.Connect(ip, 443);
//
// @note 应用代码一般不用直接碰这个类：AsyncTlsClient（见文件末尾）把
//       "stage + AsyncClient" 装配成了一个对象。只有需要**运行期**在明文与
//       TLS 之间切换时（例如 MQTT 的 use_tls），才需要自己持有 stage。
//       那时务必把 stage 声明在 AsyncClient **之前**（成员反序析构）。
//
// 【多域名】hostname 默认取 TlsClient::Begin 里的默认值；要给这条连接换个
//   名字就 stage.SetHostname("b.example.org")（在 Connect 之前设）。多个
//   stage 各带自己的名字可以并发，底层共用同一份 ssl 配置模板。
//
// 【它替你处理的四件事】
//   1. 握手成功 -> WrapTls -> sink.ready()；
//   2. 握手失败（对端 alert、本端校验不过）-> sink.failed(ERR_ABRT)，
//      具体 mbedTLS 原因看日志与 TlsClient::LastError()；
//   3. 握手超时（默认 15s，靠连接的 tcp_poll 打点，粒度是百毫秒级，不是精确定时器）
//      -> 关掉连接 + sink.failed(ERR_TIMEOUT)。没有它，对端不回包就会一直挂着；
//   4. 连接在握手期间被回收（End/Disconnect/RST）-> 归还 TlsConnection，
//      并在"还没报过"时补一次 sink.failed(ERR_CLSD)。
//
// 【为什么 Attach 用 auto_release=false】
//   自动回收是把 TlsConnection::Release 挂到 TCP 的 OnRelease 上，而那个槽
//   只有一个位置。这里必须自己接住"连接没了"这件事 —— 否则握手中途被
//   End 掉就没人知道，stage 里的指针也会变成野的。所以自己装钩子、自己 Release。

/// @brief TLS 客户端建连阶段
class TlsClientStage {
public:
    /// @brief 握手超时（秒），默认 15；0 = 不设超时（不建议）
    /// @note 只管握手阶段；交付之后由上层自己的 SetRxTimeout 说了算。
    void SetHandshakeTimeout(uint16_t seconds) { hs_timeout_s_ = seconds; }

    /// @brief 这条连接用的 hostname（SNI + 证书名校验），覆盖 Begin 的默认值
    /// @param hostname nullptr = 回到"用默认值"；"" = 这条连接不带名字
    /// @return false 只有一种情况：长度 >= kTlsHostMax（此时不会改已有设置，
    ///         Run 会因为 host_overflow_ 直接报 ERR_VAL）
    /// @note 在 Connect() 之前调用；拷贝存，调用方不必保活字符串。
    bool SetHostname(const char* hostname);

    /// @brief 当前生效的 hostname 覆盖值
    /// @return "" 有可能是"从未设置"，也有可能是"显式不带名字"，
    ///         要区分请看 HasHostnameOverride()
    const char* Hostname() const { return host_; }

    /// @brief 是否设过覆盖值（含显式设成 ""）
    bool HasHostnameOverride() const { return has_host_; }

    /// @brief 是否还有一条连接没交出去（握手中，或失败后等 TCP 回收）
    /// @note 真值期间 Run 会拒绝新的连接 —— 上一轮的 TlsConnection 还没归还。
    bool IsBusy() const { return tls_ != nullptr; }

    /// @brief AsyncClient::SetStage 的入口
    static void Run(void* ctx, AsyncConnection* conn, const net::StageSink& sink);

private:
    static void OnHandshake(void* ctx, TlsConnection* tls);
    static void OnTlsError(void* ctx, int mbedtls_err);
    static void OnPoll(void* ctx);
    static void OnTcpRelease(void* ctx);

    void Fail(err_t err);   // 上报一次，并摘掉握手期的回调
    void Detach();          // 摘回调 + 清状态（不 Release）

    net::StageSink   sink_{};
    AsyncConnection* conn_{nullptr};
    TlsConnection*   tls_{nullptr};
    int64_t          deadline_ms_{0};   // 毫秒单调时基，不随 32 位计数回绕
    uint16_t         hs_timeout_s_{15};
    bool             reported_{false};

    // ---- 多域名：这条连接自己的 SNI / 校验名 ----
    // 三种状态必须分开：从未设置（用 TlsClient 默认）、显式 ""（这条连接
    // 不带名字）、显式 "host"。只看 host_[0] 会把后两者混成一个。
    char             host_[kTlsHostMax]{};
    bool             has_host_{false};        // 设过覆盖值（含显式 ""）
    bool             host_overflow_{false};   // SetHostname 给了超长串，Run 直接拒绝
};

// ------------------------------------------------------------
// AsyncTlsClient —— 一条 TLS 客户端连接
// ------------------------------------------------------------
// 连一条 TLS 应该长的样子：和 AsyncClient 完全同构，只多一个域名。
//
//     static AsyncTlsClient cli("api.example.com");   // 一个对象 = 一条连接
//     cli.OnReady([](void*, net::ITransport* t){ ... }, nullptr);  // 握手完成，可收发
//     cli.OnFail ([](void*, err_t e){ ... }, nullptr);             // 证书/超时/被关
//     cli.Connect("93.184.216.34", 443);                           // 此刻才发起
//
// 【与 AsyncClient 的差别只有两处】
//   1. 多一个域名（构造参数）：既是 SNI，也是"证书是不是发给这个名字"；
//   2. OnReady 晚一点到 —— 要等握手完成；握手期的失败走 OnFail，不会先给
//      一条假的 Ready（原因见上面 TlsClientStage 那段）。
//
// 【前置条件】
//   TlsClient::GetInstance().Begin(cfg) 必须先成功（解析 CA、建配置模板）。
//   Begin 是进程级控制面；本类只管"每条连接"。
//
// 【一次一条】
//   和 AsyncClient 一样，一个对象一条连接。要并发连两个域名就建两个对象，
//   它们共享 Begin 的 CA 与模板，hostname 各带各的，互不干扰。
//
// 【为什么调用方不需要再关心生命周期】
//   内部就是 TlsClientStage + AsyncClient 两个成员：handshake_ 声明在前，
//   反序析构时它活到 client_ 结束之后 —— "ctx 必须比 AsyncClient 活得久"
//   这条约束由成员顺序保证，不靠注释提醒。
class AsyncTlsClient {
public:
    /// @brief 构造一条 TLS 连接（此时还不发起）
    /// @param hostname SNI + 证书名校验用的名字（域名或 IP 字面量）：
    ///        nullptr（默认）= 沿用 Begin 的默认值；"" = 这条连接显式不带名字
    ///        （仅 verify=false / require_hostname=false 时可用）；
    ///        长度须 < kTlsHostMax，否则 Connect() 直接返回 false。
    /// @param handshake_timeout_s 握手超时（秒），默认 15；0 = 不设（不建议）
    explicit AsyncTlsClient(const char* hostname = nullptr,
                            uint16_t handshake_timeout_s = 15);
    ~AsyncTlsClient();

    AsyncTlsClient(const AsyncTlsClient&)            = delete;
    AsyncTlsClient& operator=(const AsyncTlsClient&) = delete;

    /// @brief 握手完成、字节流可用（此后拿到的 ITransport 才是真能收发的）
    void OnReady(ClientReadyCb cb, void* ctx = nullptr) { client_.OnReady(cb, ctx); }
    /// @brief 建立阶段失败：SYN 被拒 / 证书不过 / 握手超时 / 中途被关
    void OnFail(ClientFailCb cb, void* ctx = nullptr)   { client_.OnFail(cb, ctx); }

    /// @brief 关闭 Nagle（必须在 Connect 之前）
    void SetNoDelay(bool on) { client_.SetNoDelay(on); }
    /// @brief 握手超时（秒），0 = 不设。构造之后仍可改
    void SetHandshakeTimeout(uint16_t seconds) { handshake_.SetHandshakeTimeout(seconds); }

    /// @brief 发起连接；false = 本地就没发出去（hostname 超长 / 已在连接中 / 参数非法）
    bool Connect(const ip_addr_t& addr, uint16_t port);
    bool Connect(const char* ip, uint16_t port);
    void Disconnect();
    void End();

    bool IsConnecting() const { return client_.IsConnecting(); }
    /// @brief 是否还有一条握手中的连接没交付（此时发起下一条会被拒）
    bool IsBusy() const { return handshake_.IsBusy(); }

private:
    // 声明顺序即生命周期：handshake_ 必须先构造、后析构于 client_。
    TlsClientStage handshake_;
    AsyncClient    client_;
    bool           host_ok_{true};   // 构造时 hostname 超长 -> false，Connect 直接拒
};

/// @brief TLS 连接句柄（集成面）
class TlsConnection {
public:
    using HandshakeCb = void (*)(void* arg, TlsConnection* tls);
    using CloseCb     = void (*)(void* arg);
    using TlsErrorCb  = void (*)(void* arg, int mbedtls_err);

    void Release();

    // ---------------- 数据面（转发给 TlsRecordEngine）----------------
    bool Append(const void* data, size_t len, uint8_t flags = 0,
                CompeleteCb cb = nullptr, void* ctx = nullptr);
    size_t Flush();
    void Close();

    // ---------------- 业务回调注册 ----------------
    void OnData(DataCb cb, void* arg = nullptr);
    void OnHandshake(HandshakeCb cb, void* arg = nullptr);
    void OnError(ErrorCb cb, void* arg = nullptr);
    void OnTlsError(TlsErrorCb cb, void* arg = nullptr);
    void OnClose(CloseCb cb, void* arg = nullptr);
    void OnDrain(DrainCb cb, void* arg = nullptr);

    // ----------------  状态查询  ----------------
    bool IsHandshaken() const;
    bool IsClosed() const;
    AsyncConnection* Tcp() const;
    void SetRxTimeout(uint16_t second);

private:
    friend class TlsServer;
    friend class TlsClient;       // Attach 走同一个 Create
    friend struct TlsCallbacks;
    // 让 TlsServer::Accept / TlsClient::Attach 里的 holder 能用自定义删除器
    // 走 Release()，而不是 std::default_delete 直接 delete（析构是私有的）。
    friend struct TlsConnectionDeleter;

    TlsConnection(AsyncConnection* conn, size_t tx_cap);
    /// @note 定义放在 my_tls.cc：record_engine_ 是 unique_ptr<TlsRecordEngine>，
    ///       这里只有前向声明，内联析构会对不完整类型取 sizeof 而编译失败。
    ~TlsConnection();

    TlsConnection(const TlsConnection&) = delete;
    TlsConnection& operator=(const TlsConnection&) = delete;

    /// @brief 两端唯一的装配入口：占名额、建记录层、挂 lwIP 钩子、切 kPull
    /// @param core     服务端或客户端的 TlsCore（ssl 配置模板 + 额度）
    /// @param hostname 仅客户端用：SNI 与证书名校验；服务端传 nullptr。
    ///                 客户端传 ""（非 nullptr）表示"显式不校验名字"——
    ///                 mbedTLS 4.x 要求至少调用一次 set_hostname，才会放行
    ///                 VERIFY_REQUIRED 下的"无名字校验"。
    /// @return nullptr = 没占上资源（见 LastError），调用方应直接 conn->Close()
    /// @note 服务端 TlsServer::Accept 与客户端 TlsClient::Attach 都只是转发到这里，
    ///       两端在这之后的差别只剩"ssl config 是谁的"。
    static TlsConnection* Create(TlsCore& core, AsyncConnection* conn,
                                 bool auto_release, const char* hostname);

    // ============ 装配：仅 Create 调用 ============
    bool Setup(mbedtls_ssl_config* conf, const char* hostname);
    /// @brief 查询底层记录引擎是否准备好
    bool Ok() const { return record_engine_ != nullptr; }
    void MarkHandshakeStart();

    // ============ 框架内部入口：仅 TlsCallbacks 从 lwIP 线程转发进来 ============
    void OnTcpRxWake();     ///< kPull 唤醒：推进一次 mbedTLS
    void OnTcpDrain();      ///< 发送窗口腾出：续发 / 续握手 / 通知可写
    void OnTcpError(err_t err);

    // ============ 事件回调：TlsRecordEngine 通过 Events 回调进来 ============
    void ReleaseHandshakeSlot();
    void NotifyEstablished();     
    void NotifyDecryptBytes(const uint8_t* data, size_t len);
    void NotifyFatal(int mbedtls_err);
    void NotifyClosed();

    static void EvReleaseSlot(void* ctx);
    static void EvEstablished(void* ctx);
    static void EvDecryptBytes(void* ctx, const uint8_t* data, size_t len);
    static void EvFatal(void* ctx, int mbedtls_err);
    static void EvClosed(void* ctx);


    /// @brief 并发握手槽位（RAII）
    /// @note 自动归还信号量
    struct HandshakePermit {
        void* sem{nullptr};                       // 实为 SemaphoreHandle_t

        bool TryAcquire(void* semaphore);         // 非阻塞取，失败返回 false
        void Release();                           // 归还并置空，可重复调用

        HandshakePermit() = default;
        ~HandshakePermit();
        HandshakePermit(HandshakePermit&& other) noexcept : sem(other.sem) { other.sem = nullptr; }
        HandshakePermit& operator=(HandshakePermit&& other) noexcept {
            if (this != &other) { Release(); sem = other.sem; other.sem = nullptr; }
            return *this;
        }
        HandshakePermit(const HandshakePermit&) = delete;
        HandshakePermit& operator=(const HandshakePermit&) = delete;
    };

    /// @brief 连接总数计数器（RAII）
    /// @note 自动增减连接数
    struct ConnQuota {
        std::atomic<uint16_t>* counter{nullptr};

        void Bind(std::atomic<uint16_t>* live_conns);   // 占一个名额
        ConnQuota() = default;
        ~ConnQuota();
        ConnQuota(const ConnQuota&) = delete;
        ConnQuota& operator=(const ConnQuota&) = delete;
    };

    /// @brief 连接存活守卫（RAII）
    /// @note 确保连接不会在占用时析构
    struct Aliver {
        explicit Aliver(TlsConnection* c) : c_(c) { 
            c_->refs_.fetch_add(1, std::memory_order_relaxed); 
        }
        ~Aliver() {
            if (c_->refs_.fetch_sub(1, std::memory_order_acq_rel) == 1) delete c_;
        }
        Aliver(const Aliver&) = delete;
        Aliver& operator=(const Aliver&) = delete;
        TlsConnection* c_;
    };

    // ---- 生命周期 ----
    std::atomic<uint16_t>   refs_{1};                   // 连接引用计数
    std::atomic<bool>       release_claimed_{false};    // 释放连接时，是否已经抢到锁

    // ---- 策略/配额 ----
    HandshakePermit         permit_;    // 握手策略（RAII）
    ConnQuota               quota_;     // 连接计数器（RAII）

    // ---- 业务回调表：读写都在 record_engine_->Mtx() 下，不开第二把锁 ----
    DataCb      on_data_{nullptr};      void* on_data_arg_{nullptr};
    HandshakeCb on_handshake_{nullptr}; void* on_handshake_arg_{nullptr};
    ErrorCb     on_error_{nullptr};     void* on_error_arg_{nullptr};
    TlsErrorCb  on_tls_error_{nullptr}; void* on_tls_error_arg_{nullptr};
    CloseCb     on_close_{nullptr};     void* on_close_arg_{nullptr};
    DrainCb     on_drain_{nullptr};     void* on_drain_arg_{nullptr};

    
    AsyncConnection*                    tcp_{nullptr};  // 底层连接
    size_t                              tx_cap_{0};     // 发送环配置
    // ---- 数据面：1:1，句柄活着 => session 活着（编译期保证）----
    // 必须声明在最后：析构顺序是声明顺序的反序，这样 permit_ / quota_
    // 在 record_engine_ 销毁之后才归还名额，而 record_engine_ 的析构又要求 refs_ 已归零。
    std::unique_ptr<TlsRecordEngine>    record_engine_;
};

#endif  // MY_TLS_H_