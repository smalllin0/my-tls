#include "my_tls.h"

#include "tls_impl.h"         
#include "tls_RecordEngine.h"  
#include "tls_common.h"      

#include "psa/crypto.h"
#include "sdkconfig.h"

#if defined(CONFIG_MBEDTLS_CERTIFICATE_BUNDLE)
#include "esp_crt_bundle.h"   // 客户端默认 CA：IDF 内置根证书包
#endif

#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <memory>
#include <new>

#include "esp_log.h"
#include "esp_timer.h"
#include "esp_system.h"
#include "esp_heap_caps.h"

#define TAG "MyTls"

// Kconfig 的 help 已写明"握手并发上限不能超过总连接上限"，这里用编译期检查落实，
// 避免配错后多出来的握手槽位永远用满不了却没人察觉。
static_assert(CONFIG_MYTLS_MAX_HANDSHAKE_CONNS <= CONFIG_MYTLS_MAX_CONNECTIONS,
              "MYTLS_MAX_HANDSHAKE_CONNS must not exceed MYTLS_MAX_CONNECTIONS");

// ------------------------------------------------------------
// 全局错误串定义（声明见 tls_common.h）
// ------------------------------------------------------------
char last_error_info[160] = "ok";

/// @brief 保存错误信息至last_error_info
/// @param stage 错误发生阶段
/// @param mbedtls_ret mbedtls套件错误码
void SetLastError(const char* stage, int mbedtls_ret) {
    snprintf(last_error_info, sizeof(last_error_info),
             "%s (mbedtls -0x%04X)", stage, -mbedtls_ret);
}

TlsServer& TlsServer::GetInstance() {
    static TlsServer server;
    return server;
}

TlsServer::TlsServer() : impl_(new (std::nothrow) Impl()) {
    if (impl_) impl_->InitContexts();
}

TlsServer::~TlsServer() {
    if (impl_) {
        impl_->FreeContexts();
        impl_->DestroyHandshakeSlots();
        delete impl_;
        impl_ = nullptr;
    }
}

// ============================================================
// 服务端 / 客户端共用的 Begin 前置
// ============================================================

/// @brief 两端的公共前置：容量检查、PSA 初始化、配置模板、握手闸门
/// @param role        MBEDTLS_SSL_IS_SERVER / MBEDTLS_SSL_IS_CLIENT
/// @param want_tx_cap 0 表示用默认值
/// @param who         "server" / "client"，只用于日志
/// @return false 时 core 已复位（FreeContexts），可以直接重试
/// @note 差别只剩"谁来填证书"：服务端填 own_cert/own_key，客户端填 ca_chain
///       加可选 own_cert（mTLS）。所以这一段两端一个字都不差。
static bool CorePrepare(TlsCore& core, int role, size_t want_tx_cap, const char* who)
{
    const size_t tx_cap = want_tx_cap ? want_tx_cap : 1024 * CONFIG_MYTLS_TX_BUFFER_SIZE;

    if (tx_cap < kMinTxCapacity) {
        snprintf(last_error_info, sizeof(last_error_info),
                 "tx capacity too small (tx=%u), min %u",
                 static_cast<unsigned>(tx_cap), static_cast<unsigned>(kMinTxCapacity));
        ESP_LOGE(TAG, "%s", last_error_info);
        return false;
    }

    // mbedTLS 4.x：任何加密操作之前必须完成 PSA 初始化（幂等）
    const psa_status_t psa_st = psa_crypto_init();
    if (psa_st != PSA_SUCCESS) {
        snprintf(last_error_info, sizeof(last_error_info),
                 "psa_crypto_init failed (status=%d)", static_cast<int>(psa_st));
        return false;
    }

    core.FreeContexts();

    int ret = mbedtls_ssl_config_defaults(&core.ssl_conf, role,
                                          MBEDTLS_SSL_TRANSPORT_STREAM,
                                          MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0) { SetLastError("ssl_config_defaults", ret); core.FreeContexts(); return false; }

    // 并发握手许可信号量（幂等）
    if (!core.handshake_slots) {
        core.handshake_slots = xSemaphoreCreateCounting(CONFIG_MYTLS_MAX_HANDSHAKE_CONNS,
                                                        CONFIG_MYTLS_MAX_HANDSHAKE_CONNS);
        if (!core.handshake_slots) {
            snprintf(last_error_info, sizeof(last_error_info), "xSemaphoreCreateCounting failed");
            ESP_LOGE(TAG, "%s: %s", who, last_error_info);
            core.FreeContexts();
            return false;
        }
    }

    core.tx_capacity = tx_cap;
    return true;
}

bool TlsServer::Begin(const TlsServerConfig& cfg) {
    if (!impl_) return false;
    if (impl_->ready) return true;

    if (!cfg.cert_pem || !cfg.key_pem) {
        snprintf(last_error_info, sizeof(last_error_info), "cert_pem/key_pem 为空");
        return false;
    }

    if (!CorePrepare(*impl_, MBEDTLS_SSL_IS_SERVER, cfg.tx_capacity, "server")) return false;

    // 服务端不验客户端证书；要做 mTLS 时改这里 + 给 ca_chain
    mbedtls_ssl_conf_authmode(&impl_->ssl_conf, MBEDTLS_SSL_VERIFY_NONE);

    int ret = mbedtls_x509_crt_parse(&impl_->own_cert,
                                 reinterpret_cast<const unsigned char*>(cfg.cert_pem),
                                 strlen(cfg.cert_pem) + 1);
    if (ret != 0) { SetLastError("x509_crt_parse", ret); impl_->FreeContexts(); return false; }

    // 启动时把证书"自报家门"打出来：算法、位数、有效期。
    // 换证书后日志自己就能证明烧进去的是哪一份，不用再靠人回忆，
    // 也不用从握手套件名（ECDHE-RSA / ECDHE-ECDSA）反推。
    {
        char info[768];
        const int n = mbedtls_x509_crt_info(info, sizeof(info), "  ", &impl_->own_cert);
        if (n > 0) {
            ESP_LOGI(TAG, "cert loaded:\n%s", info);
        } else {
            ESP_LOGW(TAG, "x509_crt_info failed (-0x%04X)", -n);
        }
    }

    // mbedTLS 4.x：5 参数签名
    ret = mbedtls_pk_parse_key(&impl_->own_key,
                               reinterpret_cast<const unsigned char*>(cfg.key_pem),
                               strlen(cfg.key_pem) + 1,
                               nullptr, 0);
    if (ret != 0) { SetLastError("pk_parse_key", ret); impl_->FreeContexts(); return false; }

    ret = mbedtls_ssl_conf_own_cert(&impl_->ssl_conf, &impl_->own_cert, &impl_->own_key);
    if (ret != 0) { SetLastError("conf_own_cert", ret); impl_->FreeContexts(); return false; }

    impl_->ready = true;

    ESP_LOGI(TAG, "TLS server ready (mbedTLS 4.x/PSA, tx=%u, maxHandshake=%d)",
             static_cast<unsigned>(impl_->tx_capacity),
             CONFIG_MYTLS_MAX_HANDSHAKE_CONNS);
    return true;
}

/// @brief 释放所有资源（证书、私钥、配置、握手信号量）
/// @note 需保证所有 TlsConnection 已关闭
void TlsServer::End() {
    if (!impl_) return;
    // 前置约束：所有 TlsConnection 必须已关闭
    impl_->FreeContexts();
    impl_->DestroyHandshakeSlots();
}

/// @brief 获取最后一次失败信息描述
const char* TlsServer::LastError() const {
    return last_error_info;
}

// ============================================================
// TlsClient：客户端控制面
// ============================================================
// 与 TlsServer 完全对称：Begin 准备"一份配置模板 + 一份额度"，
// Attach 把一条已建链的裸 TCP 升级上来。真正干活的 TlsConnection /
// TlsRecordEngine 是共用的，所以这里只有"填配置"这一件事是新的。
// ============================================================

TlsClient& TlsClient::GetInstance() {
    static TlsClient client;
    return client;
}

TlsClient::TlsClient() : impl_(new (std::nothrow) Impl()) {
    if (impl_) impl_->InitContexts();
}

TlsClient::~TlsClient() {
    if (impl_) {
        impl_->FreeContexts();
        impl_->DestroyHandshakeSlots();
        delete impl_;
        impl_ = nullptr;
    }
}

/// @brief 准备客户端配置模板
/// @note 与服务的差别有三处，都在这里落地：
///         1. ssl_config_defaults 的角色是 CLIENT；
///         2. CA 放进 ca_chain（服务端是"自己的证书"）；
///         3. 名字（SNI + 校验名）先拷进 Impl，Attach 时再交给每个连接。
bool TlsClient::Begin(const TlsClientConfig& cfg) {
    if (!impl_) return false;
    if (impl_->ready) {
        // Begin 是幂等的：模板/CA/闸门都已就绪，再传一份不同的**默认**名字
        // 不会生效。多域名走 Attach 的第三个参数或 TlsClientStage::SetHostname，
        // 这里只提醒一句，免得"改了配置却没反应"变成静默失败。
        const char* want = cfg.hostname ? cfg.hostname : "";
        if (strcmp(want, impl_->hostname) != 0) {
            ESP_LOGW(TAG, "Begin 已生效，默认 hostname 保持 \"%s\"（新值 \"%s\" 被忽略）；"
                          "多域名请用 Attach(conn, auto_release, hostname)",
                     impl_->hostname[0] ? impl_->hostname : "(none)",
                     want[0] ? want : "(none)");
        }
        return true;
    }

    // ---- 默认名字先拷下来 ----
    // 不存调用方的指针：那个字符串多半是字面量，但没理由这么假设。
    // 这里存的是**默认值**，单条连接可以在 Attach 时覆盖。
    if (cfg.hostname && cfg.hostname[0] != '\0') {
        const size_t n = strlen(cfg.hostname);
        if (n >= kTlsHostMax) {
            snprintf(last_error_info, sizeof(last_error_info),
                     "hostname too long (%u), max %u",
                     static_cast<unsigned>(n), static_cast<unsigned>(kTlsHostMax - 1));
            ESP_LOGE(TAG, "%s", last_error_info);
            return false;
        }
        memcpy(impl_->hostname, cfg.hostname, n + 1);
    } else {
        impl_->hostname[0] = '\0';
    }

    // ---- CA 来源要先自洽 ----
    // 要校验却没有任何东西可校验，是配置错误：在这里就失败，
    // 别等到握手时对端发来证书才发现"没根可验"。
    if (cfg.verify && !cfg.ca_pem && !cfg.use_crt_bundle) {
        snprintf(last_error_info, sizeof(last_error_info),
                 "verify=on 但没有 CA（ca_pem 与证书包都没给）");
        ESP_LOGE(TAG, "%s", last_error_info);
        return false;
    }

    if (!CorePrepare(*impl_, MBEDTLS_SSL_IS_CLIENT, cfg.tx_capacity, "client")) return false;

    // ---- 时间前提：只提醒，不代劳 ----
    // 证书有效期是拿 time() 比的。ESP32 没有带电池的 RTC，冷启动会停在 1970，
    // 那时每一张公网证书都被判"尚未生效"（BADCERT_FUTURE）。
    // 对时本身**不**在这里做：esp_netif_sntp 全局只能 init 一次，归属必须在
    // 应用 / WiFi 层（连上 GOT_IP 之后），库内再 init 一次必定 INVALID_STATE，
    // 而且一次 Begin 卡住等 NTP 也不该是协议层的行为。
    // 这里只把"前提不满足"提前说清楚；握手失败的具体原因由记录层翻译
    // verify_result（见 TlsRecordEngine::ReportFatal）。
    if (cfg.verify) {
        constexpr time_t kEpoch2025 = 1735689600;   // 2025-01-01
        const time_t now = time(nullptr);
        if (now < kEpoch2025) {
            ESP_LOGW(TAG, "系统时间未同步（time=%lld）：证书有效期校验会失败，"
                          "请先联网对时（esp_netif_sntp）",
                     static_cast<long long>(now));
        }
    }

    impl_->verify     = cfg.verify;
    impl_->require_hostname = cfg.require_hostname;
    // verify=false 时连 CA 都不必挂：证书拿到了也不会去验
    impl_->use_bundle = cfg.verify && (cfg.ca_pem == nullptr) && cfg.use_crt_bundle;

    // 没有默认名字不算错（多域名下常常就是这样），但要让调用方知道
    // "每条连接都必须在 Attach/SetHostname 里自带名字"。
    if (cfg.verify && cfg.require_hostname && impl_->hostname[0] == '\0') {
        ESP_LOGI(TAG, "未设默认 hostname：每条连接需在 Attach/SetHostname 里自带域名");
    }

    // ---- 校验对端的根 ----
    int ret = 0;
    if (cfg.ca_pem) {
        ret = mbedtls_x509_crt_parse(&impl_->ca_chain,
                                     reinterpret_cast<const unsigned char*>(cfg.ca_pem),
                                     strlen(cfg.ca_pem) + 1);
        if (ret != 0) {
            SetLastError("x509_crt_parse(ca)", ret); impl_->FreeContexts(); return false;
        }
        mbedtls_ssl_conf_ca_chain(&impl_->ssl_conf, &impl_->ca_chain, nullptr);
    } else if (impl_->use_bundle) {
#ifdef CONFIG_MBEDTLS_CERTIFICATE_BUNDLE
        // IDF 内置根证书包：把 verify 回调接到 bundle 上的 ~200 张根证书。
        // 注意它内部会调 mbedtls_ssl_conf_verify，所以不要再自己 conf_ca_chain。
        const esp_err_t err = esp_crt_bundle_attach(&impl_->ssl_conf);
        if (err != ESP_OK) {
            snprintf(last_error_info, sizeof(last_error_info),
                     "esp_crt_bundle_attach failed (%d)", static_cast<int>(err));
            impl_->FreeContexts();
            return false;
        }
        ESP_LOGI(TAG, "CA: IDF 内置证书包");
#else
        snprintf(last_error_info, sizeof(last_error_info),
                 "本工程未开启 CONFIG_MBEDTLS_CERTIFICATE_BUNDLE");
        ESP_LOGE(TAG, "%s", last_error_info);
        impl_->FreeContexts();
        return false;
#endif
    }

    // 只有"有根可验"时才要求对端出示能验过的证书；否则 VERIFY_NONE 收工
    mbedtls_ssl_conf_authmode(&impl_->ssl_conf,
                              cfg.verify ? MBEDTLS_SSL_VERIFY_REQUIRED : MBEDTLS_SSL_VERIFY_NONE);

    // ---- mTLS：客户端自己的证书（可选）----
    if (cfg.cert_pem && cfg.key_pem) {
        ret = mbedtls_x509_crt_parse(&impl_->own_cert,
                                     reinterpret_cast<const unsigned char*>(cfg.cert_pem),
                                     strlen(cfg.cert_pem) + 1);
        if (ret != 0) { SetLastError("x509_crt_parse(client)", ret); impl_->FreeContexts(); return false; }

        ret = mbedtls_pk_parse_key(&impl_->own_key,
                                   reinterpret_cast<const unsigned char*>(cfg.key_pem),
                                   strlen(cfg.key_pem) + 1, nullptr, 0);
        if (ret != 0) { SetLastError("pk_parse_key(client)", ret); impl_->FreeContexts(); return false; }

        ret = mbedtls_ssl_conf_own_cert(&impl_->ssl_conf, &impl_->own_cert, &impl_->own_key);
        if (ret != 0) { SetLastError("conf_own_cert(client)", ret); impl_->FreeContexts(); return false; }
    } else if (cfg.cert_pem || cfg.key_pem) {
        // 只给一半是配置错误，但不必致命：当作"不做 mTLS"，把话说清楚即可
        ESP_LOGW(TAG, "mTLS 只给了 cert/key 之一，按不启用处理");
    }

    impl_->ready = true;

    ESP_LOGI(TAG, "TLS client ready (verify=%d, require_hostname=%d, ca=%s, sni=%s, tx=%u, maxHandshake=%d)",
             cfg.verify ? 1 : 0,
             cfg.require_hostname ? 1 : 0,
             cfg.ca_pem ? "pem" : (impl_->use_bundle ? "bundle" : "none"),
             impl_->hostname[0] ? impl_->hostname : "(per-connection)",
             static_cast<unsigned>(impl_->tx_capacity),
             CONFIG_MYTLS_MAX_HANDSHAKE_CONNS);
    return true;
}

/// @brief 把已建链的裸 TCP 升级为 TLS 客户端
/// @param hostname nullptr = 用 Begin 的默认值；"" = 这条连接显式不带名字
/// @note 多域名的核心就在这里：名字最终落在**这条连接自己的**
///       mbedtls_ssl_context 上（mbedtls_ssl_set_hostname），而 ssl_config
///       模板、CA 链、握手闸门仍是全进程共享。所以 a.com 与 b.org 可以
///       同时握手、同时收发，互不干扰。
TlsConnection* TlsClient::Attach(AsyncConnection* conn, bool auto_release,
                                 const char* hostname) {
    if (!impl_ || !impl_->ready) {
        snprintf(last_error_info, sizeof(last_error_info), "TlsClient 未 Begin");
        return nullptr;
    }
    if (!conn) return nullptr;

    // 没传就用默认；传了空串表示"这条连接明确不要名字"
    const char* name = hostname ? hostname : impl_->hostname;
    const bool  has_name = name && name[0] != '\0';

    if (has_name && strlen(name) >= kTlsHostMax) {
        snprintf(last_error_info, sizeof(last_error_info),
                 "hostname too long (%u), max %u",
                 static_cast<unsigned>(strlen(name)), static_cast<unsigned>(kTlsHostMax - 1));
        ESP_LOGE(TAG, "%s", last_error_info);
        return nullptr;
    }

    // mbedTLS 4.x：VERIFY_REQUIRED 的客户端如果从未 set_hostname，握手必失败
    // （CERTIFICATE_VERIFICATION_WITHOUT_HOSTNAME）。与其在握手中途报一个
    // 难懂的套件错误，不如在这里直接拒掉，并说清"缺什么"。
    if (impl_->verify && impl_->require_hostname && !has_name) {
        snprintf(last_error_info, sizeof(last_error_info),
                 "verify=on 需要 hostname（Begin 默认值或 Attach 传入）");
        ESP_LOGE(TAG, "%s", last_error_info);
        return nullptr;
    }
    if (impl_->verify && !has_name) {
        ESP_LOGW(TAG, "verify=on 但这条连接没有 hostname：只验链，不验名字");
    }

    // 传 ""（而非 nullptr）给 Create：表示"客户端、显式无名字"，
    // 由记录层补一次 set_hostname(NULL)，满足 mbedTLS 的前置条件。
    return TlsConnection::Create(*impl_, conn, auto_release, name ? name : "");
}

/// @brief 追加一张 CA（PEM 可拼接多张）
bool TlsClient::AddCa(const char* ca_pem) {
    if (!impl_ || !impl_->ready) {
        snprintf(last_error_info, sizeof(last_error_info), "TlsClient 未 Begin");
        return false;
    }
    if (!ca_pem) {
        snprintf(last_error_info, sizeof(last_error_info), "ca_pem 为空");
        return false;
    }
    if (!impl_->verify) {
        snprintf(last_error_info, sizeof(last_error_info),
                 "verify=off，CA 不会被用到");
        return false;
    }
    if (impl_->use_bundle) {
        // 证书包走的是 f_vrfy 回调，ca_chain 根本没人看；混两套信任源
        // 需要 mbedtls 的 CA callback，这里不做。给出可执行的替代方案。
        snprintf(last_error_info, sizeof(last_error_info),
                 "正在用 IDF 证书包，无法追加自建 CA；请把根证书拼进 Begin 的 ca_pem 并关掉 use_crt_bundle");
        ESP_LOGE(TAG, "%s", last_error_info);
        return false;
    }
    // CA 链被所有连接共享：有连接在跑时链正在被遍历，改它就是数据竞争。
    // 与其加一把锁把每次握手都串起来，不如把窗口限定在"还没开始握手"。
    if (impl_->live_conns.load(std::memory_order_relaxed) != 0) {
        snprintf(last_error_info, sizeof(last_error_info),
                 "已有 TLS 连接在跑，不能再改 CA 链（live=%u）",
                 static_cast<unsigned>(impl_->live_conns.load(std::memory_order_relaxed)));
        ESP_LOGE(TAG, "%s", last_error_info);
        return false;
    }

    const int ret = mbedtls_x509_crt_parse(&impl_->ca_chain,
                                           reinterpret_cast<const unsigned char*>(ca_pem),
                                           strlen(ca_pem) + 1);
    if (ret < 0) {
        SetLastError("x509_crt_parse(ca+)", ret);
        return false;
    }
    if (ret > 0) {
        // >0 = 有 ret 张解析失败、其余已加进链；不致命，但要让人看见
        ESP_LOGW(TAG, "追加 CA：%d 张解析失败，其余已加入", ret);
    }
    // 链头地址不变（parse 往表尾追加），重设一次只是让意图明确
    mbedtls_ssl_conf_ca_chain(&impl_->ssl_conf, &impl_->ca_chain, nullptr);
    return true;
}

/// @brief 释放客户端控制面（CA、配置模板、握手信号量）
/// @note 前置约束与 TlsServer::End 相同：先把所有 TlsConnection 关掉
void TlsClient::End() {
    if (!impl_) return;
    impl_->FreeContexts();
    impl_->DestroyHandshakeSlots();
}

const char* TlsClient::LastError() const {
    return last_error_info;
}

/// @brief kPull 模式下，Tls到AsyncTcp的桥接
struct TlsCallbacks {
    /// @brief kPull 模式的唤醒：不带字节，只负责推进一次 mbedTLS
    static void OnRxWake(void* arg) {
        static_cast<TlsConnection*>(arg)->OnTcpRxWake();
    }
    static void OnDrain(void* arg) {
        static_cast<TlsConnection*>(arg)->OnTcpDrain();
    }
    static void OnError(void* arg, err_t err) {
        static_cast<TlsConnection*>(arg)->OnTcpError(err);
    }
    static void OnRelease(void* arg) {
        static_cast<TlsConnection*>(arg)->Release();
    }
};

TlsConnection::TlsConnection(AsyncConnection* conn, size_t tx_cap)
    : tcp_(conn)
    , tx_cap_(tx_cap)
    , record_engine_(new (std::nothrow) TlsRecordEngine()) 
{}

TlsConnection::~TlsConnection() = default;


/// @brief 设置底层记录引擎
/// @param hostname 仅客户端用（SNI + 证书名校验），服务端传 nullptr
bool TlsConnection::Setup(mbedtls_ssl_config* conf, const char* hostname) {
    if (!record_engine_ || !tcp_) return false;

    TlsRecordEngine::Events ev;
    ev.ctx                  = this;
    ev.on_handshaked        = &TlsConnection::EvReleaseSlot;
    ev.on_established       = &TlsConnection::EvEstablished;
    ev.on_decrypted_data    = &TlsConnection::EvDecryptBytes;
    ev.on_fatal             = &TlsConnection::EvFatal;
    ev.on_closed            = &TlsConnection::EvClosed;
    record_engine_->BindEvents(ev);

    if (!record_engine_->Init(tcp_, conf, tx_cap_)) return false;

    // 名字要在首次握手之前设：客户端不发 SNI、也没法校验
    // "证书是不是发给这个域的"。服务端传 nullptr，走"完全不碰"的分支。
    // 空串（客户端显式不要名字）由记录层补一次 set_hostname(NULL)：
    // mbedTLS 4.x 客户端在 VERIFY_REQUIRED 下必须有这一次调用，否则握手
    // 直接以 CERTIFICATE_VERIFICATION_WITHOUT_HOSTNAME 失败。
    return record_engine_->SetHostname(hostname);
}

/// @brief 记录握手开始时间
void TlsConnection::MarkHandshakeStart() {
    if (record_engine_) record_engine_->MarkHandshakeStart();
}

/// @brief 唯一的销毁入口：减引用，归零 delete
void TlsConnection::Release() {
    if (!record_engine_) { delete this; return; }   // 装配失败的边界：没有计数可减
    if (release_claimed_.exchange(true)) return;    // 幂等：只认第一次
    if (refs_.fetch_sub(1, std::memory_order_acq_rel) == 1) delete this;
}

// ---------------- 数据面转发 ----------------

/// @brief 将数据推入底层记录引擎
/// @return 只有数据能够完整推入时才返回true
/// @note flags / cb / ctx 原样透传：记录层据此决定是拷一份还是只登记指针。
///       flags 不带 TCP_WRITE_FLAG_COPY 即 nocopy，cb 只是可选的完成通知。
bool TlsConnection::Append(const void* data, size_t len, uint8_t flags,
                           CompeleteCb cb, void* ctx)
{
    if (!record_engine_ || !data || len == 0) return false;
    Aliver alive(this);
    std::lock_guard<std::recursive_mutex> g(record_engine_->Mtx());
    return record_engine_->Append(data, len, flags, cb, ctx);
}
/// @brief 将数据推入Lwip中
size_t TlsConnection::Flush() {
    if (!record_engine_) return 0;
    Aliver alive(this);
    std::lock_guard<std::recursive_mutex> g(record_engine_->Mtx());
    if (record_engine_->IsClosed()) return 0;
    record_engine_->FlushPendingPlain();
    return record_engine_->FlushTcp();
}

/// @brief 关闭连接
void TlsConnection::Close() {
    if (!record_engine_) return;
    Aliver alive(this);
    std::lock_guard<std::recursive_mutex> g(record_engine_->Mtx());
    record_engine_->Shutdown();
}

// ---------------- 回调注册 ----------------
// 全部走 record_engine_->Mtx()：与派发路径互斥

void TlsConnection::OnData(DataCb cb, void* arg) {
    if (!record_engine_) return;
    std::lock_guard<std::recursive_mutex> g(record_engine_->Mtx());
    on_data_ = cb;
    on_data_arg_ = arg;
}

void TlsConnection::OnHandshake(HandshakeCb cb, void* arg) {
    if (!record_engine_) return;
    std::lock_guard<std::recursive_mutex> g(record_engine_->Mtx());
    on_handshake_ = cb;
    on_handshake_arg_ = arg;
}

void TlsConnection::OnError(ErrorCb cb, void* arg) {
    if (!record_engine_) return;
    std::lock_guard<std::recursive_mutex> g(record_engine_->Mtx());
    on_error_ = cb;
    on_error_arg_ = arg;
}

void TlsConnection::OnTlsError(TlsErrorCb cb, void* arg) {
    if (!record_engine_) return;
    std::lock_guard<std::recursive_mutex> g(record_engine_->Mtx());
    on_tls_error_ = cb;
    on_tls_error_arg_ = arg;
}

void TlsConnection::OnClose(CloseCb cb, void* arg) {
    if (!record_engine_) return;
    std::lock_guard<std::recursive_mutex> g(record_engine_->Mtx());
    on_close_ = cb;
    on_close_arg_ = arg;
}

void TlsConnection::OnDrain(DrainCb cb, void* arg) {
    if (!record_engine_) return;
    std::lock_guard<std::recursive_mutex> g(record_engine_->Mtx());
    on_drain_ = cb;
    on_drain_arg_ = arg;
}

// ---------------- 状态查询 ----------------

/// @brief 是否握手完成
bool TlsConnection::IsHandshaken() const { return record_engine_ && record_engine_->IsHandshakeDone(); }

/// @brief 连接是否关闭
bool TlsConnection::IsClosed() const { return !record_engine_ || record_engine_->IsClosed(); }

/// @brief 获取底层TCP连接
/// @note 禁止在它上面 Read/Append或改 RxMode
///       那会绕过 TLS 记录层直接破坏字节序
AsyncConnection* TlsConnection::Tcp() const { return record_engine_ ? record_engine_->tcp() : nullptr; }

/// @brief 设置接收超时时间
/// @warning 语义是"密文多久不到"，不是"明文多久不到"
void TlsConnection::SetRxTimeout(uint16_t second) {
    if (record_engine_ && record_engine_->tcp()) record_engine_->tcp()->SetRxTimeout(second);
}

// ---------------- 事件委派（TlsRecordEngine -> 业务回调表）----------------
/// @brief TLS记录层引擎回调：释放握手资源
void TlsConnection::EvReleaseSlot(void* ctx) {
    static_cast<TlsConnection*>(ctx)->ReleaseHandshakeSlot();
}
/// @brief TLS记录层引擎回调：通知连接建立
void TlsConnection::EvEstablished(void* ctx) {
    static_cast<TlsConnection*>(ctx)->NotifyEstablished();
}
/// @brief TLS记录层引擎回调：通知数据解密完成
void TlsConnection::EvDecryptBytes(void* ctx, const uint8_t* data, size_t len) {
    static_cast<TlsConnection*>(ctx)->NotifyDecryptBytes(data, len);
}
/// @brief TLS记录层引擎回调：通知发生致命错误
void TlsConnection::EvFatal(void* ctx, int mbedtls_err) {
    static_cast<TlsConnection*>(ctx)->NotifyFatal(mbedtls_err);
}
/// @brief TLS记录层引擎回调：通知连接关闭
void TlsConnection::EvClosed(void* ctx) {
    static_cast<TlsConnection*>(ctx)->NotifyClosed();
}

/// @brief 归还握手资源
/// @note 幂等：握手成功与关闭两处都会调
void TlsConnection::ReleaseHandshakeSlot() {
    permit_.Release();      
}

/// @brief 调用连接建立完成回调
void TlsConnection::NotifyEstablished() {
    if (on_handshake_) on_handshake_(on_handshake_arg_, this);
}

/// @brief 调用数据解密完成回调
void TlsConnection::NotifyDecryptBytes(const uint8_t* data, size_t len) {
    if (on_data_) on_data_(on_data_arg_, const_cast<uint8_t*>(data), len);
}

/// @brief 调用致命错误回调
/// @note 先调用上层tls错误回调，再调用底层tcp错误回调，最后关闭连接
void TlsConnection::NotifyFatal(int mbedtls_err) {
    // 顺序与原实现一致：先报 TLS 层错误码，再报 err_t，最后关闭。
    if (on_tls_error_) on_tls_error_(on_tls_error_arg_, mbedtls_err);
    if (on_error_) on_error_(on_error_arg_, kErrAbort);
    record_engine_->Shutdown();
}

/// @brief 调用连接关闭回调
void TlsConnection::NotifyClosed() {
    if (on_close_) on_close_(on_close_arg_);
}

// ---------------- Lwip 侧入口 ----------------

/// @brief kPush 模式唤醒入口：
/// @note conn 已经把密文挂在 buffer_link_ 时，
///       推进一次 mbedTLS 完成解密
void TlsConnection::OnTcpRxWake() {
    if (!record_engine_) return;
    Aliver alive(this);
    std::lock_guard<std::recursive_mutex> g(record_engine_->Mtx());
    // Pump 内部会 FlushAck，把本轮取走的字节还回接收窗口
    record_engine_->Pump();
}

/// @brief kPull 模式唤醒入口：
/// @note 发送队列完成
void TlsConnection::OnTcpDrain() {
    if (!record_engine_) return;
    Aliver alive(this);
    std::lock_guard<std::recursive_mutex> g(record_engine_->Mtx());
    if (record_engine_->IsClosed()) return;

    // 释放密文环
    record_engine_->ReclaimSecRing();

    // 握手阶段也可能拿到 WANT_WRITE（SendPool 满 / 发送窗口满）。
    // 此时 mbedTLS 把没发完的字节记在 out_left 里，等下一次
    // mbedtls_ssl_handshake 调用来续发 —— 而这个 drain 事件就是唯一的入口。
    // 早期版本这里直接 return，握手会永久挂起（客户端只能等到自己超时后 RST）。

    // 握手阶段数据处理
    if (!record_engine_->IsHandshakeDone()) {
        record_engine_->Pump();
        if (record_engine_->IsClosed()) return;
        if (!record_engine_->IsHandshakeDone()) return;
    }

    // 握手完成、存在明文数据处理
    if (record_engine_->IsHandshakeDone() && record_engine_->HasPendingPlain()) {
        record_engine_->FlushPendingPlain();
        if (record_engine_->IsClosed()) return;
    }

    // 尝试提交密文环数据
    if (record_engine_->IsHandshakeDone()) record_engine_->FlushTcp();

    if (record_engine_->IsHandshakeDone() && !record_engine_->HasPendingPlain() && on_drain_) {
        on_drain_(on_drain_arg_);
    }
}

/// @brief 错误回调
void TlsConnection::OnTcpError(err_t err) {
    if (!record_engine_) return;
    Aliver alive(this);
    std::lock_guard<std::recursive_mutex> g(record_engine_->Mtx());
    if (record_engine_->IsClosed()) return;
    if (on_error_) on_error_(on_error_arg_, err);
    record_engine_->Shutdown();
}

// ============================================================
// RAII：握手槽位与总连接名额
// ============================================================

/// @brief 尝试获取握手槽位
bool TlsConnection::HandshakePermit::TryAcquire(void* semaphore) {
    if (!semaphore) return false;
    if (xSemaphoreTake(static_cast<SemaphoreHandle_t>(semaphore), 0) != pdTRUE) return false;
    sem = semaphore;
    return true;
}

/// @brief 释放握手槽位
void TlsConnection::HandshakePermit::Release() {
    if (sem) {
        xSemaphoreGive(static_cast<SemaphoreHandle_t>(sem));
        sem = nullptr;
    }
}

/// @brief 释放握手槽位
TlsConnection::HandshakePermit::~HandshakePermit() {
    Release();
}

/// @brief 绑定总连接名额
void TlsConnection::ConnQuota::Bind(std::atomic<uint16_t>* live_conns) {
    counter = live_conns;
    if (counter) counter->fetch_add(1, std::memory_order_relaxed);
}

TlsConnection::ConnQuota::~ConnQuota() {
    if (counter) counter->fetch_sub(1, std::memory_order_relaxed);
}

/// @brief holder 的删除器
/// @note ~TlsConnection 是私有的，"只能走 Release"
struct TlsConnectionDeleter {
    void operator()(TlsConnection* c) const noexcept {
        if (c) c->Release();
    }
};

// ============================================================
// 升级入口：服务端 Accept / 客户端 Attach 都走 Create
// ============================================================

/// @brief 两端共用的装配：占名额 -> 建记录层 -> 挂 lwIP 钩子 -> 切 kPull
/// @param core     服务端或客户端的 TlsCore
/// @param hostname 仅客户端用，服务端传 nullptr
/// @return 返回nullptr时，用户应当直接 conn->Close()，返回nullptr的情况：
///          1. 存活连接数达到上限
///          2. 握手并发数达到上限
///          3. 内存不足（常见-0x008D）/ ssl_setup 失败
/// @note 资源受限时，需限制这2个上限（尤其是握手并发上限，内存临时占用较大）
TlsConnection* TlsConnection::Create(TlsCore& core, AsyncConnection* conn,
                                     bool auto_release, const char* hostname) {
    if (!conn) return nullptr;

    // 检查连接数是否达到上限
    if (core.live_conns.load(std::memory_order_relaxed) >= CONFIG_MYTLS_MAX_CONNECTIONS) {
        snprintf(last_error_info, sizeof(last_error_info),
                "TlsConns Full (max=%d)", CONFIG_MYTLS_MAX_CONNECTIONS);
        if (CONFIG_PRINT_MYTLS_DEBUG_INFO) {
            ESP_LOGW(TAG, "%s, reject port=%u", last_error_info,
                static_cast<unsigned>(conn->GetRemotePort()));
        }
        return nullptr;
    }

    // 闸门二：非阻塞取握手槽位。
    HandshakePermit permit;  // 栈对象，非正常路径均可释放
    if (!permit.TryAcquire(core.handshake_slots)) {
        snprintf(last_error_info, sizeof(last_error_info),
                 "handshake slots full (max=%d)", CONFIG_MYTLS_MAX_HANDSHAKE_CONNS);
        if (CONFIG_PRINT_MYTLS_DEBUG_INFO) {
            ESP_LOGW(TAG, "%s, reject port=%u", last_error_info,
                        static_cast<unsigned>(conn->GetRemotePort()));
        }
        return nullptr;
    }

    // 创建自管理的TlsConnection（自定义删除器）
    std::unique_ptr<TlsConnection, TlsConnectionDeleter> holder(
        new (std::nothrow) TlsConnection(conn, core.tx_capacity));
    if (!holder) {
        snprintf(last_error_info, sizeof(last_error_info), "TlsConnection alloc failed");
        return nullptr;
    }
    if (!holder->Ok()) {
        snprintf(last_error_info, sizeof(last_error_info), "TlsRecordEngine alloc failed");
        return nullptr;
    }
    // ssl_setup + set_bio + 发送环分配，全在 TlsRecordEngine::Init 里；
    // 客户端还要在这里补一个 hostname（SNI + 校验名）
    if (!holder->Setup(&core.ssl_conf, hostname)) {
        ESP_LOGE(TAG, "TLS 升级失败: %s", last_error_info);
        return nullptr;      
    }

    // 走到这里才算真正占住资源：槽位所有权转入对象，并登记总连接名额。
    // 占用持有的槽位、登记连接数量
    holder->permit_ = std::move(permit);
    holder->quota_.Bind(&core.live_conns);

    auto* tls = holder.get();
    conn->OnRxWake(&TlsCallbacks::OnRxWake, tls);
    conn->OnDrain(&TlsCallbacks::OnDrain, tls);
    conn->OnError(&TlsCallbacks::OnError, tls);
    // kPull 下这条回调不再携带字节，显式清掉以免残留（Init 已清，这里是双保险）
    conn->OnData(nullptr, nullptr);
    if (auto_release) {
        conn->OnRelease(&TlsCallbacks::OnRelease, tls);
    } else {
        conn->OnRelease(nullptr, nullptr);
    }


    if (CONFIG_PRINT_MYTLS_DEBUG_INFO) {
        // 多域名下这条日志是排查"证书名不对"的第一现场：同一个模板、
        // 不同连接各自带了什么名字，一眼就能对上。
        ESP_LOGI(TAG, "TLS handshake start, port=%u, sni=%s, heap=%u, largest=%u",
                 static_cast<unsigned>(conn->GetRemotePort()),
                 (hostname && hostname[0]) ? hostname : "(none)",
                 static_cast<unsigned>(esp_get_free_heap_size()),
                 static_cast<unsigned>(heap_caps_get_largest_free_block(MALLOC_CAP_8BIT)));
    }
    holder->MarkHandshakeStart();

    // TLS建立完成，将底层TCP连接切换到拉模式
    conn->SetRxMode(RxMode_t::kPull);

    return holder.release();
}

/// @brief 服务端入口：转发给共用的 Create
TlsConnection* TlsServer::Accept(AsyncConnection* conn, bool auto_release) {
    if (!impl_ || !impl_->ready) return nullptr;
    return TlsConnection::Create(*impl_, conn, auto_release, nullptr);
}