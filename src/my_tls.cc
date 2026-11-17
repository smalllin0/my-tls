// my_tls.cc —— ESP-IDF 6.1 / mbedTLS 4.x / PSA Crypto
//
// 本版关键特性：
//   1. 并发=1（信号量严格串行），TLS 峰值 ≈ 46KB，避免 -0x008D
//   2. 移除 entropy/ctr_drbg，改用 PSA 隐式 RNG；Begin 显式 psa_crypto_init
//   3. rx/tx 环形缓冲 loop+Drive，绝不静默丢密文
//   4. close_notify 通过 allow_send 临时放行
//   5. in_read 标志防止 OnData 回调里 Append 重入 ssl_write
//   6. BioSend 分片，避免大记录被 AsyncConnection::Append 全有或全无卡死
//   7. DrainTxLocked 区分 WANT_WRITE 与真实错误
//   8. 握手完成后先 DrainTx 再回调，保证应用层字节序
//   9. 引用计数延迟销毁，绝不 delete 正在被 mbedTLS 栈使用的对象
//  10. Begin 失败可重试（FreeAll 幂等）
//  11. rx/tx/plain 尺寸独立于 IN/OUT_CONTENT_LEN

// 仅为了在日志里读出对端 alert 的类型（mbedtls_ssl_context::in_fatal_alert_type）。
// 只影响本编译单元的宏展开，不改 ABI、不改结构体布局。
#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#include "mbedtls/build_info.h"

#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/pk.h"

#include "psa/crypto.h"

#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#include "esp_timer.h"

#include "my_tls.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <new>

#include "esp_log.h"

#define TAG "MyTls"

namespace {

class ByteRing {
public:
    ByteRing() = default;
    ~ByteRing() { free(buf_); }

    bool Init(size_t cap) {
        buf_ = static_cast<uint8_t*>(malloc(cap));
        if (!buf_) return false;
        cap_ = cap;
        head_ = 0;
        size_ = 0;
        return true;
    }

    size_t Size() const { return size_; }
    size_t Capacity() const { return cap_; }
    bool   Empty() const { return size_ == 0; }

    bool PushAll(const void* src, size_t n) {
        if (!buf_ || n == 0) return n == 0;
        if (n > cap_ - size_) return false;
        Push(src, n);
        return true;
    }

    size_t Push(const void* src, size_t n) {
        if (!buf_ || n == 0) return 0;
        size_t room = cap_ - size_;
        if (n > room) n = room;
        size_t tail = (head_ + size_) % cap_;
        size_t first = std::min(n, cap_ - tail);
        memcpy(buf_ + tail, src, first);
        if (n > first) memcpy(buf_, static_cast<const uint8_t*>(src) + first, n - first);
        size_ += n;
        return n;
    }

    size_t Peek(void* dst, size_t n) const {
        if (!buf_ || n == 0) return 0;
        if (n > size_) n = size_;
        size_t first = std::min(n, cap_ - head_);
        memcpy(dst, buf_ + head_, first);
        if (n > first) memcpy(static_cast<uint8_t*>(dst) + first, buf_, n - first);
        return n;
    }

    void Drop(size_t n) {
        if (n > size_) n = size_;
        head_ = (head_ + n) % cap_;
        size_ -= n;
    }

    size_t Pop(void* dst, size_t n) {
        size_t got = Peek(dst, n);
        Drop(got);
        return got;
    }

private:
    uint8_t* buf_{nullptr};
    size_t   cap_{0};
    size_t   head_{0};
    size_t   size_{0};
};

char g_last_error[128] = "ok";

void SetLastError(const char* what, int ret) {
    snprintf(g_last_error, sizeof(g_last_error), "%s (mbedtls -0x%04X)", what, -ret);
}

// TLS alert description（RFC 8446 §6 / RFC 5246 §7.2），只用于排错日志
const char* AlertName(unsigned char type) {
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

constexpr err_t kErrAbrt = static_cast<err_t>(-1);

// 单次交给 AsyncConnection::Append 的最大切片
constexpr size_t kMaxAppendChunk = 1440;

}  // namespace

// ============================================================
// TlsServer
// ============================================================

struct TlsServer::Impl {
    mbedtls_ssl_config  conf;
    mbedtls_x509_crt    cert;
    mbedtls_pk_context  key;
    SemaphoreHandle_t   handshake_sem{nullptr};
    size_t              rx_cap{CONFIG_TLS_RX_CAPACITY};
    size_t              tx_cap{CONFIG_TLS_TX_CAPACITY};
    bool                ready{false};

    /// 当前存活的 TLS 连接数（含已握手完成、正在传输的）。
    /// 由 Accept 递增、TlsConnection 析构递减，Accept 在 TcpAccept 单线程
    /// 里串行调用，因此计数本身不需要原子性，但析构可能发生在别的任务，
    /// 所以用 atomic 更稳妥。
    std::atomic<int>    live_conns{0};

    void InitAll() {
        mbedtls_ssl_config_init(&conf);
        mbedtls_x509_crt_init(&cert);
        mbedtls_pk_init(&key);
    }

    void FreeAll() {
        mbedtls_ssl_config_free(&conf);   mbedtls_ssl_config_init(&conf);
        mbedtls_x509_crt_free(&cert);     mbedtls_x509_crt_init(&cert);
        mbedtls_pk_free(&key);            mbedtls_pk_init(&key);
        ready = false;
    }

    void DestroySem() {
        if (handshake_sem) {
            vSemaphoreDelete(handshake_sem);
            handshake_sem = nullptr;
        }
    }
};

TlsServer& TlsServer::GetInstance() {
    static TlsServer server;
    return server;
}

TlsServer::TlsServer() : impl_(new (std::nothrow) Impl()) {
    if (impl_) impl_->InitAll();
}

TlsServer::~TlsServer() {
    if (impl_) {
        impl_->FreeAll();
        impl_->DestroySem();
        delete impl_;
        impl_ = nullptr;
    }
}

bool TlsServer::Begin(const TlsServerConfig& cfg) {
    if (!impl_) return false;
    if (impl_->ready) return true;

    if (!cfg.cert_pem || !cfg.key_pem) {
        snprintf(g_last_error, sizeof(g_last_error), "cert_pem/key_pem 为空");
        return false;
    }

    size_t rx_cap = cfg.rx_capacity ? cfg.rx_capacity : CONFIG_TLS_RX_CAPACITY;
    size_t tx_cap = cfg.tx_capacity ? cfg.tx_capacity : CONFIG_TLS_TX_CAPACITY;

    // 只做合理性检查（防止 0 容量），不要求与 IN_CONTENT_LEN 挂钩。
    // 理由：本组件的 rx 环由 FeedCipher 逐段喂给 mbedTLS，mbedTLS 自己的
    // in_buf 才是完整记录缓冲；rx 只要 > 0 就能正确工作，容量大小只影响
    // 分块次数（性能），不影响正确性。
    if (rx_cap < 512 || tx_cap < 512) {
        snprintf(g_last_error, sizeof(g_last_error),
                 "rx/tx capacity too small (rx=%u tx=%u), min 512",
                 static_cast<unsigned>(rx_cap),
                 static_cast<unsigned>(tx_cap));
        ESP_LOGE(TAG, "%s", g_last_error);
        return false;
    }

    // mbedTLS 4.x：任何加密操作之前必须完成 PSA 初始化
    psa_status_t psa_st = psa_crypto_init();
    if (psa_st != PSA_SUCCESS) {
        snprintf(g_last_error, sizeof(g_last_error),
                 "psa_crypto_init failed (status=%d)", static_cast<int>(psa_st));
        return false;
    }

    impl_->FreeAll();

    int ret = mbedtls_ssl_config_defaults(&impl_->conf,
                                          MBEDTLS_SSL_IS_SERVER,
                                          MBEDTLS_SSL_TRANSPORT_STREAM,
                                          MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0) { SetLastError("ssl_config_defaults", ret); impl_->FreeAll(); return false; }

    mbedtls_ssl_conf_authmode(&impl_->conf, MBEDTLS_SSL_VERIFY_NONE);

    ret = mbedtls_x509_crt_parse(&impl_->cert,
                                 reinterpret_cast<const unsigned char*>(cfg.cert_pem),
                                 strlen(cfg.cert_pem) + 1);
    if (ret != 0) { SetLastError("x509_crt_parse", ret); impl_->FreeAll(); return false; }

    // 启动时把证书"自报家门"打出来：算法、位数、有效期。
    // 换证书后日志自己就能证明烧进去的是哪一份，不用再靠人回忆，
    // 也不用从握手套件名（ECDHE-RSA / ECDHE-ECDSA）反推。
    {
        char info[768];
        int n = mbedtls_x509_crt_info(info, sizeof(info), "  ", &impl_->cert);
        if (n > 0) {
            ESP_LOGI(TAG, "cert loaded:\n%s", info);
        } else {
            ESP_LOGW(TAG, "x509_crt_info failed (-0x%04X)", -n);
        }
    }

    // mbedTLS 4.x：5 参数签名
    ret = mbedtls_pk_parse_key(&impl_->key,
                               reinterpret_cast<const unsigned char*>(cfg.key_pem),
                               strlen(cfg.key_pem) + 1,
                               nullptr, 0);
    if (ret != 0) { SetLastError("pk_parse_key", ret); impl_->FreeAll(); return false; }

    ret = mbedtls_ssl_conf_own_cert(&impl_->conf, &impl_->cert, &impl_->key);
    if (ret != 0) { SetLastError("conf_own_cert", ret); impl_->FreeAll(); return false; }

    // 并发许可信号量（幂等）
    if (!impl_->handshake_sem) {
        impl_->handshake_sem = xSemaphoreCreateCounting(
            CONFIG_MAX_CONCURRENT_HANDSHAKES,
            CONFIG_MAX_CONCURRENT_HANDSHAKES);
        if (!impl_->handshake_sem) {
            snprintf(g_last_error, sizeof(g_last_error), "xSemaphoreCreateCounting failed");
            impl_->FreeAll();
            return false;
        }
    }

    impl_->rx_cap = rx_cap;
    impl_->tx_cap = tx_cap;
    impl_->ready  = true;

    ESP_LOGI(TAG, "TLS server ready (mbedTLS 4.x/PSA, rx=%u tx=%u, maxConcurrent=%d)",
             static_cast<unsigned>(impl_->rx_cap),
             static_cast<unsigned>(impl_->tx_cap),
             CONFIG_MAX_CONCURRENT_HANDSHAKES);
    return true;
}

void TlsServer::End() {
    if (!impl_) return;
    // 前置约束：所有 TlsConnection 必须已关闭
    impl_->FreeAll();
    impl_->DestroySem();
}

const char* TlsServer::LastError() const {
    return g_last_error;
}

// ============================================================
// TlsConnection
// ============================================================

struct TlsConnection::Impl {
    TlsConnection*   self{nullptr};
    AsyncConnection* conn{nullptr};
    mbedtls_ssl_context ssl;

    ByteRing rx;
    ByteRing tx;

    std::recursive_mutex mtx;

    std::atomic<bool> handshaken{false};
    std::atomic<bool> closed{false};

    std::atomic<uint32_t> refs{1};
    std::atomic<bool>     release_claimed{false};

    SemaphoreHandle_t     handshake_sem{nullptr};
    std::atomic<bool>     handshake_slot_held{false};

    /// 指向 TlsServer::Impl::live_conns；析构时归还名额。
    /// 为 nullptr 表示这条连接没有计入总数（例如 Accept 在 ssl_setup 之前失败）。
    std::atomic<int>*     conn_counter{nullptr};

    bool in_read{false};
    bool allow_send{false};

    /// 握手起始时刻（Accept 时记录），用于打印握手总耗时。
    /// 换证书/换曲线时靠这个数字做对比，不用再猜。
    int64_t hs_start_us{0};
    /// mbedtls_ssl_handshake() 的累计墙钟：把"算"和"等"分开，
    /// 440 ms 的握手是 CPU 算的，还是在等无线往返，一看便知。
    int64_t hs_calc_us{0};

    // 读缓冲：不需要等于 IN_CONTENT_LEN，mbedtls_ssl_read 是流式语义，
    // 小缓冲会让 DriveLocked 的 while 循环多跑几轮，行为完全一致。
    uint8_t plain[2048];

    DataCb      on_data{nullptr};      void* on_data_arg{nullptr};
    HandshakeCb on_hs{nullptr};        void* on_hs_arg{nullptr};
    ErrorCb     on_err{nullptr};       void* on_err_arg{nullptr};
    TlsErrorCb  on_tls_err{nullptr};   void* on_tls_err_arg{nullptr};
    CloseCb     on_close{nullptr};     void* on_close_arg{nullptr};
    DrainCb     on_drain{nullptr};     void* on_drain_arg{nullptr};

    void AddRef() { refs.fetch_add(1, std::memory_order_relaxed); }
    void Unref() {
        if (refs.fetch_sub(1, std::memory_order_acq_rel) == 1) delete self;
    }

    void ReleaseHandshakeSlot() {
        if (handshake_slot_held.exchange(false)) {
            if (handshake_sem) xSemaphoreGive(handshake_sem);
        }
    }

    struct Aliver {
        Impl* d;
        explicit Aliver(Impl* i) : d(i) { d->AddRef(); }
        ~Aliver() { d->Unref(); }
    };

    // ---------------- BIO ----------------

    static int BioSend(void* ctx, const unsigned char* buf, size_t len) {
        auto* d = static_cast<Impl*>(ctx);
        if (!d || !d->conn) return MBEDTLS_ERR_SSL_WANT_WRITE;
        if (d->closed.load() && !d->allow_send) return MBEDTLS_ERR_SSL_WANT_WRITE;

        size_t total = 0;
        while (total < len) {
            size_t chunk = std::min(len - total, kMaxAppendChunk);
            if (!d->conn->Append(buf + total, chunk, 0)) break;
            total += chunk;
        }
        if (total > 0) d->conn->Flush();
        if (total == 0) return MBEDTLS_ERR_SSL_WANT_WRITE;
        return static_cast<int>(total);
    }

    static int BioRecv(void* ctx, unsigned char* buf, size_t len) {
        auto* d = static_cast<Impl*>(ctx);
        if (!d) return MBEDTLS_ERR_SSL_WANT_READ;
        size_t n = d->rx.Pop(buf, len);
        if (n == 0) return MBEDTLS_ERR_SSL_WANT_READ;
        return static_cast<int>(n);
    }

    // ---------------- 状态推进 ----------------

    void FailLocked(int ret, const char* stage = "tls") {
        if (closed.load()) return;
        if (ret == MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE) {
            const unsigned alert = static_cast<unsigned>(ssl.in_fatal_alert_type);
            // 对端主动发了 fatal alert：说明它收到了我们的东西并判定不接受。
            //   bad_certificate(42) / unsupported_certificate(43) / certificate_revoked(44)
            //   certificate_expired(45) / certificate_unknown(46) / unknown_ca(48)
            // 这一组全是"客户端不接受这张证书"。自签证书下这是**预期行为**，
            // 不是设备故障（浏览器预连接/系统探测本来就不需要成功），
            // 因此降为 INFO，避免满屏 E/W 掩盖真正的错误（如 -0x008D）。
            const bool cert_reject = (alert >= 42 && alert <= 48);
            snprintf(g_last_error, sizeof(g_last_error),
                     "%s: peer fatal alert %u (%s)", stage, alert, AlertName(alert));
            if (cert_reject) {
                ESP_LOGI(TAG, "peer rejected cert: alert %u (%s) after %lld ms (calc %lld ms)",
                         alert, AlertName(alert),
                         static_cast<long long>((esp_timer_get_time() - hs_start_us) / 1000),
                         static_cast<long long>(hs_calc_us / 1000));
            } else {
                ESP_LOGW(TAG, "TLS error -0x%04X at %s after %lld ms (calc %lld ms) -> peer fatal alert %u (%s)",
                         -ret, stage,
                         static_cast<long long>((esp_timer_get_time() - hs_start_us) / 1000),
                         static_cast<long long>(hs_calc_us / 1000),
                         alert, AlertName(alert));
            }
        } else {
            SetLastError(stage, ret);
            ESP_LOGW(TAG, "TLS error -0x%04X at %s after %lld ms (calc %lld ms)", -ret, stage,
                     static_cast<long long>((esp_timer_get_time() - hs_start_us) / 1000),
                     static_cast<long long>(hs_calc_us / 1000));
        }
        if (on_tls_err) on_tls_err(on_tls_err_arg, ret);
        if (on_err) on_err(on_err_arg, kErrAbrt);
        CloseLocked();
    }

    void CloseLocked() {
        if (closed.exchange(true)) return;
        // 关闭立即释放握手槽位：排队中的连接可以开始握手
        ReleaseHandshakeSlot();

        if (handshaken.load() && conn) {
            allow_send = true;
            mbedtls_ssl_close_notify(&ssl);
            allow_send = false;
            conn->Flush();
        }
        if (conn) conn->Close();
        if (on_close) on_close(on_close_arg);
    }

    void DrainTxLocked() {
        uint8_t tmp[512];
        while (!tx.Empty() && !closed.load()) {
            size_t n = tx.Peek(tmp, sizeof(tmp));
            if (n == 0) break;
            int ret = mbedtls_ssl_write(&ssl, tmp, n);
            if (ret > 0) {
                tx.Drop(static_cast<size_t>(ret));
                continue;
            }
            if (ret == MBEDTLS_ERR_SSL_WANT_WRITE ||
                ret == MBEDTLS_ERR_SSL_WANT_READ) {
                return;
            }
            FailLocked(ret, "ssl_write");
            return;
        }
    }

    void DriveLocked() {
        if (closed.load()) return;

        if (!handshaken.load()) {
            int64_t t0 = esp_timer_get_time();
            int ret = mbedtls_ssl_handshake(&ssl);
            hs_calc_us += esp_timer_get_time() - t0;
            if (ret == 0) {
                handshaken.store(true);
                ReleaseHandshakeSlot();   // 握手成功，立即释放槽位
                DrainTxLocked();
                if (closed.load()) return;
                ESP_LOGI(TAG, "handshake ok");
                if (on_hs) on_hs(on_hs_arg, self);
                if (closed.load()) return;
            } else if (ret == MBEDTLS_ERR_SSL_WANT_READ ||
                       ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
                return;
            } else {
                FailLocked(ret, "handshake");
                return;
            }
        }

        in_read = true;
        while (!closed.load()) {
            int n = mbedtls_ssl_read(&ssl, plain, sizeof(plain));
            if (n > 0) {
                if (on_data) on_data(on_data_arg, plain, static_cast<size_t>(n));
                continue;
            }
            if (n == MBEDTLS_ERR_SSL_WANT_READ ||
                n == MBEDTLS_ERR_SSL_WANT_WRITE) break;
            if (n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) { CloseLocked(); break; }
            if (n == 0) break;
            FailLocked(n, "ssl_read");
            break;
        }
        in_read = false;

        if (!closed.load()) DrainTxLocked();
    }
};

struct TlsCallbacks {
    static void OnData(void* arg, void* data, size_t len) {
        static_cast<TlsConnection*>(arg)->FeedCipher(data, len);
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

TlsConnection::TlsConnection(AsyncConnection* conn, size_t rx_cap, size_t tx_cap)
    : impl_(new (std::nothrow) Impl()) {
    if (!impl_) return;
    impl_->self = this;
    impl_->conn = conn;
    mbedtls_ssl_init(&impl_->ssl);
    if (!impl_->rx.Init(rx_cap) || !impl_->tx.Init(tx_cap)) {
        ESP_LOGE(TAG, "ring buffer init failed (rx=%u tx=%u)",
                 static_cast<unsigned>(rx_cap), static_cast<unsigned>(tx_cap));
    }
}

TlsConnection::~TlsConnection() {
    if (impl_) {
        impl_->ReleaseHandshakeSlot();
        if (impl_->conn_counter) impl_->conn_counter->fetch_sub(1);
        mbedtls_ssl_free(&impl_->ssl);
        delete impl_;
        impl_ = nullptr;
    }
}

bool TlsConnection::Append(const void* data, size_t len, uint8_t flags,
                           CompeleteCb cb, void* ctx) {
    (void)flags; (void)cb; (void)ctx;
    if (!impl_ || !data || len == 0) return false;
    Impl::Aliver alive(impl_);
    std::lock_guard<std::recursive_mutex> g(impl_->mtx);

    if (impl_->closed.load()) return false;

    if (!impl_->handshaken.load() || impl_->in_read || !impl_->tx.Empty()) {
        return impl_->tx.PushAll(data, len);
    }

    int ret = mbedtls_ssl_write(&impl_->ssl,
                                static_cast<const unsigned char*>(data), len);
    if (ret >= 0) {
        size_t sent = static_cast<size_t>(ret);
        if (sent == len) return true;
        if (impl_->tx.PushAll(static_cast<const uint8_t*>(data) + sent, len - sent)) {
            return true;
        }
        ESP_LOGE(TAG, "tx buffer too small, need %u more bytes",
                 static_cast<unsigned>(len - sent));
        impl_->FailLocked(MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL, "tx_overflow");
        return false;
    }

    if (ret == MBEDTLS_ERR_SSL_WANT_WRITE || ret == MBEDTLS_ERR_SSL_WANT_READ) {
        return impl_->tx.PushAll(data, len);
    }

    impl_->FailLocked(ret, "ssl_write");
    return false;
}

size_t TlsConnection::Flush() {
    if (!impl_) return 0;
    Impl::Aliver alive(impl_);
    std::lock_guard<std::recursive_mutex> g(impl_->mtx);
    if (impl_->closed.load()) return 0;
    impl_->DrainTxLocked();
    return impl_->conn ? impl_->conn->Flush() : 0;
}

void TlsConnection::Close() {
    if (!impl_) return;
    Impl::Aliver alive(impl_);
    std::lock_guard<std::recursive_mutex> g(impl_->mtx);
    impl_->CloseLocked();
}

void TlsConnection::Release() {
    if (!impl_) { delete this; return; }
    if (impl_->release_claimed.exchange(true)) return;
    impl_->Unref();
}

void TlsConnection::OnData(DataCb cb, void* arg) {
    if (!impl_) return;
    std::lock_guard<std::recursive_mutex> g(impl_->mtx);
    impl_->on_data = cb;
    impl_->on_data_arg = arg;
}

void TlsConnection::OnHandshake(HandshakeCb cb, void* arg) {
    if (!impl_) return;
    std::lock_guard<std::recursive_mutex> g(impl_->mtx);
    impl_->on_hs = cb;
    impl_->on_hs_arg = arg;
}

void TlsConnection::OnError(ErrorCb cb, void* arg) {
    if (!impl_) return;
    std::lock_guard<std::recursive_mutex> g(impl_->mtx);
    impl_->on_err = cb;
    impl_->on_err_arg = arg;
}

void TlsConnection::OnTlsError(TlsErrorCb cb, void* arg) {
    if (!impl_) return;
    std::lock_guard<std::recursive_mutex> g(impl_->mtx);
    impl_->on_tls_err = cb;
    impl_->on_tls_err_arg = arg;
}

void TlsConnection::OnClose(CloseCb cb, void* arg) {
    if (!impl_) return;
    std::lock_guard<std::recursive_mutex> g(impl_->mtx);
    impl_->on_close = cb;
    impl_->on_close_arg = arg;
}

void TlsConnection::OnDrain(DrainCb cb, void* arg) {
    if (!impl_) return;
    std::lock_guard<std::recursive_mutex> g(impl_->mtx);
    impl_->on_drain = cb;
    impl_->on_drain_arg = arg;
}

void TlsConnection::SetRxTimeout(uint16_t second) {
    if (impl_ && impl_->conn) impl_->conn->SetRxTimeout(second);
}

bool TlsConnection::IsHandshaken() const { return impl_ && impl_->handshaken.load(); }
bool TlsConnection::IsClosed() const { return !impl_ || impl_->closed.load(); }
AsyncConnection* TlsConnection::Tcp() const { return impl_ ? impl_->conn : nullptr; }

// ---------------- 内部入口 ----------------

void TlsConnection::FeedCipher(const void* data, size_t len) {
    if (!impl_ || !data || len == 0) return;
    Impl::Aliver alive(impl_);
    std::lock_guard<std::recursive_mutex> g(impl_->mtx);

    const uint8_t* p = static_cast<const uint8_t*>(data);
    size_t left = len;

    // 逐段喂入：rx 塞入一段 → DriveLocked 让 mbedTLS 把这批密文
    // 拷进自己的 in_buf → rx 腾空 → 塞下一段。
    // 因此 rx 只要 > 0 就能正确工作，与 IN_CONTENT_LEN 无关。
    // 循环中 rx "塞满后 Drive 仍未腾出空间"的情况不会发生，因为
    // BioRecv 一旦被调用就会把 rx 里现有数据全部取走。
    while (left > 0 && !impl_->closed.load()) {
        size_t room = impl_->rx.Capacity() - impl_->rx.Size();
        if (room == 0) {
            impl_->DriveLocked();
            room = impl_->rx.Capacity() - impl_->rx.Size();
            if (room == 0 || impl_->closed.load()) {
                ESP_LOGE(TAG, "rx ring full after drive (capacity=%u)",
                         static_cast<unsigned>(impl_->rx.Capacity()));
                impl_->FailLocked(MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL, "rx_overflow");
                return;
            }
        }
        size_t chunk = std::min(left, room);
        impl_->rx.Push(p, chunk);
        p += chunk;
        left -= chunk;
        impl_->DriveLocked();
    }
}

void TlsConnection::OnTcpDrain() {
    if (!impl_) return;
    Impl::Aliver alive(impl_);
    std::lock_guard<std::recursive_mutex> g(impl_->mtx);
    if (impl_->closed.load()) return;

    // 握手阶段也可能拿到 WANT_WRITE（SendPool 满 / 发送窗口满）。
    // 此时 mbedTLS 把没发完的字节记在 out_left 里，等下一次
    // mbedtls_ssl_handshake 调用来续发 —— 而这个 drain 事件就是唯一的入口。
    // 早期版本这里直接 return，握手会永久挂起（客户端只能等到自己超时后 RST）。
    if (!impl_->handshaken.load()) {
        impl_->DriveLocked();
        if (impl_->closed.load()) return;
        if (!impl_->handshaken.load()) return;
    }

    if (impl_->handshaken.load() && !impl_->tx.Empty()) {
        impl_->DrainTxLocked();
        if (impl_->closed.load()) return;
        if (impl_->conn) impl_->conn->Flush();
    }

    if (impl_->handshaken.load() && impl_->tx.Empty() && impl_->on_drain) {
        impl_->on_drain(impl_->on_drain_arg);
    }
}

void TlsConnection::OnTcpError(err_t err) {
    if (!impl_) return;
    Impl::Aliver alive(impl_);
    std::lock_guard<std::recursive_mutex> g(impl_->mtx);
    if (impl_->closed.load()) return;
    if (impl_->on_err) impl_->on_err(impl_->on_err_arg, err);
    impl_->CloseLocked();
}

// ============================================================
// Accept：并发受限的升级入口
// ============================================================

TlsConnection* TlsServer::Accept(AsyncConnection* conn, bool auto_release) {
    if (!impl_ || !impl_->ready || !conn) return nullptr;

    // 总连接数上限：握手槽位只管"握手中"，已握手完成的连接同样常驻
    // 28KB 左右，不限总量时浏览器开 6 条就会把堆吃光（-0x008D）。
    // 这里直接拒绝，由上层 Close() 掉，客户端会自己重连。
    if (impl_->live_conns.load(std::memory_order_relaxed) >= CONFIG_TLS_MAX_CONNECTIONS) {
        snprintf(g_last_error, sizeof(g_last_error),
                 "connections full (max=%d)", CONFIG_TLS_MAX_CONNECTIONS);
        ESP_LOGW(TAG, "%s, reject port=%u", g_last_error,
                 static_cast<unsigned>(conn->GetRemotePort()));
        return nullptr;
    }

    // 非阻塞取槽位
    if (!impl_->handshake_sem ||
        xSemaphoreTake(impl_->handshake_sem, 0) != pdTRUE) {
        snprintf(g_last_error, sizeof(g_last_error),
                 "handshake slots full (max=%d)", CONFIG_MAX_CONCURRENT_HANDSHAKES);
        ESP_LOGW(TAG, "%s, reject port=%u", g_last_error,
                 static_cast<unsigned>(conn->GetRemotePort()));
        return nullptr;
    }

    auto* t = new (std::nothrow) TlsConnection(conn, impl_->rx_cap, impl_->tx_cap);
    if (!t || !t->impl_) {
        xSemaphoreGive(impl_->handshake_sem);
        delete t;
        return nullptr;
    }
    t->impl_->handshake_sem       = impl_->handshake_sem;
    t->impl_->handshake_slot_held = true;

    int ret = mbedtls_ssl_setup(&t->impl_->ssl, &impl_->conf);
    if (ret != 0) {
        SetLastError("ssl_setup", ret);
        ESP_LOGE(TAG, "TLS 升级失败: %s", g_last_error);
        delete t;
        return nullptr;
    }

    // ssl_setup 成功才算真正占住一个连接名额；失败路径已经 delete t，
    // 那时 conn_counter 仍为 nullptr，不会误减计数。
    t->impl_->conn_counter = &impl_->live_conns;
    impl_->live_conns.fetch_add(1, std::memory_order_relaxed);

    mbedtls_ssl_set_bio(&t->impl_->ssl, t->impl_,
                        &TlsConnection::Impl::BioSend,
                        &TlsConnection::Impl::BioRecv,
                        nullptr);

    conn->OnData(&TlsCallbacks::OnData, t);
    conn->OnDrain(&TlsCallbacks::OnDrain, t);
    conn->OnError(&TlsCallbacks::OnError, t);
    if (auto_release) {
        conn->OnRelease(&TlsCallbacks::OnRelease, t);
    } else {
        conn->OnRelease(nullptr, nullptr);
    }

    ESP_LOGI(TAG, "TLS handshake start");
    t->impl_->hs_start_us = esp_timer_get_time();
    return t;
}