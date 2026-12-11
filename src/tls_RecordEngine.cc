// 本版关键特性（沿用原实现，未改动行为）：
//   1. 握手并发由信号量严格限流，TLS 峰值约 46KB，避免 -0x008D
//   2. 接收走 kPull 直读 pbuf，没有接收环，ACK 由"数据被取走"驱动
//   3. close_notify 通过 send_when_closed_ 临时放行
//   4. in_ssl_read_ 标志防止 OnData 回调里 Append 重入 ssl_write
//   5. BioSend 分片，避免大记录被 AsyncConnection::Append 全有或全无卡死
//   6. FlushPendingPlain 区分 WANT_WRITE 与真实错误
//   7. 握手完成后先续发再通知业务，保证应用层字节序
//   8. 引用计数延迟销毁（在 TlsConnection 侧），绝不 delete 正在被
//      mbedTLS 栈使用的对象


#include "tls_RecordEngine.h"
#include "AsyncConnection.h"
// AsyncConnection::Append 的 apiflags 沿用 lwIP 的 TCP_WRITE_FLAG_* 语义，
// 本文件要判 TCP_WRITE_FLAG_COPY，故需显式引入（不能靠 AsyncConnection.h 传递）
#include "lwip/tcp.h"
#include "tls_alert.h"
#include <algorithm>
#include <cstdio>
#include <ctime>
#include "mbedtls/x509_crt.h"   // mbedtls_x509_crt_verify_info：把校验 flags 翻成文本
#include "sdkconfig.h"
#include "esp_log.h"
#include "esp_timer.h"

#define TAG "TlsRecordEngine"



TlsRecordEngine::TlsRecordEngine() 
{
    mbedtls_ssl_init(&ssl_);
}

TlsRecordEngine::~TlsRecordEngine() 
{
    mbedtls_ssl_free(&ssl_);
}

/// @brief 建立 SSL 上下文、挂 BIO、初始化各环形缓冲区
/// @param tcp     底层 TCP 连接（生命周期必须覆盖本对象）
/// @param conf    TlsServer::Impl 里的共享 SSL 配置模板
/// @param tx_cap  明文待发环容量
/// @return 任一步失败返回 false，此时本对象不可用，直接销毁即可
bool TlsRecordEngine::Init(AsyncConnection* tcp, mbedtls_ssl_config* conf, size_t tx_cap) {
    if (!tcp || !conf) return false;
    tcp_ = tcp;

    const int ret = mbedtls_ssl_setup(&ssl_, conf);
    if (ret != 0) {
        SetLastError("SSL_Setup", ret);
        return false;
    }


    // 注册 BIO 回调函数
    mbedtls_ssl_set_bio(
        &ssl_,                      // TLS上下文
        this,                       // 传递给回调的参数
        &TlsRecordEngine::BioSend,  // 加密完成回调
        &TlsRecordEngine::BioRecv,  // 读取数据回调
        nullptr                     // 接收超时回调
    );

    if (!tx_ring_.Init(tx_cap)) {
        SetLastError("Tx_Ring_Init", 0);
        ESP_LOGE(TAG, "Tx Ring Init failed (tx=%u)", static_cast<unsigned>(tx_cap));
        return false;
    }    if (!tx_sec_ring_.Init(CONFIG_MYTLS_SECRET_BUFFER_SIZE)) {
        SetLastError("Tx_Secret_Ring_Init", 0);
        ESP_LOGE(TAG, "Tx Secret Ring Init failed (tx=%u)", CONFIG_MYTLS_SECRET_BUFFER_SIZE);
        return false;
    }

    // 检查提醒发送环配置能否容纳一条记录
    #if PRINT_MYTLS_DEBUG_INFO
        const size_t one_record = static_cast<size_t>(CONFIG_MBEDTLS_SSL_OUT_CONTENT_LEN) + 64;
        if (tx_sec_ring_.Capacity() < one_record) {
            ESP_LOGW(TAG, "secret ring %u < one record %u: records will be split",
                    static_cast<unsigned>(tx_sec_ring_.Capacity()),
                    static_cast<unsigned>(one_record));
        }
    #endif

    return true;
}

/// @brief 记录握手计时起点时间
void TlsRecordEngine::MarkHandshakeStart() {
    handshake_begin_us_ = esp_timer_get_time();
}

/// @brief 设置对端名字：SNI 与证书里的 CN/SAN 都拿它比
/// @note 这里是客户端与服务器唯一"签名字节流"无关的差别 —— 名字只影响
///       握手内容，不影响之后的记录层。
/// @note mbedTLS 内部会 mbedtls_calloc 一份拷贝，所以传进来的指针用完即可弃。
bool TlsRecordEngine::SetHostname(const char* host) {
    if (!host || host[0] == '\0') return true;   // 不设 = 不发 SNI、不校验名字
    const int ret = mbedtls_ssl_set_hostname(&ssl_, host);
    if (ret != 0) {
        SetLastError("ssl_set_hostname", ret);
        return false;
    }
    return true;
}

// ============================================================
// BIO：mbedTLS 与 lwIP 之间的字节桥
// ============================================================

/// @brief BIO 写回调：把密文拷进发送环，再由发送环喂给 TCP
/// @return 本次真正"接管"的字节数；一个字节都没接住时返回 WANT_WRITE
/// @note - 拷进密文发送环里的字节数
int TlsRecordEngine::BioSend(void* ctx, const unsigned char* buf, size_t len) {
    auto* self = static_cast<TlsRecordEngine*>(ctx);
    if (!self || !self->tcp_) return MBEDTLS_ERR_SSL_WANT_WRITE;
    if (self->closed_.load() && !self->send_when_closed_) return MBEDTLS_ERR_SSL_WANT_WRITE;


    // 数据存放密文发送环
    const size_t took = self->tx_sec_ring_.Push(buf, len);

    // 条件提交，在有新数据添加的情况下将数据推入发送队列中去
    if (self->SubmitSecRing() > 0) self->tcp_->Flush();

    // 返回本次"接管"的字节数
    return took == 0 ? MBEDTLS_ERR_SSL_WANT_WRITE : static_cast<int>(took);
}

/// @brief 把密文环里"已接管但还没交给 SendPool"的区间尽量提交出去
/// @return 本次新提交的字节数
/// @note 提交成功只代表进了 SendPool 队列，不代表对端收到：
///       这段区间在 ReclaimSecRing() 之前不能覆盖，
///       由 sec_inflight_ 记录"已提交未确认"的长度。
size_t TlsRecordEngine::SubmitSecRing() {
    if (!tcp_) return 0;

    size_t submitted = 0;
    while (sec_inflight_ < tx_sec_ring_.Size()) {
        void*  p = nullptr;
        size_t n = 0;
        tx_sec_ring_.PeekContiguousAt(sec_inflight_, p, n); 
        if (!p || n == 0) break;

        // flags = 0：零拷贝提交。这段区间在 sec_inflight_ 归零（对端确认）
        // 之前不会被 tx_sec_ring_ 覆盖，所以不需要 lwip 再复制一份。
        if (!tcp_->Append(p, n, 0)) break;

        sec_inflight_ += n;
        submitted     += n;
    }
    return submitted;
}

/// @brief 释放密文环已成功发送数据
void TlsRecordEngine::ReclaimSecRing() {
    if (sec_inflight_ == 0) return;
    tx_sec_ring_.Drop(sec_inflight_);
    sec_inflight_ = 0;
}


/// @brief BIO 读取回调，使用 Pull 模式直接从底层 TCP 连接拉取数据
/// @param ctx 上下文指针
/// @param buf 目标缓冲区
/// @param len 计划读取的字节数
/// @return 实际读取字节数，无数据时按要求返回 MBEDTLS_ERR_SSL_WANT_READ
int TlsRecordEngine::BioRecv(void* ctx, unsigned char* buf, size_t len) {
    auto* self = static_cast<TlsRecordEngine*>(ctx);
    if (!self || !self->tcp_) return MBEDTLS_ERR_SSL_WANT_READ;
    const size_t got = self->tcp_->Read(buf, len);
    return got ? static_cast<int>(got) : MBEDTLS_ERR_SSL_WANT_READ;
}

// ============================================================
// 发送
// ============================================================

/// @brief TLS 记录引擎明文发送接口
/// @param flags TCP_WRITE_FLAG_COPY 表示"拷一份再返回"；不带该位即 nocopy
/// @param cb    可选。块被整块消费（或关闭时丢弃）后回调，用来通知
///              "那段内存现在归你了"。nocopy 且不需要通知时传 nullptr。
/// @param ctx   回调上下文
/// @return 全部受理返回 true；连接已关闭 / 缓冲或块位不足返回 false
/// @note nocopy 只由 flags 判定，cb 允许为空 —— 数据是 flash 静态区、
///       常驻缓冲这类"永远不会被别人改写"的场景本来就不需要通知。
///       调用 nocopy 就要自己保证：数据在被整块消费之前不得改写或释放；
///       整块消费的时刻 = cb 触发的时刻（不传 cb 则无从得知，只能靠
///       调用方自己确定生命周期足够长）。
///       大文件走 nocopy 时，只有第一条记录需要拷进 mbedTLS 的 out_buf
///       （那是 copy-in 契约，消不掉），剩余几十 KB 只登记指针。
bool TlsRecordEngine::Append(const void* data, size_t len, uint8_t flags,
                             TlsChunkDoneCb cb, void* ctx) {
    if (closed_.load()) return false;
    if (!data || len == 0) return false;

    // nocopy 与否只看 flags：与 lwip 的 tcp_write 语义一致。
    // cb 只是"发完了叫我一声"，不是所有权的前提条件。
    const bool borrow = (flags & TCP_WRITE_FLAG_COPY) == 0;

    // 数据缓冲路径：
    // 必需先缓存数据：1.挂了回调 2.握手未完成 3.正在读 4.缓存非空（保证发送顺序）
    if (cb || !handshake_done_.load() || in_ssl_read_ || !tx_ring_.Empty()) {
        return borrow ? tx_ring_.PushRef(data, len, cb, ctx)
                      : tx_ring_.PushAll(data, len, cb, ctx);
    }

    const int ret = mbedtls_ssl_write(&ssl_, static_cast<const unsigned char*>(data), len);
    if (ret >= 0) {
        const size_t sent = static_cast<size_t>(ret);
        // 直写是把明文拷进 out_buf 再加密，返回即"这段已被取走"，
        // 调用方（含 nocopy）立刻就可以复用。只有没吃下的残余才入队。
        if (sent == len) return true;
        const void* rest = static_cast<const uint8_t*>(data) + sent;
        if (borrow ? tx_ring_.PushRef(rest, len - sent, cb, ctx)
                   : tx_ring_.PushAll(rest, len - sent, cb, ctx)) {
            return true;
        }
        ESP_LOGE(TAG, "tx buffer too small, need %u more bytes",
                 static_cast<unsigned>(len - sent));
        ReportFatal(MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL, "tx_overflow");
        return false;
    }

    // 解密数据需保存、TLS想要获取数据，状态机暂停。将数据缓存到发送环缓冲区
    if (ret == MBEDTLS_ERR_SSL_WANT_WRITE || ret == MBEDTLS_ERR_SSL_WANT_READ) {
        return borrow ? tx_ring_.PushRef(data, len, cb, ctx)
                      : tx_ring_.PushAll(data, len, cb, ctx);
    }

    ReportFatal(ret, "ssl_write");
    return false;
}

/// @brief 将明文数据推入mbedTLS中进行加密
void TlsRecordEngine::FlushPendingPlain() {
    while (!tx_ring_.Empty() && !closed_.load()) {
        void* data = nullptr;
        size_t   len  = 0;
        tx_ring_.PeekContiguous(data, len);
        if (len == 0) break;

        const int ret = mbedtls_ssl_write(&ssl_, (uint8_t*)data, len);
        if (ret > 0) {
            tx_ring_.Drop(static_cast<size_t>(ret));
            continue;
        }
        if (ret == MBEDTLS_ERR_SSL_WANT_WRITE || ret == MBEDTLS_ERR_SSL_WANT_READ) {
            return;   // 发送池/窗口满，等下一次 drain 事件续发
        }
        ReportFatal(ret, "ssl_write");
        return;
    }
}

/// @brief 把发送环里滞留的密文推给 Lwip；无连接时返回 0
/// @return 本次新提交进 SendPool 的字节数（0 表示环里没有待提交的内容）
/// @note 提交数为 0 时直接返回，不调 tcp_->Flush()。
size_t TlsRecordEngine::FlushTcp() {
    if (!tcp_) return 0;
    const size_t submitted = SubmitSecRing();
    if (submitted == 0) return 0;
    return tcp_->Flush();
}

// ============================================================
// 状态推进
// ============================================================

/// @brief 一次推进（握手 / 解密 / 发送续传）
/// @note 所有内部返回路径都落回这里，统一刷一次 ACK。
void TlsRecordEngine::Pump() {
    PumpCore();

    // 注意FlushAck是条件刷新，窗口过半才真正执行
    if (tcp_ && !closed_.load()) tcp_->FlushAck();
}

/// @brief 推进 TLS 握手、解密
void TlsRecordEngine::PumpCore() {
    if (closed_.load()) return;

    // ---------------- 握手 ----------------
    if (!handshake_done_.load()) {
        const int64_t t0 = esp_timer_get_time();
        const int ret = mbedtls_ssl_handshake(&ssl_);
        mbedtls_time_us_ += esp_timer_get_time() - t0;

        if (ret == 0) {
            handshake_done_.store(true);

            // 握手成功，立刻归还槽位：排队中的连接可以开始握手
            if (events_.on_handshaked) {
                events_.on_handshaked(events_.ctx);
            }

            // 先把握手期间积压的明文发出去
            FlushPendingPlain();
            if (closed_.load()) return;

            if (CONFIG_PRINT_MYTLS_DEBUG_INFO) {
                // wall 是从 Accept 到握手完成（含排队与 BIO 往返），calc 是 mbedTLS 自身耗时。
                // 两者差为BIO往返在系统、网络上的时延
                const int64_t now_us = esp_timer_get_time();
                ESP_LOGI(TAG, "handshake ok, %lld ms (ssl %lld ms)",
                         static_cast<long long>((now_us - handshake_begin_us_) / 1000),
                         static_cast<long long>(mbedtls_time_us_ / 1000));
            }

            if (events_.on_established) events_.on_established(events_.ctx);
            if (closed_.load()) return;
        } else if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
            return;
        } else {
            ReportFatal(ret, "handshake");
            return;
        }
    }

    // ---------------- 解密 ----------------
    in_ssl_read_ = true;
    while (!closed_.load()) {
        const int n = mbedtls_ssl_read(&ssl_, rx_plain_, sizeof(rx_plain_));
        if (n > 0) {
            if (events_.on_decrypted_data) {
                events_.on_decrypted_data(events_.ctx, rx_plain_, static_cast<size_t>(n));
            }
            continue;
        }
        if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) break;
        if (n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) { Shutdown(); break; }
        if (n == 0) break;
        ReportFatal(n, "ssl_read");
        break;
    }
    in_ssl_read_ = false;

    if (!closed_.load()) FlushPendingPlain();
}

// ============================================================
// 错误与关闭
// ============================================================

/// @brief 统一进行错误处理
/// @note 完成： 1.分别打印日志信息
/// @note       2. 上报on_fatal
/// @note       3. 关闭
void TlsRecordEngine::ReportFatal(int mbedtls_err, const char* stage) {
    if (closed_.load()) return;

    const int64_t wall_ms = (esp_timer_get_time() - handshake_begin_us_) / 1000;

    if (mbedtls_err == MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE) {
        // 对端主动发致命告警

        const unsigned alert = static_cast<unsigned>(TlsFatalAlertType(ssl_));

        // SSL 上下文发生[42, 48]区间的错误在使用自签证书时是正常的。
        const bool cert_rejected = (alert >= 42 && alert <= 48);
        snprintf(last_error_info, sizeof(last_error_info),
                 "%s: peer fatal alert %u (%s)", stage, alert, AlertName(alert));

        if (cert_rejected) {
            ESP_LOGI(TAG, "peer rejected cert: alert %u (%s) after %lld ms (calc %lld ms)",
                     alert, AlertName(alert),
                     static_cast<long long>(wall_ms),
                     static_cast<long long>(mbedtls_time_us_ / 1000));
        } else {
            ESP_LOGW(TAG, "TLS error -0x%04X at %s after %lld ms (calc %lld ms) -> peer fatal alert %u (%s)",
                     -mbedtls_err, stage,
                     static_cast<long long>(wall_ms),
                     static_cast<long long>(mbedtls_time_us_ / 1000),
                     alert, AlertName(alert));
        }
    } else {
        // 本端警告

        SetLastError(stage, mbedtls_err);
        ESP_LOGW(TAG, "TLS error -0x%04X at %s after %lld ms (calc %lld ms)",
                 -mbedtls_err, stage,
                 static_cast<long long>(wall_ms),
                 static_cast<long long>(mbedtls_time_us_ / 1000));
    }

    // ---- 证书校验失败时，把 flags 翻成人话 ----
    // 本地校验失败时，返回码往往只是个笼统的 -0x3000（对端 alert）或
    // MBEDTLS_ERR_X509_CERT_VERIFY_FAILED，看不出到底哪一条不对；具体原因
    // 只存在会话的 verify_result 里。这里取出来翻译，并覆盖 last_error_info，
    // 让上层的 "TLS 原因：..." 直接给出可读结论。
    //
    // 最常见的两种，在 IDF 证书包的日志里都表现为
    // "No matching trusted root certificate found"，不看 flags 分不出来：
    //   BADCERT_FUTURE / EXPIRED —— 系统时间没同步（冷启动停在 1970）
    //   BADCERT_NOT_TRUSTED     —— 链断在根证书（如 cross-signed 链的
    //                              issuer 不在包内，mbedTLS 不做链回溯）
    {
        const uint32_t vflags = mbedtls_ssl_get_verify_result(&ssl_);
        if (vflags != 0) {
            char info[256] = {0};
            mbedtls_x509_crt_verify_info(info, sizeof(info), "", vflags);
            // verify_info 输出多行，压成一行才塞得进 last_error_info / 单行日志
            for (char* p = info; *p != '\0'; ++p) {
                if (*p == '\n' || *p == '\r') *p = ';';
            }
            snprintf(last_error_info, sizeof(last_error_info),
                     "证书校验失败(0x%08X)：%s",
                     static_cast<unsigned>(vflags), info);
            ESP_LOGE(TAG, "%s time=%lld", last_error_info,
                     static_cast<long long>(time(nullptr)));
        }
    }

    // 调用上层错误处理程序（宿主决定"先报 TLS 错、再报 err_t、再关闭"的顺序）
    if (events_.on_fatal) events_.on_fatal(events_.ctx, mbedtls_err);
}

/// @brief 关闭底层 TCP
void TlsRecordEngine::Shutdown() {
    if (closed_.exchange(true)) return;

    // 关闭立即归还握手槽位：排队中的连接可以开始握手
    if (events_.on_handshaked) {
        events_.on_handshaked(events_.ctx);
    }

    if (handshake_done_.load() && tcp_) {
        send_when_closed_ = true;              // 临时放行，否则 BioSend 会拒写
        mbedtls_ssl_close_notify(&ssl_);
        send_when_closed_ = false;
        SubmitSecRing();                       // close_notify 可能因环满留在环里
        tcp_->Flush();
    }
    if (tcp_) tcp_->Close();

    if (events_.on_closed) events_.on_closed(events_.ctx);
}