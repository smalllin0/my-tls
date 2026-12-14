// =============================================================
// 文件：TlsClientStage.cc
// 说明：把 TLS 客户端握手接成 AsyncClient 的第二阶段
//
// 为什么要单独一个文件：
//   my_asynctcp 不能依赖 my-tls（依赖方向是 my-tls -> my-asynctcp），
//   所以"建链之后还要握手"这件事只能由 my-tls 通过 net::StageFn 反插
//   进去。这个文件就是那段适配：它知道 AsyncClient 的交付约定，也知道
//   TlsConnection 的回收约定，两端都只通过公开接口打交道。
//
// 一次握手的完整时序（方括号是线程/事件来源）：
//
//   AsyncClient::OnConnected                     [后台线程]
//        └─ Run()                                <- 本文件
//             ├─ TlsClient::Attach(auto_release=false)   占槽位、建记录层、切 kPull
//             ├─ tls->OnHandshake / OnTlsError
//             ├─ conn->OnRelease(OnTcpRelease)   ← 自己接住"连接没了"
//             └─ conn->OnPoll(OnPoll)            ← 握手超时打点
//
//   TcpScanTask -> Recv -> OnTcpRxWake -> Pump    [后台线程，收包驱动]
//        └─ mbedtls_ssl_handshake 完成 -> NotifyEstablished
//             └─ OnHandshake() -> WrapTls -> sink.ready(ITransport)
//
//   失败/超时/中断的三条路都收敛到 Fail()：
//     OnTlsError  对端 alert / 本端校验不过   -> ERR_ABRT
//     OnPoll      超过 hs_timeout_s_          -> ERR_TIMEOUT
//     OnTcpRelease 连接先没了（End/RST/FIN）   -> ERR_CLSD
// =============================================================

#include "my_tls.h"
#include "esp_log.h"
#include "esp_timer.h"

#include <cstring>

#define TAG "TlsClientStage"

// ============================================================
// 入口：由 AsyncClient::OnConnected 调用（后台线程）
// ============================================================

/// @brief 设置这条连接自己的 hostname（SNI + 证书名校验）
/// @note 拷贝存：调用方的字符串生命周期不受约束。
///       空串/ nullptr 的语义只在 Run 里解释，这里不判断。
bool TlsClientStage::SetHostname(const char* hostname)
{
    if (!hostname) {
        // nullptr = 撤销覆盖，回到 TlsClient::Begin 的默认值
        host_[0] = '\0';
        has_host_ = false;
        host_overflow_ = false;
        return true;
    }

    const size_t n = strlen(hostname);
    if (n >= kTlsHostMax) {
        // 不静默截断：截断后校验的是另一个名字，属于最难查的一类故障
        ESP_LOGE(TAG, "hostname 太长（%u >= %u），这条连接会被拒绝",
                 static_cast<unsigned>(n), static_cast<unsigned>(kTlsHostMax));
        host_[0] = '\0';
        has_host_ = false;
        host_overflow_ = true;
        return false;
    }

    memcpy(host_, hostname, n + 1);
    has_host_ = true;      // 注意 "" 也算"设过了"：表示这条连接明确不要名字
    host_overflow_ = false;
    return true;
}

void TlsClientStage::Run(void* ctx, AsyncConnection* conn, const net::StageSink& sink)
{
    auto* self = static_cast<TlsClientStage*>(ctx);
    if (!self || !conn) return;

    // 上一轮还没收尾：TlsConnection 还挂在旧连接上，这个实例不能复用。
    // 宁可报错也不要让两条连接共用一个 stage（指针会被后一条覆盖）。
    if (self->tls_) {
        ESP_LOGW(TAG, "上一条连接尚未收尾，拒绝新连接");
        if (sink.failed) sink.failed(sink.ctx, ERR_USE);
        return;
    }

    // SetHostname 给过超长串：这时宁可让本条失败，也不要拿默认名字去握手
    // ——那会因为"名字不对"报一个完全无关的证书错误。
    if (self->host_overflow_) {
        ESP_LOGE(TAG, "hostname 非法（超长），拒绝连接");
        if (sink.failed) sink.failed(sink.ctx, ERR_VAL);
        return;
    }

    // 没设过覆盖值 = nullptr（用 TlsClient 的默认值）；设过（含显式 ""）= 用它
    const char* host = self->has_host_ ? self->host_ : nullptr;

    // auto_release=false：把 Release 的时机留在自己手上（见 OnTcpRelease）
    TlsConnection* tls = TlsClient::GetInstance().Attach(conn, /*auto_release=*/false, host);
    if (!tls) {
        ESP_LOGE(TAG, "TLS 升级失败：%s", TlsClient::GetInstance().LastError());
        if (sink.failed) sink.failed(sink.ctx, ERR_MEM);
        return;
    }

    self->conn_     = conn;
    self->tls_      = tls;
    self->sink_     = sink;
    self->reported_ = false;

    tls->OnHandshake(&TlsClientStage::OnHandshake, self);
    tls->OnTlsError(&TlsClientStage::OnTlsError, self);

    // "连接被回收"是"这个 TlsConnection 即将消失"的唯一可靠信号：
    // 握手中途被 End()/Disconnect()/RST 掉时，TLS 层自己是不知道的，
    // 只有这一条路能让我们把引用还回去、并给上层一个明确的失败。
    conn->OnRelease(&TlsClientStage::OnTcpRelease, self);

    // 握手超时挂在连接的 tcp_poll 上（粒度 CONFIG_ASYNC_POLL_TIME），
    // 不另起定时器：定时器任务里碰连接要自己再做一层互斥，不划算。
    if (self->hs_timeout_s_) {
        self->deadline_ms_ = esp_timer_get_time() / 1000
                           + static_cast<int64_t>(self->hs_timeout_s_) * 1000;
        conn->OnPoll(&TlsClientStage::OnPoll, self);
    } else {
        conn->OnPoll(nullptr, nullptr);
    }

    ESP_LOGD(TAG, "握手开始（超时 %us）", static_cast<unsigned>(self->hs_timeout_s_));
}

// ============================================================
// 握手成功
// ============================================================

void TlsClientStage::OnHandshake(void* ctx, TlsConnection* tls)
{
    auto* self = static_cast<TlsClientStage*>(ctx);
    if (!self || !tls || !self->tls_ || !self->conn_) return;

    AsyncConnection* conn = self->conn_;

    // 握手完了，超时打点可以撤 —— 之后由上层自己的 SetRxTimeout 说了算
    conn->OnPoll(nullptr, nullptr);

    // 还想要吗？这一问会原子地取走交付权：
    //   true  = 交付权归我们，之后 End/Disconnect 再想取消也迟了；
    //   false = 已经没人要（End/Disconnect 抢先），把连接正常关掉即可。
    if (!self->sink_.wanted || !self->sink_.wanted(self->sink_.ctx)) {
        ESP_LOGD(TAG, "握手完成但已无人接收，关闭");
        tls->OnHandshake(nullptr, nullptr);
        tls->OnTlsError(nullptr, nullptr);
        tls->Close();       // 走 close_notify -> TCP close -> OnTcpRelease 归还引用
        return;
    }

    net::ITransport* t = net::WrapTls(tls, conn);
    if (!t) {
        // 只是 new 失败。Fail 会把回调摘掉并上报，连接由 tls->Close() 收掉
        ESP_LOGE(TAG, "WrapTls 失败");
        self->Fail(ERR_MEM);
        tls->Close();
        return;
    }

    // 从这里起 transport 接管：TlsTransport 构造时已经把 conn 的 OnRelease
    // 与 tls 的 OnData/OnDrain 换成自己的了，握手期的钩子必须摘干净 ——
    // 尤其是 OnTlsError，否则交付之后再出 TLS 错会回调到一个已经清空的 stage。
    tls->OnHandshake(nullptr, nullptr);
    tls->OnTlsError(nullptr, nullptr);

    const net::StageSink sink = self->sink_;

    // 引用所有权随 transport 一起走（TlsTransport 析构时 Release），
    // 所以这里只清状态、不 Release。
    self->sink_     = {};
    self->conn_     = nullptr;
    self->tls_      = nullptr;
    self->reported_ = false;
    self->deadline_ms_ = 0;

    ESP_LOGD(TAG, "握手完成，交付 transport");
    if (sink.ready) sink.ready(sink.ctx, t);
}

// ============================================================
// 三条失败路径
// ============================================================

/// @brief TLS 层报错（对端 fatal alert / 本端证书校验不过）
/// @note 不在这里 Release：NotifyFatal 之后记录层会 Shutdown -> 关 TCP ->
///       TCP 回收 -> OnTcpRelease，归还引用只在那一处发生。
void TlsClientStage::OnTlsError(void* ctx, int mbedtls_err)
{
    auto* self = static_cast<TlsClientStage*>(ctx);
    if (!self) return;

    ESP_LOGE(TAG, "握手失败 mbedtls -0x%04X：%s",
             -mbedtls_err, TlsClient::GetInstance().LastError());
    self->Fail(ERR_ABRT);
}

/// @brief tcp_poll 打点：只看握手有没有超时
void TlsClientStage::OnPoll(void* ctx)
{
    auto* self = static_cast<TlsClientStage*>(ctx);
    if (!self || !self->tls_ || !self->conn_) return;
    if (esp_timer_get_time() / 1000 < self->deadline_ms_) return;

    ESP_LOGW(TAG, "握手超时（%us），关闭连接", static_cast<unsigned>(self->hs_timeout_s_));
    self->conn_->OnPoll(nullptr, nullptr);

    self->Fail(ERR_TIMEOUT);
    // 握手没完成，close_notify 发不出去，Close 就是直接关 TCP；
    // 真正的收尾（Release）等 OnTcpRelease。
    self->tls_->Close();
}

/// @brief 底层连接被回收：这是本 stage 的最终归宿
void TlsClientStage::OnTcpRelease(void* ctx)
{
    auto* self = static_cast<TlsClientStage*>(ctx);
    if (!self) return;

    TlsConnection* tls = self->tls_;

    // 交付成功之后这个钩子已经被 TlsTransport 顶掉了，能走到这里就说明
    // "握手期结束、transport 从没交出去"。如果还没报过，补一次失败：
    // End/Disconnect/RST/对端 FIN 都落在这条路上。
    self->Fail(ERR_CLSD);

    // 归还 Attach 时那一份引用 —— 引用计数归零就析构。
    // auto_release=false 的唯一目的：让"谁 Release"只有一个答案。
    self->tls_  = nullptr;
    self->conn_ = nullptr;
    if (tls) tls->Release();
}

// ============================================================
// 收尾工具
// ============================================================

/// @brief 报一次失败，并把握手期的钩子全部摘掉（幂等）
/// @note 不清 tls_ / conn_：它们还要等着 OnTcpRelease 来归还引用。
void TlsClientStage::Fail(err_t err)
{
    if (conn_) conn_->OnPoll(nullptr, nullptr);
    if (tls_) {
        tls_->OnHandshake(nullptr, nullptr);
        tls_->OnTlsError(nullptr, nullptr);
    }

    if (reported_) return;
    reported_ = true;

    const net::StageSink sink = sink_;
    sink_ = {};
    if (sink.failed) sink.failed(sink.ctx, err);
}
