#ifndef NET_TLS_TRANSPORT_INTERNAL_H_
#define NET_TLS_TRANSPORT_INTERNAL_H_

// 内部实现，不对外暴露：外部通过 my_tls.h 的 net::WrapTls() 拿到
// ITransport*，不需要看见这个具体类。
#include <atomic>

#include "my_tls.h"
#include "ITransport.h"

namespace net {

/// @brief 把 TlsConnection 适配成 ITransport
///
/// 关闭通知挂在**底下的 TCP** 上：TLS 的 OnClose 是“对端发了 close_notify”，
/// 而连接真正被回收、可以归还会话，是 TCP 层 Release 的时候。
class TlsTransport final : public ITransport {
public:
    TlsTransport(TlsConnection* tls, AsyncConnection* tcp);
    ~TlsTransport() override;

    bool   Append(const void* data, size_t len, uint8_t flags,
                  AppendDone cb, void* ctx) override;
    size_t Flush() override;
    void   Close() override;
    void   SetRxTimeout(uint16_t seconds) override;
    void   SetTxActive(bool active) override;

    void DataCallback(DataFn cb, void* ctx) override;
    void DrainCallback(DrainFn cb, void* ctx) override;
    void ClosedCallback(ClosedFn cb, void* ctx) override;

    bool     IsTls() const override { return true; }
    uint32_t PeerIp() const override;
    uint16_t PeerPort() const override;

    TlsConnection* tls() const { return tls_; }

private:
    TlsConnection*   tls_{nullptr};
    /// @brief 底层 TCP。回收时置空（见 .cc 的 OnRelease）
    /// @note 用 atomic：回收发生在后台线程，PeerIp/Close 可能来自业务线程
    std::atomic<AsyncConnection*> tcp_{nullptr};
    /// @brief 底层已回收
    /// @note TlsConnection 靠自己的引用计数活到 ~TlsTransport，所以 tls_ 不会悬空；
    ///       但一条 TCP 已经死掉的 TLS 会话再 Append 必然是假成功，这里显式挡住，
    ///       与明文 ConnTransport 置空 conn_ 后的行为保持一致。
    std::atomic<bool> dead_{false};
    DataFn   data_{nullptr};   void* data_ctx_{nullptr};
    DrainFn  drain_{nullptr};  void* drain_ctx_{nullptr};
    ClosedFn closed_{nullptr}; void* closed_ctx_{nullptr};
};

}  // namespace net

#endif  // NET_TLS_TRANSPORT_INTERNAL_H_
