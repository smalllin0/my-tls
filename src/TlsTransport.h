#ifndef NET_TLS_TRANSPORT_INTERNAL_H_
#define NET_TLS_TRANSPORT_INTERNAL_H_

// 内部实现，不对外暴露：通过 my_tls.h 的 net::WrapTls() 拿到
// ITransport*，不需要看见这个具体类。
#include <atomic>
#include "my_tls.h"
#include "ITransport.h"

namespace net {

/// @brief 把 TLS 字节流抽象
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
    TlsConnection*                  tls_{nullptr};      // TLS 连接
    std::atomic<AsyncConnection*>   tcp_{nullptr};      // 底层 TCP 连接
    std::atomic<bool>               dead_{false};       // 底层是否已回收
    DataFn   data_{nullptr};   void* data_ctx_{nullptr};
    DrainFn  drain_{nullptr};  void* drain_ctx_{nullptr};
    ClosedFn closed_{nullptr}; void* closed_ctx_{nullptr};
};

}  // namespace net

#endif  // NET_TLS_TRANSPORT_INTERNAL_H_
