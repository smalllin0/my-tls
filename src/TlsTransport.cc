#include "TlsTransport.h"

#include <new>

namespace net {

    TlsTransport::TlsTransport(TlsConnection* tls, AsyncConnection* tcp)
        : tls_(tls)
        , tcp_(tcp) 
    {
        if (tls_) {
            tls_->OnData([](void* self, void* data, size_t len) {
                auto* t = static_cast<TlsTransport*>(self);
                if (t->data_) t->data_(t->data_ctx_, static_cast<const uint8_t*>(data), len);
            }, this);
            tls_->OnDrain([](void* self) {
                auto* t = static_cast<TlsTransport*>(self);
                if (t->drain_) t->drain_(t->drain_ctx_);
            }, this);
        }
        if (tcp) {
            tcp->OnRelease([](void* self) {
                auto* t = static_cast<TlsTransport*>(self);
                // 与 ConnTransport 同理：TryRelease 回调一返回，AsyncConnection 就可能
                // 被下一条连接复用，所以先断引用（PeerIp 从此返回 0），再通知业务。
                // dead_ 让 Append 立刻失败 —— 底层都没了，写进 TLS 队列只是假成功。
                t->tcp_.store(nullptr, std::memory_order_release);
                t->dead_.store(true, std::memory_order_release);
                if (t->closed_) t->closed_(t->closed_ctx_);
            }, this);
        }
    }

    TlsTransport::~TlsTransport() 
    {
        AsyncConnection* tcp = tcp_.exchange(nullptr, std::memory_order_acq_rel);
        dead_.store(true, std::memory_order_release);

        if (tls_) {
            tls_->OnData(nullptr, nullptr);
            tls_->OnError(nullptr, nullptr);
            tls_->OnClose(nullptr, nullptr);
            tls_->OnDrain(nullptr, nullptr);
        }
        if (tcp) {
            tcp->OnRelease(nullptr, nullptr);
        }
        // 延后析构：这里可能正处在一次读/写回调栈内
        if (tls_) tls_->Release();
        tls_ = nullptr;
    }

    bool TlsTransport::Append(const void* data, size_t len, uint8_t flags, AppendDone cb, void* ctx) 
    {
        if (dead_.load(std::memory_order_acquire)) return false;
        if (!tls_ || !tls_->Append(data, len, flags, cb, ctx)) return false;

        // 与明文（AsyncConnection::Append）保持同一条契约：copy 且非 more 时自动 Flush。
        // 一致性很重要 —— 上层（aw 的 HttpClient / HttpResponse）只认 ITransport，
        // 不能因为"换了 TLS"就得记住多调一次 Flush。带 more 的分片路径同样不自动推。
        if ((flags & kWriteCopy) && !(flags & kWriteMore)) {
            tls_->Flush();
        }
        return true;
    }

    size_t TlsTransport::Flush() 
    {
        if (dead_.load(std::memory_order_acquire)) return 0;
        return tls_ ? tls_->Flush() : 0;
    }

    void TlsTransport::Close() 
    {
        if (dead_.load(std::memory_order_acquire)) return;
        if (tls_) tls_->Close();
    }

    void TlsTransport::SetRxTimeout(uint16_t seconds) 
    {
        if (dead_.load(std::memory_order_acquire)) return;
        if (tls_) tls_->SetRxTimeout(seconds);
    }

    /// @brief "业务还在写"要一路传到**底层 TCP**：真正做 tcp_close 的是它
    void TlsTransport::SetTxActive(bool active) 
    {
        auto* c = tcp_.load(std::memory_order_acquire);
        if (c) c->SetTxActive(active);
    }

    void TlsTransport::DataCallback(DataFn cb, void* ctx) 
    {
        data_ = cb;
        data_ctx_ = ctx;
    }

    void TlsTransport::DrainCallback(DrainFn cb, void* ctx) 
    {
        drain_ = cb;
        drain_ctx_ = ctx;
    }

    void TlsTransport::ClosedCallback(ClosedFn cb, void* ctx) 
    {
        closed_ = cb;
        closed_ctx_ = ctx;
    }

    uint32_t TlsTransport::PeerIp() const 
    {
        AsyncConnection* tcp = tcp_.load(std::memory_order_acquire);
        return tcp ? tcp->GetRemoteIp() : 0;
    }

    uint16_t TlsTransport::PeerPort() const 
    {
        AsyncConnection* tcp = tcp_.load(std::memory_order_acquire);
        return tcp ? tcp->GetRemotePort() : 0;
    }

    ITransport* WrapTls(TlsConnection* tls, AsyncConnection* tcp) 
    {
        return new (std::nothrow) TlsTransport(tls, tcp);
    }

}  // namespace net
