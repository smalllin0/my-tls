// =============================================================
// 文件：AsyncTlsClient.cc
// 说明：一条 TLS 客户端连接的门面 —— AsyncClient + TlsClientStage
//
// 这个文件只做装配，不含任何协议逻辑：
//   1. 构造时把 hostname 与握手超时下沉到 stage；
//   2. 把 stage 接成 AsyncClient 的第二阶段；
//   3. 其余方法一律转发。
//
// 之所以不把这两个成员直接摊给调用方：它们之间有声明顺序约束
// （stage 必须比 AsyncClient 活得久），散落在业务代码里迟早会写反，
// 而写反的症状是"断连后偶发野指针"，极难定位。收进一个类之后，
// 顺序由编译器保证，调用方不需要知道有过这条约束。
// =============================================================

#include "my_tls.h"

AsyncTlsClient::AsyncTlsClient(const char* hostname, uint16_t handshake_timeout_s)
{
    // 0 = 不设握手超时（stage 里 0 就是"永不过期"），所以这里原样下发，
    // 不能用 `if (x)` 过滤 —— 那会把"显式不要超时"变成"用默认 15s"。
    handshake_.SetHandshakeTimeout(handshake_timeout_s);

    // nullptr = 不覆盖（用 Begin 的默认名）；"" = 显式不带名字；
    // 其余 = 这条连接自己的 SNI / 校验名。三种意图都原样交给 stage 解释。
    if (hostname) host_ok_ = handshake_.SetHostname(hostname);

    // 唯一的装配点：TCP 建链之后不直接交付，先交给 stage 等握手。
    // 这也决定了 OnReady 的时机 —— 见头文件里 TlsClientStage 那段说明。
    client_.SetStage(&TlsClientStage::Run, &handshake_);
}

/// @note 成员反序析构：client_ 先销毁，其析构里的 End() 会收回所有连接
///       并等 ClosedCallback 跑完；这期间 handshake_ 仍然存活。
AsyncTlsClient::~AsyncTlsClient() = default;

bool AsyncTlsClient::Connect(const ip_addr_t& addr, uint16_t port)
{
    // hostname 超长时构造已记录，这里不再发起 —— 否则会拿着默认名字去握手，
    // 报一个"证书名不对"的错，和真正的原因（名字太长）毫无关系。
    if (!host_ok_) return false;
    return client_.Connect(addr, port);
}

bool AsyncTlsClient::Connect(const char* ip, uint16_t port)
{
    if (!host_ok_) return false;
    return client_.Connect(ip, port);
}

void AsyncTlsClient::Disconnect() { client_.Disconnect(); }
void AsyncTlsClient::End()        { client_.End(); }
