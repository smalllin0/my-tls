# my-tls

在 `my-asynctcp` 的裸 TCP 连接上叠加 TLS，让上层（比如 `my-asyncwebserver`）能跑 HTTPS。

**没有修改 `my-asynctcp` 的任何源码**，只靠它已有的四个回调点接入：

```
AsyncServer (raw TCP, 未改动)
      │  OnAccept(AsyncConnection*)
      ▼
TlsServer::Accept(conn)  ──►  接管 OnData / OnDrain / OnError / OnRelease
      │
      ▼  mbedTLS 4.1（IDF 6.1 自带）
      │  BIO: f_send → conn->Append + Flush
      │       f_recv → 环形缓冲 Pop
      ▼
TlsConnection::OnData(明文)  →  你的 HTTP 解析器
```

## 为什么是自定义 BIO，不用 esp_tls / altcp

| 方案 | 问题 |
|---|---|
| `esp_tls` | 基于 socket fd，和 raw `tcp_pcb` 不兼容 |
| `altcp_tls` | 要求把 `tcp_pcb*` 全换成 `altcp_pcb*`，等于重写整个组件 |
| **自定义 BIO**（本方案） | 保留 raw API 与事件驱动，只需在连接上包一层 |

mbedTLS 的 BIO 支持非阻塞语义：没有数据时 `f_recv` 返回
`MBEDTLS_ERR_SSL_WANT_READ`，写不进去时 `f_send` 返回
`MBEDTLS_ERR_SSL_WANT_WRITE`，`mbedtls_ssl_handshake/read/write`
会相应地返回同名错误码，下次事件到来再推进即可——**全程不阻塞线程**。

## 快速开始

### 1. 生成证书（ECDSA P-256，握手比 RSA 2048 快约 5 倍）

```bash
openssl ecparam -name prime256v1 -genkey -noout -out key.pem
openssl req -new -x509 -key key.pem -out cert.pem -days 3650 \
        -subj "/CN=esp32.local"
```

### 2. 把证书嵌进固件

```cmake
idf_component_register(
    SRCS "main.cc"
    INCLUDE_DIRS "."
    EMBED_TXTFILES "certs/cert.pem" "certs/key.pem"
)
```

```cpp
extern const char cert_pem_start[] asm("_binary_cert_pem_start");
extern const char key_pem_start[]  asm("_binary_key_pem_start");
```

### 3. 初始化并升级连接

```cpp
#include "my_tls.h"

void TlsInit()
{
    static TlsServerConfig cfg{
        .cert_pem = cert_pem_start,
        .key_pem  = key_pem_start,
        .rx_capacity = 4096,
        .tx_capacity = 4096,
    };
    if (!TlsServer::GetInstance().Begin(cfg)) {
        ESP_LOGE("TLS", "begin failed: %s", TlsServer::GetInstance().LastError());
    }
}

// AsyncServer 的 OnAccept 回调
void OnAccept(void* arg, AsyncConnection* conn)
{
    auto* tls = TlsServer::GetInstance().Accept(conn);
    if (!tls) { conn->Close(); return; }

    tls->OnHandshake([](void* ctx, TlsConnection* t) {
        ESP_LOGI("TLS", "handshake done, peer=%u", t->Tcp()->GetRemotePort());
    }, nullptr);

    tls->OnData([](void* ctx, void* data, size_t len) {
        // 这里拿到的是解密后的明文，可以直接喂给 HTTP 解析器
    }, nullptr);

    tls->OnClose([](void* ctx) {
        // 对端关闭 / 出错，TlsConnection 会在底层连接回收时自动析构
    }, nullptr);
}
```

发送方向：

```cpp
tls->Append(plain_text, len);   // 内部 mbedtls_ssl_write → 加密 → 入队 → Flush
tls->Flush();                   // 把加密数据推到 lwip
```

## 必须调整的 sdkconfig

| 配置项 | 默认 | 建议 | 原因 |
|---|---|---|---|
| `CONFIG_STACK_SIZE`（my-background） | 10240 | **32768** | mbedTLS 握手（ECC + AES）栈需求远超普通任务。栈不够会直接 panic |
| `CONFIG_MBEDTLS_SSL_IN_CONTENT_LEN` | 16384 | **4096** | **每连接** 16KB 的接收记录缓冲，8 并发就是 128KB。纯 GET 场景 4096 足够 |
| `CONFIG_MBEDTLS_SSL_OUT_CONTENT_LEN` | 4096 | **保持 4096** | 发送记录上限。调小会让 5.7KB 的响应被拆成更多 TLS 记录，每条记录一轮往返，反而拖慢 |
| `CONFIG_MAX_NOCOPY_CHUNKS`（my-asynctcp） | 16 | **64** | TLS 握手一轮会写多段（ServerHello / Certificate / Finished），chunk 在 ACK 前不能释放。8 并发握手 × 5~8 个 chunk 会打爆 16 |
| `CONFIG_MBEDTLS_TLS_SERVER_AND_CLIENT` | y | 保持 | 当前 sdkconfig 已是 y，无需改 |
| `CONFIG_MBEDTLS_HARDWARE_AES` / `_SHA` / `_MPI` | y | 保持 | 走硬件加速，否则加解密慢一个数量级 |

`CONFIG_STACK_SIZE` 和 `CONFIG_MAX_NOCOPY_CHUNKS` 都是别的组件的配置，
本组件不改它们，只说明依赖关系。

## 每连接内存

| 项 | 字节 |
|---|---|
| `mbedtls_ssl_context` | ~300 |
| IN content buffer | 4096 |
| OUT content buffer | 4096 |
| rx 环形缓冲（密文） | 4096 |
| tx 环形缓冲（待发明文） | 8192 |
| **合计** | **~16.6 KB** |

4 并发 ≈ 66KB，8 并发 ≈ 133KB。ESP32 内部 RAM 约 320KB，够，但要算进预算。

## 性能注意

1. **握手是每连接一次的大头**。ECDSA P-256 在 160MHz 上约 30~50ms，
   RSA 2048 约 150~250ms。用 `ab`/`wget` 这种**每请求新建连接**的客户端
   压 HTTPS，测出来的全是握手时间。

   > 这一条和串口日志拖慢后台线程是同一类问题：把一次性的昂贵操作
   > 摊到了每个请求的关键路径上。HTTPS 下必须用 keep-alive
   > （`ab -k` 或 curl 复用连接），否则测的不是服务端能力。

2. **握手在 `MyBackground` 线程执行**，会短暂占住这个单线程。
   并发握手多时，其他连接的 Recv/Sent 会被推迟。真要高并发 TLS，
   需要给 TLS 单独分配任务，而不是共用后台线程。

3. **AES-GCM 走硬件**，数据面开销很小（比握手低两个数量级），
   所以长连接下 TLS 的吞吐代价远小于延迟代价。

## 接口约定

- `TlsServer::Accept(conn, auto_release)` 会**接管** `AsyncConnection` 的
  `OnData / OnDrain / OnError` 三个回调，上层不能再自己设置；
  需要这些事件请通过 `TlsConnection` 注册。
- `auto_release = true`（默认）：底层 `OnRelease` 触发时自动销毁 TLS 对象。
  `auto_release = false`：所有权交给上层，必须在连接回收时调 `Release()`。
  `AsyncWebServer` 走的是后一条路径。
- **销毁一律用 `Release()`，不要 `delete`**。`AsyncConnection::TryClose()` 会在
  `Close()` 的调用栈里同步触发回收，直接 `delete` 会析构正在被使用的对象。
  `Release()` 用进入深度计数，等最外层 TLS 调用退出后再析构。
- 所有方法都应在后台线程调用（与 `AsyncConnection` 的回调线程一致），
  内部用 `recursive_mutex` 串行化，允许在 `OnData` 里直接 `Append`。
- `Append(data, len, flags, cb, ctx)` 的签名与 `AsyncConnection::Append` 对齐，
  但 `flags`（MORE）与 `cb`（逐块 ACK 回调）在 TLS 下不生效：每条 TLS 记录独立发送，
  单块数据被对端确认的回调也无法一一对应，传 `nullptr` 即可。
- `Append()` 返回 false 表示这条数据**一个字节都没写进去**（缓冲不足 / 连接已关），
  调用方应整块重试。不会出现"写了一半又返回 false"的情况。

## 与 AsyncWebServer 集成

`AsyncWebServer::enableTls(cert, key)` 一步切到 HTTPS，详见
[docs/https-with-asyncwebserver.md](docs/https-with-asyncwebserver.md)。
