# my-tls

在 `my-asynctcp` 的裸 TCP 连接上叠加 TLS，让上层（比如 `my-asyncwebserver`）能跑 HTTPS。

```
AsyncServer (raw TCP, 未改动)
      │  OnAccept(AsyncConnection*)
      ▼
TlsServer::Accept(conn)  ──►  接管 OnRxWake / OnDrain / OnError / OnRelease后，把连接切成 RxMode_t::kPull
      │                       
      ▼  mbedTLS 4.x（IDF 6.1 自带，PSA）
      │  BIO: f_send → tx_sec_ring_ → conn->Append + Flush（密文环，见下）
      │       f_recv → conn->Read（直接从 pbuf 链按长度拉，无接收环）
      │               末尾 conn->FlushAck 把取走的字节还回接收窗口
      ▼
TlsConnection::OnData(明文)  →  上层
```

Lwip侧使用 `tx_sec_ring_`copy mbedTLS 的 BIO 中加密完成的数据，因底层`SendPool` 是 nocopy 的，lwIP 要求这段内存在对端 ACK 之前不得改变，所以中间加一层作为桥接：`BioSend` 把密文拷进环再返回，所有权才真正转移；环头部的回收则绑在"本连接在发送池里已无 chunk"的 drain 事件上。

密文环之前还有一层**明文队列** `tx_ring_`（`ChunkedBuffer`）：`Append` 进来的明文先在这里排队，copy 块拷进环、nocopy 块只登记指针，再由 `FlushPendingPlain` 逐条交给 `mbedtls_ssl_write`。详见「明文发送：copy 与 nocopy」。

接收侧"kPull"模式：mbedTLS 必须按记录长度取数，而 `AsyncConnection`的推送回调给的是整条 pbuf 链。于是 `Accept` 需把连接切到 `kPull`：密文留在连接的接收缓存上，业务回调退化成门铃 `OnRxWake`，由 BIO 按需 `Read`。

## ToDo
1. `SendPool` 的 nocopy 语义对任何调用方都是陷阱：谁把栈上/临时缓冲直接
   `Append` 进去，都要自己保证数据活到 ACK。TLS 这条路径已经用
   `tx_sec_ring_` + 池空回收兜住，但根子上更适合在 `SendPool` 侧把
   "入池即拷贝"做成默认语义。
2. `my-asyncwebserver` 有 7 处 `append(ptr, n)` 传的是临时缓冲却没带
   `TCP_WRITE_FLAG_COPY`，而 `append` 的 `flags` 默认就是 0（nocopy）：
   `AsyncAbstractResponse` 的 `framed`（局部 vector，`flush()` 时已析构）与
   `outBuf_`、`AsyncChunkedResponse`/`AsyncCallbackResponse`/`AsyncFileResponse`
   的 `buffer_`、`AsyncWebServerResponse::header_`、`AsyncBasicResponse::content_`。
   这些缓冲在"上一块已进 lwip 但还没被 ACK"时就会被复用。纯 HTTP 模式下
   同样存在，只是 TLS 之前无条件 memcpy 把问题盖住了。
3. `Shutdown()` 没有清空 `tx_ring_`，残留 nocopy 块的 `cb` 要等
   `~ChunkedBuffer()` 才触发。若 `TlsRecordEngine` 在连接关闭后长期存活
   （对象池），调用方会迟迟收不到"可复用"通知。
4. `mbedtls_ssl_write` 返回 `WANT_WRITE` 时明文可能已经进了 `out_buf`
   （记录写完但 flush 失败），此时把同一段再入队会重复发送。写前先确认
   密文环放得下一条记录可以规避。

## 源文件分工（拆分后）

| 文件 | 层 | 职责 |
|---|---|---|
| `include/my_tls.h` | 契约层 | `TlsServer` / `TlsClient` / `TlsClientStage` / `TlsConnection` 的公开 API 与使用约定，不含 mbedTLS 头 |
| `src/my_tls.cc` | 控制面 + 句柄 | 证书/配额/两道闸门、两端的 `Begin`、共用的 `TlsConnection::Create`、引用计数与销毁、业务回调派发、lwIP 事件翻译 |
| `src/tls_impl.h` | 控制面 | `TlsCore`（两端共用的骨架）+ `TlsServer::Impl` / `TlsClient::Impl` |
| `src/tls_RecordEngine.h` | 记录层 | `TlsRecordEngine` 声明：`Events` 出口、内存模型、加锁约定 |
| `src/tls_RecordEngine.cc` | 记录层 | 数据面实现：BIO（含密文环提交/回收）、`Pump` 状态机、`Append`/`FlushPendingPlain`、`Shutdown` |
| `src/TlsTransport.h` / `src/TlsTransport.cc` | 适配器 | `TlsConnection` → `net::ITransport`（服务端/客户端共用） |
| `src/TlsClientStage.cc` | 适配器 | TLS 客户端握手 → `AsyncClient::SetStage` 的第二阶段（交付时机、超时、回收） |
| `src/tls_common.h` | 公共符号 | `g_last_error`/`SetLastError`、`AlertName`、`kErrAbort`、记录层常量 |
| `src/tls_alert.h` / `src/tls_alert.cc` | 排错探针 | 读对端 fatal alert 类型。单独成 TU 是为了把 `MBEDTLS_ALLOW_PRIVATE_ACCESS` 关在一处，避免同一个 mbedtls 头在不同宏状态下展开成两份类定义 |
| `src/tls_buffer.h` | 工具 | `ByteRing`（`tx_sec_ring_` 密文待发，必须 copy）；`ChunkedBuffer`（`tx_ring_` 明文待发队列，copy/nocopy 块混排） |

依赖方向是单向的：`my_tls.h` ← `tls_impl.h` / `tls_RecordEngine.h` ← `tls_RecordEngine.cc`。`TlsRecordEngine` 不知道业务、回调和配额；`TlsConnection` 不知道 mbedTLS 记录层的细节。

## 自定义 BIO

| 方案 | 问题 |
|---|---|
| `esp_tls` | 基于 socket fd，和 raw `tcp_pcb` 不兼容 |
| `altcp_tls` | 要求把 `tcp_pcb*` 全换成 `altcp_pcb*`，等于重写整个组件 |
| **自定义 BIO**（本方案） | 保留 raw API 与事件驱动，只需在连接上包一层 |

mbedTLS 的 BIO 支持非阻塞语义：没有数据时 `f_recv` 返回`MBEDTLS_ERR_SSL_WANT_READ`，写不进去时 `f_send` 返回`MBEDTLS_ERR_SSL_WANT_WRITE`，mbedtls_ssl_handshake/read/write`会相应地返回同名错误码，下次事件到来再推进即可——**全程不阻塞线程**。

## 如何使用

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
        .tx_capacity = 0,   // 0 = 用 CONFIG_MYTLS_TX_BUFFER_SIZE * 1024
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
// 普通发送：拷一份进待发队列，返回后调用方可以立即复用自己的缓冲
tls->Append(plain_text, len, TCP_WRITE_FLAG_COPY);
tls->Flush();                   // 把加密数据推到 lwip

// 大块 / 常驻数据：nocopy，只登记指针（不占队列的字节容量）
//   flags 不带 COPY 即 nocopy；cb 可选，块被整块取走后回调
tls->Append(big_buf, big_len, 0);
tls->Flush();

// 需要在"这块发完了"时回收资源，就挂 cb
tls->Append(buf, len, 0, [](void* ctx, size_t sent) {
    static_cast<MySrc*>(ctx)->OnConsumed(sent);
}, src);
tls->Flush();
```

## TLS 客户端

客户端与服务端共用 `TlsConnection` / `TlsRecordEngine` / `net::ITransport` 适配器，
差异只在装配时填的那份配置：

| | 服务端 | 客户端 |
| --- | --- | --- |
| `ssl_config_defaults` 角色 | `MBEDTLS_SSL_IS_SERVER` | `MBEDTLS_SSL_IS_CLIENT` |
| 自己的证书 | 必填（`own_cert` / `own_key`） | 可选（mTLS 才填） |
| 校验对端 | `VERIFY_NONE`（不验客户端证书） | `VERIFY_REQUIRED` + CA（`ca_chain` 或 IDF 证书包） |
| 对端名字 | 不设 | `mbedtls_ssl_set_hostname`（SNI + 校验名） |

### 1. 配置

```cpp
#include "my_tls.h"

TlsClientConfig cfg;                  // 默认 verify=true + 用 IDF 内置证书包当 CA
cfg.hostname = "example.com";         // SNI + "证书是不是发给这个名字"
// cfg.ca_pem = my_ca_pem;            // 想用私有 CA 就填这个，填了就不走证书包
// cfg.cert_pem = my_cert; cfg.key_pem = my_key;   // 需要 mTLS 时
if (!TlsClient::GetInstance().Begin(cfg)) {
    ESP_LOGE("TLS", "client begin failed: %s", TlsClient::GetInstance().LastError());
}
```

`Begin` 会在这些情况下直接失败（而不是拖到握手时才失败）：`verify` 打开却没给 CA、
`hostname` 超过 128 字节、`tx_capacity` 小于 512、证书/私钥解析不过。

### 2. 接上 `AsyncClient`（推荐用法）

`TlsClientStage` 就是 `AsyncClient::SetStage` 的实现：TCP 建链只算"开始"，
握手完成才调 `ready`，失败/超时/被关则调 `failed`。上层拿到的 `ITransport`
永远已经能收发明文。

```cpp
static AsyncClient    client;
static TlsClientStage stage;   // 与 client 同寿命，一次服务一条连接

client.SetStage(&TlsClientStage::Run, &stage);
client.OnReady([](void* arg, net::ITransport* t) {
    // t 是 TLS 上的字节流：IsTls() == true，用法与明文完全一致
    t->ClosedCallback([](void* ctx) { delete (net::ITransport*)ctx; }, t);
    aw::HttpClient http(t, /*owns=*/false);
    http.Get("example.com", "/", [](bool ok, const aw::HttpClient::Response& r) { /* ... */ });
}, nullptr);
client.OnFail([](void* arg, err_t err) {
    // err: ERR_ABRT=握手被拒 / ERR_TIMEOUT=握手超时 / ERR_CLSD=握手中途连接没了
    ESP_LOGW("TLS", "connect failed %d: %s", (int)err, TlsClient::GetInstance().LastError());
}, nullptr);
client.Connect("93.184.216.34", 443);   // 域名先自己解析（本组件不做 DNS）
```

`Run` 内部做的四件事：

1. `TlsClient::Attach(conn, auto_release=false)`：占握手槽位、建记录层、把连接切成 `kPull`；
2. 挂 `OnHandshake` / `OnTlsError`，以及 **`conn->OnRelease`** —— 后者是"握手期连接
   被回收"的唯一可靠信号（End / Disconnect / RST / 对端 FIN 全走它）；
3. 在 `tcp_poll` 上打握手截止时间（默认 15s，`SetHandshakeTimeout` 可改），
   超时就关连接并报 `ERR_TIMEOUT`；不另起定时器；
4. 握手完成 → `net::WrapTls` → `sink.ready()`。交给 transport 之后，
   `TlsConnection` 的引用所有权也跟着走（`TlsTransport` 析构时 `Release`）。

> `auto_release=false` 是刻意的：自动回收把 `Release` 挂在 TCP 的 `OnRelease` 上，
> 而那个槽只有一个位置；这里必须自己接住这个事件，否则握手中途被 `End()`
> 掉就没人知道，stage 里的指针也会变成野的。

### 3. 不用 `AsyncClient` 时

`Attach` 也能直接用 —— 适合自己已经有裸连接的地方（比如从别处 accept 或 connect
之后自己管事件）：

```cpp
TlsConnection* tls = TlsClient::GetInstance().Attach(conn);   // auto_release=true
if (!tls) { conn->Close(); return; }                          // 槽位/内存不够
tls->OnHandshake(...); tls->OnData(...);
// 之后和上面的"发送方向"完全一样
```

## 明文发送：copy 与 nocopy

`Append` 的 `flags` 决定明文进队列时是拷贝还是只登记指针，语义与`AsyncConnection::Append` / `tcp_write` 一致：**不带 `TCP_WRITE_FLAG_COPY`就是 nocopy**。`cb` 只是可选的"发完了叫我一声"，不是所有权的前提条件。

| 情形 | 入队行为 | `Append` 返回后能否复用缓冲 |
|:-:|:-:|:-:|
| 带 `TCP_WRITE_FLAG_COPY` | 拷进 `tx_ring_` 的环区 | 能 |
| 不带 COPY | 只登记指针，不占环字节（只占一个块位） | 不能，须等 `cb`；不传 `cb` 则自己保证活到发完 |

三条入队路径都按这个规则分流：握手未完成 / 正在 `ssl_read` / 队列非空 / 挂了cb` → 进队列；直写成功 → 只有没吃下的残余段入队；`WANT_WRITE` → 整段入队。
另有一条不吃队列的快路径：队列空且没挂 `cb` 时，明文直接交给 `mbedtls_ssl_write`
拷进 `out_buf`，返回即"已被取走"，nocopy 的缓冲也立刻可以复用。**有一次拷贝永远消不掉**：`mbedtls_ssl_write` 是 copy-in 契约，明文必须先拷进
`ssl_.out_buf`（`OUT_CONTENT_LEN`）才能加密。nocopy 省掉的是"进队列"那一次，不是这一次。所以大文件的真实效果是：

```
一次 Append(64KB, flags=0)
  → 第一条记录 4096B 拷进 out_buf（不可避免）
  → 剩 60KB 只登记指针，FlushPendingPlain 每 4096 取一段加密
```

块位上限由 `CONFIG_MYTLS_MAX_TX_CHUNKS`（默认 8）决定。nocopy 不占字节容量但占块位，满了 `Append` 返回 false，调用方按"稍后重试"处理。

**注意** `AsyncWebServerRequest::append` 的 `flags` **默认值是 0**，即 nocopy。上层若把栈上/成员复用的临时缓冲直接传进来，必须显式加`TCP_WRITE_FLAG_COPY`，否则队列里留的是悬空指针。必须调整的 sdkconfig

| 配置项 | 默认 | 建议 | 原因 |
|:--|:-:|:-:|:--|
| `CONFIG_STACK_SIZE`（my-background） | 10240 | **32768** | mbedTLS 握手（ECC + AES）栈需求远超普通任务。栈不够会直接 panic |
| `CONFIG_MBEDTLS_SSL_IN_CONTENT_LEN` | 16384 | **4096** | **每连接** 16KB 的接收记录缓冲，8 并发就是 128KB。纯 GET 场景 4096 足够 |
| `CONFIG_MBEDTLS_SSL_OUT_CONTENT_LEN` | 4096 | **保持 4096** | 发送记录上限。调小会让 5.7KB 的响应被拆成更多 TLS 记录，每条记录一轮往返，反而拖慢 |
| `CONFIG_MYTLS_MAX_TX_CHUNKS`（本组件） | 8 | 8~16 | 每条连接能同时挂多少块明文。nocopy 块不占字节容量、只占一个块位；打满后 `Append` 返回 false，调用方要重试 |
| `CONFIG_MAX_NOCOPY_CHUNKS`（my-asynctcp） | 16 | **64** | TLS 握手一轮会写多段（ServerHello / Certificate / Finished），chunk 在 ACK 前不能释放。8 并发握手 × 5~8 个 chunk 会打爆 16 |
| `CONFIG_MBEDTLS_TLS_SERVER_AND_CLIENT` | y | 保持 | 当前 sdkconfig 已是 y，无需改 |
| `CONFIG_MBEDTLS_HARDWARE_AES` / `_SHA` / `_MPI` | y | 保持 | 走硬件加速，否则加解密慢一个数量级 |

`CONFIG_STACK_SIZE` 和 `CONFIG_MAX_NOCOPY_CHUNKS` 都是别的组件的配置，本组件不改它们，只说明依赖关系。

## 每连接内存

按当前 sdkconfig（`IN_CONTENT_LEN=16384` / `OUT_CONTENT_LEN=4096` /`MYTLS_TX_BUFFER_SIZE=4096` / `MYTLS_SECRET_BUFFER_SIZE=4608`）：

| 项 | 字节 |
|---|---|
| `mbedtls_ssl_context` + 记录层结构 | ~300 |
| IN content buffer（mbedTLS 内部） | ~16.7 K |
| OUT content buffer（mbedTLS 内部） | ~4.4 K |
| 解密落地缓冲 `rx_plain_` | 2048 |
| `tx_ring_`（待发明文，只约束 copy 块） | 4096 |
| `tx_sec_ring_`（待发密文） | 4608 |
| **合计** | **~32 KB** |

4 并发 ≈ 128KB，6 并发 ≈ 192KB。ESP32-C3 内部 RAM 约 320KB，够，但要算进预算。

**接收侧没有环**：kPull 下密文留在 pbuf 链上，BIO 直接 `Read`，比原设计每连接省 4KB。
**发送侧必须有环**：mbedTLS 认为 `f_send` 返回即"已送达"，而 lwIP 的 nocopy 要求数据
活到 ACK，两边对"完成"的定义冲突，中间那层环就是调和点（见文件开头的发送路径说明）。

想省内存优先降 `CONFIG_MBEDTLS_SSL_IN_CONTENT_LEN`（16384 → 4096 每条省 12KB，
代价是超大请求头要分多轮读）和 `CONFIG_MYTLS_TX_BUFFER_SIZE`（配合 nocopy 可以
降到 1024；若某些调用点仍以 copy 方式传大块，则会更容易触发 `Append` 返回 false）。
`MYTLS_SECRET_BUFFER_SIZE` 不建议低于一条记录（约 4.2KB），否则每条记录都要
拆成多次提交。

`tx_ring_` 只约束 copy 块。nocopy 块只占一个块位（`CONFIG_MYTLS_MAX_TX_CHUNKS`，
默认 8），不占上面那 4096 字节，所以把大响应/大文件都切成 nocopy 之后，这一项
可以降到 1KB 甚至更低，环里剩下的只有响应头这类小块。


## 性能注意

1. **握手是每连接一次的大头**。ECDSA P-256 在 160MHz 上约 30~50ms，RSA 2048 约 150~250ms。用 `ab`/`wget` 这种**每请求新建连接**的客户端压 HTTPS，测出来的全是握手时间。
   
   > 这一条和串口日志拖慢后台线程是同一类问题：把一次性的昂贵操作
   > 摊到了每个请求的关键路径上。HTTPS 下必须用 keep-alive
   > （`ab -k` 或 curl 复用连接），否则测的不是服务端能力。
   
2. **握手在 `MyBackground` 线程执行**，会短暂占住这个单线程。并发握手多时，其他连接的 Recv/Sent 会被推迟。真要高并发 TLS，需要给 TLS 单独分配任务，而不是共用后台线程。
   
3. **AES-GCM 走硬件**，数据面开销很小（比握手低两个数量级），所以长连接下 TLS 的吞吐代价远小于延迟代价。

## 接口约定

- `TlsServer::Accept(conn, auto_release)` 会**接管** `AsyncConnection` 的`OnRxWake / OnDrain / OnError / OnRelease`，并把 `OnData` 清空（kPull 下它不再
  携带字节），上层不能再自己设置这些；需要数据请通过 `TlsConnection::OnData` 注册。
- `auto_release = true`（默认）：底层 `OnRelease` 触发时自动销毁 TLS 对象。`auto_release = false`：所有权交给上层，必须在连接回收时调 `Release()`。`AsyncWebServer` 走的是后一条路径。
- **销毁一律用 `Release()`，不要 `delete`**。`AsyncConnection::TryClose()` 会在`Close()` 的调用栈里同步触发回收，直接 `delete` 会析构正在被使用的对象。`Release()` 用进入深度计数，等最外层 TLS 调用退出后再析构。
- 所有方法都应在后台线程调用（与 `AsyncConnection` 的回调线程一致），内部用 `recursive_mutex` 串行化，允许在 `OnData` 里直接 `Append`。`Append(data, len, flags, cb, ctx)` 与 `AsyncConnection::Append` 同签名同语义：
  - `flags & TCP_WRITE_FLAG_COPY`：拷一份再返回，调用方可以立即复用缓冲；
  - 不带 COPY：**nocopy**，只登记指针，`data` 在被整块取走前不得改写或释放；
  - `cb` 可选，块被整块消费（或因关闭被丢弃）时回调，参数是实际消费的字节数。
    nocopy 且不需要通知时传 `nullptr`，生命周期完全由调用方负责；
  - `TCP_WRITE_FLAG_MORE` 在 TLS 下无意义（TLS 自己按记录切分，不会把
    两次 `Append` 拼进同一条记录）。
- `Append()` 返回 false 表示这条数据**一个字节都没写进去**（块位满 / 连接已关），调用方应整块重试。不会出现"写了一半又返回 false"的情况。
- `Flush()` 负责把队列里的明文加密、并把密文推给 lwip。TLS 下的 `Append`**不会自动** `Flush`（`AsyncConnection` 在 COPY 时会自动 Flush，两者行为不同），所以一次 `Append` 之后要跟一次 `Flush`；只有本连接已有密文在途（drain 事件一定会再来）时才能省掉。

## 与 AsyncWebServer 集成

`AsyncWebServer::enableTls(cert, key, rx_capacity, tx_capacity)` 一步切到 HTTPS：内部构造 `TlsServerConfig` 后调 `TlsServer::Begin()`，Accept 路径再逐连接`TlsServer::Accept(conn, auto_release=false)`（所有权归 webserver，连接回收时由它 `Release()`）。

> 注意两个历史包袱：
> - `rx_capacity` 形参已无意义（kPull 下没有接收环），保留只是为了不破坏调用点；
> - `tx_capacity` 的**默认值是 8192**，非 0 就会覆盖 `CONFIG_MYTLS_TX_BUFFER_SIZE`，
>   所以改 Kconfig 里那项在 webserver 场景下不生效。要让 Kconfig 说了算，
>   调用方需显式传 0（或把该形参默认值改成 0）。

