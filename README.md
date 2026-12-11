# my-tls

在 `my-asynctcp` 的裸 TCP 连接上叠加 TLS。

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

密文环之前还有一层**明文队列** `tx_ring_`（`ChunkedBuffer`）：`Append` 进来的明文先在这里排队，copy 块拷进环、nocopy 块只登记指针，再由 `FlushPendingPlain` 逐条交给 `mbedtls_ssl_write`。详见明文发送：copy 与 nocopy。

接收侧"kPull"模式：mbedTLS 必须按记录长度取数，而 `AsyncConnection`的推送回调给的是整条 pbuf 链。于是 `Accept` 需把连接切到 `kPull`：密文留在连接的接收缓存上，业务回调退化成门铃 `OnRxWake`，由 BIO 按需 `Read`。

## 源文件分工

| 文件 | 层 | 职责 |
|:-:|:-:|---|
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

依赖方向是单向的：`my_tls.h` ← `tls_impl.h` / `tls_RecordEngine.h` ← `tls_RecordEngine.cc`。`TlsRecordEngine` 与业务、回调和配额隔离；`TlsConnection` 与 mbedTLS 记录层隔离。

---

## 使用示例

>  组件只做一件事：**把一条已经建好的裸 TCP 连接升级成 TLS 连接，然后以`net::ITransport`（一条字节流）的形式交出去**。建链不归它管（那是`my-asynctcp` 的事），HTTP/WS 解析也不归它管（那是 `my-asyncwebserver` 的事）。所以用法永远是三段：

```
① 控制面 Begin（进程一次，解析证书 / 配额）
        ↓
② 把 conn 升级：服务端 Accept / 客户端 Attach（每条连接一次）
        ↓
③ 拿 TlsConnection* 自己注册回调，或经 ITransport* 交给上层
```

下面分别给出服务端和客户端的完整流程。工程里两份可直接对照的闭环示例是`main/http_client_demo.cc`（明文 + TLS 两种客户端）和`my-asyncwebserver` 的 `EnableTls()`（HTTPS 服务端）。

### 1. 准备证书

> ECDSA P-256 握手比 RSA 2048 快约 5 倍，推荐：

> ```bash
> openssl ecparam -name prime256v1 -genkey -noout -out key.pem
> # SAN 必须写：现代浏览器只认 SAN，不认 CN。IP 访问用 IP:，域名访问用 DNS:
> openssl req -new -x509 -key key.pem -out cert.pem -days 3650 \
>         -subj "/CN=192.168.4.1" \
>         -addext "subjectAltName=IP:192.168.4.1"
> ```
>
> 

> **两个必须注意的点**：
> 
> - 这张是自签证书，浏览器第一次访问会报"不安全的连接"。要么把 `cert.pem`作为信任根导入客户端，要么用客户端侧 `ca_pem` / IDF 证书包去校验对端（客户端校验的是**对端**的证书，和本端服务端证书无关）。
> - 证书的 SAN 必须和你给客户端配的 `hostname` 一致：用 IP 访问就把 IP 写进`subjectAltName=IP:...`，用域名访问就写 `DNS:...`。只写 CN 的话，客户端会以 `BADCERT_CN_MISMATCH` 拒绝（调试时可临时 `cfg.verify=false`，但别留在产品里）。
> 
> 组件内嵌了一张默认证书（签发给 `192.168.4.1`），`EnableTls()` 不传证书时用它，省掉上面这一步；但生产环境建议换成自己的密钥对。

### 2. 把证书嵌进固件

> ```text
> idf_component_register(
>     SRCS "main.cc"
>     INCLUDE_DIRS "."
>     EMBED_TXTFILES "certs/cert.pem" "certs/key.pem"
> )
> ```

> ```cpp
> extern const char cert_pem[] asm("_binary_cert_pem_start");
> extern const char key_pem[]  asm("_binary_key_pem_start");
> // IDF 的 EMBED_TXTFILES 符号以 basename 生成；跨组件同名文件会符号冲突，
> // 两个组件都嵌 404.html 时记得改成不同文件名。
> ```

### 3. 服务端：初始化 + 在 OnAccept 里升级

```cpp
#include "my_tls.h"

void TlsInit()
{
    TlsServerConfig cfg;
    cfg.cert_pem = cert_pem;        // 上文 EMBED 出来的符号
    cfg.key_pem  = key_pem;
    cfg.tx_capacity = 0;            // 0 = 沿用 CONFIG_MYTLS_TX_BUFFER_SIZE（KB/条）
    if (!TlsServer::GetInstance().Begin(cfg)) {
        ESP_LOGE("TLS", "begin failed: %s", TlsServer::GetInstance().LastError());
    }
}

// AsyncServer 的 OnAccept 回调（跑在 MyBackground 线程）
void OnAccept(void* arg, AsyncConnection* conn)
{
    // Accept 会接管 conn 的 OnRxWake / OnDrain / OnError / OnRelease，
    // 并把 OnData 清空（kPull 下它不再携带字节）。返回后不要再自己设这些。
    TlsConnection* tls = TlsServer::GetInstance().Accept(conn);
    if (!tls) { conn->Close(); return; }   // 连接数/握手槽位满，或内存不足

    tls->OnHandshake([](void* ctx, TlsConnection* t) {
        ESP_LOGI("TLS", "handshake done, peer port=%u", t->Tcp()->GetRemotePort());
    }, nullptr);

    tls->OnData([](void* ctx, void* data, size_t len) {
        // 这里拿到的是解密后的明文，可以直接喂给 HTTP 解析器
    }, nullptr);

    tls->OnTlsError([](void* ctx, int mbedtls_err) {
        ESP_LOGE("TLS", "tls error -0x%04X", -mbedtls_err);
    }, nullptr);

    tls->OnClose([](void* ctx) {
        // 对端关闭 / 出错；auto_release=true 时对象会在底层连接回收时自动释放
    }, nullptr);
}
```

>  `Accept(conn)` 的第二个参数 `auto_release` 默认 `true`（连接回收时自动`Release()`）。传 `false` 时所有权归调用方，**必须在连接回收时自己调一次`Release()`** —— `my-asyncwebserver` 走的就是这条路径。

### 4. 发送方向（TlsConnection 层）

```cpp
// 普通发送：拷一份进待发明文队列，返回后调用方可以立即复用自己的缓冲
tls->Append(plain_text, len, TCP_WRITE_FLAG_COPY);
tls->Flush();                   // 把明文加密、密文推到 lwip

// 大块 / 常驻数据：nocopy，只登记指针（不占字节容量，只占一个块位）
//   flags 不带 COPY 即 nocopy；cb 可选，块被整块取走后回调
tls->Append(big_buf, big_len, 0);
tls->Flush();

// 需要在"这块发完了"时回收资源，就挂 cb
tls->Append(buf, len, 0, [](void* ctx, size_t sent) {
    static_cast<MySrc*>(ctx)->OnConsumed(sent);
}, src);
tls->Flush();
```

> 直接调 `TlsConnection::Append` 时，上面的 `Flush()` 必须自己写。走 `net::ITransport` 时规则不同：**带 COPY 且不带 MORE 会自动 Flush**（和明文 `AsyncConnection` 一致），带 MORE 才需要显式 Flush。详见「接口约定」。

## TLS 客户端

客户端与服务端共用 `TlsConnection` / `TlsRecordEngine` / `net::ITransport` 适配器，差别只在装配时填的那份配置和握手方向：

| | 服务端 | 客户端 |
| --- | --- | --- |
| `ssl_config_defaults` 角色 | `MBEDTLS_SSL_IS_SERVER` | `MBEDTLS_SSL_IS_CLIENT` |
| 自己的证书 | 必填（`own_cert` / `own_key`） | 可选（mTLS 才填） |
| 校验对端 | `VERIFY_NONE`（不验客户端证书） | `VERIFY_REQUIRED` + CA（`ca_chain` 或 IDF 证书包） |
| 对端名字 | 不设 | `mbedtls_ssl_set_hostname`（SNI + 校验名） |

### 客户端和明文客户端的差异

先说结论：**差异只在"连接建立期"，交付之后完全一样**。两边的 `OnReady` 拿到的都是 `net::ITransport*`，`aw::HttpClient` / `WsClient` 一行都不用改。

| | 明文 `AsyncClient` | TLS 客户端 |
| --- | --- | --- |
| `OnReady` 的实参 | `net::ITransport*`（明文） | `net::ITransport*`（`IsTls()==true`） |
| `OnFail` 的 err | 建链错误 | 多了 `ERR_ABRT`（证书/alert）、`ERR_TIMEOUT`（握手超时）、`ERR_CLSD`（中途被关） |
| 额外装配 | 无 | ① `TlsClient::Begin(cfg)` ② 一个 `TlsClientStage` 实例 ③ `SetStage` |
| 生命周期负担 | 无 | stage 必须活得比 `AsyncClient` 久；**一条连接一个实例** |
| 配置粒度 | 每条连接各自 `Connect()` 不同 IP | `Begin()` 是**全局单例一次性**配置，`hostname` 所有连接共用 |

### 1. 配置控制面

```cpp
#include "my_tls.h"

TlsClientConfig cfg;                  // 默认 verify=true + 用 IDF 内置证书包当 CA
cfg.hostname = "example.com";         // SNI + "证书是不是发给这个名字"
// cfg.ca_pem = my_ca_pem;            // 私有 CA：填了就不走证书包
// cfg.cert_pem = my_cert; cfg.key_pem = my_key;   // mTLS 才需要
// cfg.verify = false;                // 仅调试：谁都能冒充对端
if (!TlsClient::GetInstance().Begin(cfg)) {
    ESP_LOGE("TLS", "client begin failed: %s", TlsClient::GetInstance().LastError());
}
```

`Begin()` 会在这些情况下**当场失败**（不拖到握手）：`verify=true` 却既没给`ca_pem` 又关掉了证书包、`hostname` ≥ 128 字节、`tx_capacity` 非 0 且< 512 字节、证书/私钥解析不过。

**多域名限制（重要）**：`TlsClient` 是单例，`Begin()` 内部有`if (impl_->ready) return true;` —— 第二次调用会**静默忽略新配置**，而`hostname` 存在 `impl_->hostname` 里被所有连接共用。所以当前设计下，一个进程内的 TLS 客户端**只能校验同一个 SNI / 证书名**：

- 连同一个域名的多个 IP（如 CDN 多节点）没问题；连 `example.com` 和 `another.com` 两个不同站点做不到 —— 需要把 `hostname`下沉到每次 `Attach`/stage 这一层（属于行为变更，当前未实现）。

另外要联网对时：ESP32 冷启动停在 1970 年，公网证书会被判"尚未生效"。`Begin()` 只打一条警告，实际对时要在 WiFi 拿到 IP 后由应用层做（`esp_netif_sntp`，全局只能 init 一次）。

### 2.  `AsyncClient`（推荐用法）

`TlsClientStage` 就是 `AsyncClient::SetStage` 的实现：TCP 建链只算"开始"，握手完成才调 `ready`，失败/超时/被关则调 `failed`。上层拿到的 `ITransport`永远已经能收发明文。

```cpp
static AsyncClient    client;             // 静态：后台线程长期引用
static TlsClientStage stage;              // 与 client 同寿命，一次服务一条连接
static aw::HttpClient* http = nullptr;    // 必须堆分配并活得比回调久

client.SetStage(&TlsClientStage::Run, &stage);
stage.SetHandshakeTimeout(10);            // 秒，默认 15；0 = 不超时（不建议）

client.OnReady([](void* arg, net::ITransport* t) {
    // t 是 TLS 上的字节流：IsTls() == true，用法与明文完全一致
    t->ClosedCallback([](void* ctx) { delete (net::ITransport*)ctx; }, t);

    // ⚠️ 不要写 `aw::HttpClient http(t, false);` —— 那是栈对象，回调一返回
    //    就析构并 Close 连接，请求根本发不出去。必须 new 出来自己管生命周期。
    http = new aw::HttpClient(t, /*owns_transport=*/true);
    http->SetRxTimeout(10);               // ITransport 默认 0 = 永不超时
    http->Get("example.com", "/", [](bool ok, const aw::HttpClient::Response& r) {
        if (ok) ESP_LOGI("TLS", "status=%d body=%u", r.status, r.body.size());
    });
}, nullptr);

client.OnFail([](void* arg, err_t err) {
    // ERR_ABRT=握手被拒（证书/alert） / ERR_TIMEOUT=握手超时 / ERR_CLSD=中途被关
    ESP_LOGW("TLS", "connect failed %d: %s", (int)err,
             TlsClient::GetInstance().LastError());
}, nullptr);

client.Connect("93.184.216.34", 443);     // 域名先自己解析（本组件不做 DNS）
```

**生命周期与线程约束（踩坑高发区）**：

- `TlsClientStage` 实例：**一条连接一个**，必须活得比 `AsyncClient` 久。上一轮没归还时 `Run()` 会拒绝新连接并报 `ERR_USE`（看 `IsBusy()`）。
- `OnReady` / `OnFail` 跑在 `MyBackground` 线程，与 `AsyncServer::OnAccept
  同一条。回调里可以发数据、发下一条请求，但**不能调 `client.End()` 或`delete` 正在等待 `End()` 的对象** —— `End()` 的等待要靠这条线程推进，自己等自己会死锁。收尾放到普通的业务任务里。
- `aw::HttpClient` 必须堆分配；收尾顺序是**先 `delete http`（它负责`delete transport`），再 `client.End()`**。反过来先 `End()` 的话，底层连接回收后适配器摘回调会串台。完整示例见 `main/http_client_demo.cc`的 `OnReady()` 与 `RunOnce()`。

`Run()` 内部做的四件事：

1. `TlsClient::Attach(conn, auto_release=false)`：占握手槽位、建记录层、把连接切成 `kPull`；
2. 挂 `OnHandshake` / `OnTlsError`，以及 **`conn->OnRelease`** —— 后者是"握手期连接被回收"的唯一可靠信号（End / Disconnect / RST / 对端 FIN 全走它）；
3. 在 `tcp_poll` 上打握手截止时间（默认 15s，`SetHandshakeTimeout` 可改），超时就关连接并报 `ERR_TIMEOUT`；不另起定时器；
4. 握手完成 → `net::WrapTls` → `sink.ready()`。交给 transport 之后，`TlsConnection` 的引用所有权也跟着走（`TlsTransport` 析构时 `Release`）。

> `auto_release=false` 是刻意的：自动回收把 `Release` 挂在 TCP 的 `OnRelease` 上，而那个槽只有一个位置；这里必须自己接住这个事件，否则握手中途被 `End()`掉就没人知道，stage 里的指针也会变成野的。

### 3. 不用 `AsyncClient` 时

`Attach` 也能直接用 —— 适合自己已经有裸连接的地方（比如从别处 accept 或 connect之后自己管事件）：

```cpp
TlsConnection* tls = TlsClient::GetInstance().Attach(conn);   // auto_release=true
if (!tls) { conn->Close(); return; }                          // 槽位/内存不够
tls->OnHandshake(...); tls->OnData(...);
// 之后和上面的"发送方向"完全一样；结束走 tls->Release()（auto_release=true 时不用自己调）
```

此时 `Attach()` 返回即"握手已发起"，但推进靠底层 TCP 事件（`OnRxWake` /`OnDrain`），所以必须保证连接处于正常扫描状态。握手结果通过`OnHandshake` / `OnTlsError` 回调告知。

## 明文发送：copy 与 nocopy

`Append` 的 `flags` 决定明文进队列时是拷贝还是只登记指针，语义与 `AsyncConnection::Append` / `tcp_write` 一致：**不带 `TCP_WRITE_FLAG_COPY` 就是 nocopy**。`cb` 只是可选的"发完了叫我一声"，不是所有权的前提条件。

| 情形 | 入队行为 | `Append` 返回后能否复用缓冲 |
|:-:|:-:|:-:|
| 带 `TCP_WRITE_FLAG_COPY` | 拷进 `tx_ring_` 的环区 | 能 |
| 不带 COPY | 只登记指针，不占环字节（只占一个块位） | 不能，须等 `cb`；不传 `cb` 则自己保证活到发完 |

三条入队路径都按这个规则分流：握手未完成 / 正在 `ssl_read` / 队列非空 / 挂了 `cb` → 进队列；直写成功 → 只有没吃下的残余段入队；`WANT_WRITE` → 整段入队。
另有一条不吃队列的快路径：队列空且没挂 `cb` 时，明文直接交给 `mbedtls_ssl_write`
拷进 `out_buf`，返回即"已被取走"，nocopy 的缓冲也立刻可以复用。**有一次拷贝永远消不掉**：`mbedtls_ssl_write` 是 copy-in 契约，明文必须先拷进
`ssl_.out_buf`（`OUT_CONTENT_LEN`）才能加密。nocopy 省掉的是"进队列"那一次，不是这一次。所以大文件的真实效果是：

```
一次 Append(64KB, flags=0)
  → 第一条记录 4096B 拷进 out_buf（不可避免）
  → 剩 60KB 只登记指针，FlushPendingPlain 每 4096 取一段加密
```

块位上限由 `CONFIG_MYTLS_MAX_TX_CHUNKS`（默认 8）决定。nocopy 不占字节容量但占块位，满了 `Append` 返回 false，调用方按"稍后重试"处理。

**注意** `AsyncWebServerRequest::append` 的 `flags` **默认值是 0**，即 nocopy。上层若把栈上/成员复用的临时缓冲直接传进来，必须显式加 `TCP_WRITE_FLAG_COPY`，否则队列里留的是悬空指针。

## 必须调整的 sdkconfig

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

按当前 sdkconfig（`IN_CONTENT_LEN=16384` / `OUT_CONTENT_LEN=4096` / `MYTLS_TX_BUFFER_SIZE=2`（即 2048 字节）/ `MYTLS_SECRET_BUFFER_SIZE=4608`）：

| 项 | 字节 |
|---|:-:|
| `mbedtls_ssl_context` + 记录层结构 | ~300 |
| IN content buffer（mbedTLS 内部） | ~16.7 K |
| OUT content buffer（mbedTLS 内部） | ~4.4 K |
| 解密落地缓冲 `rx_plain_` | 2048 |
| `tx_ring_`（待发明文，只约束 copy 块） | 2048 |
| `tx_sec_ring_`（待发密文） | 4608 |
| **合计** | **~30 KB** |

4 并发 ≈ 120KB，6 并发 ≈ 180KB。ESP32-C3 内部 RAM 约 320KB，够，但要算进预算。

**接收侧没有环**：kPull 下密文留在 pbuf 链上，BIO 直接 `Read`，比原设计每连接省 4KB。**发送侧必须有环**：mbedTLS 认为 `f_send` 返回即"已送达"，而 lwIP 的 nocopy 要求数据活到 ACK，两边对"完成"的定义冲突，中间那层环就是调和点（见文件开头的发送路径说明）。

想省内存优先降 `CONFIG_MBEDTLS_SSL_IN_CONTENT_LEN`（16384 → 4096 每条省 12KB，代价是超大请求头要分多轮读）和 `CONFIG_MYTLS_TX_BUFFER_SIZE`（当前默认 2KB；配合 nocopy 可降到 1KB，但 webserver 的 1024B copy 片就只剩一片余量，再低会更容易触发 `Append` 返回 false）。`MYTLS_SECRET_BUFFER_SIZE` 不建议低于一条记录（约 4.2KB），否则每条记录都要拆成多次提交。

`tx_ring_` 只约束 copy 块。nocopy 块只占一个块位（`CONFIG_MYTLS_MAX_TX_CHUNKS`，默认 8），不占上面那 2048 字节，所以把大响应/大文件都切成 nocopy 之后，这一项可以降到 1KB 甚至更低，环里剩下的只有响应头这类小块。


## 性能注意

1. **握手是每连接一次的大头**。ECDSA P-256 在 160MHz 上约 30~50ms，RSA 2048 约 150~250ms。用 `ab`/`wget` 这种**每请求新建连接**的客户端压 HTTPS，测出来的全是握手时间。
   
   > 这一条和串口日志拖慢后台线程是同一类问题：把一次性的昂贵操作摊到了每个请求的关键路径上。HTTPS 下必须用 keep-alive（`ab -k` 或 curl 复用连接），否则测的不是服务端能力。
   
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
  - `cb` 可选，块被整块消费（或因关闭被丢弃）时回调，参数是实际消费的字节数。nocopy 且不需要通知时传 `nullptr`，生命周期完全由调用方负责；
  - `TCP_WRITE_FLAG_MORE` 不会让 TLS 把两次 `Append` 拼进同一条记录（TLS自己按记录切分）；但经 `net::ITransport` / `TlsTransport` 调用时，它仍决定是否自动 Flush：带 COPY 且不带 MORE 会当场 Flush，带 MORE 必须自己 Flush。
- `Append()` 返回 false 表示这块数据**没有被完整受理**。走缓冲队列时是全有或全无（一个字节都不入队）；但直写路径下 `mbedtls_ssl_write` 可能先消费一部分，残余入队失败时才会返回 false——此时连接已按 fatal 关闭，不要在这条连接上重试，否则前一段明文会重复。
- `Flush()` 负责把队列里的明文加密、并把密文推给 lwip。通过`net::ITransport` 调用时，COPY 且不带 MORE 的 `Append` 会自动 Flush（与明文 `AsyncConnection` 的行为一致）；带 MORE 的调用要自己 Flush。
