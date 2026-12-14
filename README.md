# my-tls

在 `my-asynctcp` 的裸 TCP 连接上叠加 TLS（mbedTLS 4.x，IDF 6.1 自带，走 PSA），服务端与客户端共用同一套记录层、同一个 `net::ITransport` 适配器。

组件**不做建链**，只做一件事：把一条**已建链**的 TCP 升级成 TLS，然后把一条字节流交出去。

```text
AsyncServer / AsyncClient
      │  OnAccept(conn) / Connect() 建链完成
      ▼
TlsServer::Accept(conn, auto_release)      TlsClient::Attach(conn, auto_release, host)
      │  ① 占「连接总数」与「握手并发」两道路闸门（非阻塞，满了直接返回 nullptr）
      │  ② 建记录层：ssl context + BIO + 明文队列 + 密文环
      │  ③ 挂 OnRxWake / OnDrain / OnError（auto_release=true 时再挂 OnRelease）
      │  ④ OnData 清空 → SetRxMode(kPull)
      ▼
mbedTLS 4.x
      │ f_send → tx_sec_ring_ → conn->Append(nocopy) + Flush     （密文，见下）
      │ f_recv ← conn->Read（按记录长度直接从 pbuf 链拉，接收侧无环）
      ▼
TlsConnection::OnData(明文)          ← 直连用法（附录）
net::WrapTls(tls, conn) → ITransport ← 推荐用法：上层只看见字节流
```

**发送侧为什么必须有一个密文环**：mbedTLS 认为 `f_send` 返回即"已送出"，而 lwIP 的 nocopy 要求 dataptr 背后的内存在对端 ACK 之前不得改变。两边对"完成"的定义冲突，这层环就是调和点——`BioSend` 把密文拷进环再返回（所有权转移），环头部在"本连接在发送池里已无未确认 chunk"的 drain 事件上回收。

**环之前还有一层明文队列** `tx_ring_`（`ChunkedBuffer`）：`Append` 进来的明文先在这里排队，copy 块拷进环、nocopy 块只登记指针，再由 `FlushPendingPlain` 逐条交给 `mbedtls_ssl_write`。

**接收侧是 `kPull`**：mbedTLS 自己决定"这时要几个字节"，所以 `Accept` / `Attach` 必须把连接切成 `kPull`——密文留在连接的 pbuf 链上，业务回调退化成门铃 `OnRxWake`，由 BIO 按需 `Read`。

## 源文件

| 文件 | 层 | 职责 |
|:-:|:-:|---|
| `include/my_tls.h` | 契约层 | `TlsServer` / `TlsClient` / `TlsClientStage` / `AsyncTlsClient` / `TlsConnection` 的公开 API 与约定，不含 mbedTLS 头 |
| `src/my_tls.cc` | 控制面 + 句柄 | 证书/配额/两道闸门、两端的 `Begin`、共用的 `TlsConnection::Create`、引用计数与销毁、业务回调派发、lwIP 事件翻译 |
| `src/tls_impl.h` | 控制面 | `TlsCore`（两端共用的骨架）+ `TlsServer::Impl` / `TlsClient::Impl` |
| `src/tls_RecordEngine.h` | 记录层 | 声明：`Events` 出口、内存模型、唯一一把 `recursive_mutex` |
| `src/tls_RecordEngine.cc` | 记录层 | 数据面：BIO（含密文环提交/回收）、`Pump` 状态机、`Append` / `FlushPendingPlain`、`Shutdown` |
| `src/TlsTransport.h` / `.cc` | 适配器 | `TlsConnection` → `net::ITransport`，两端共用 |
| `src/TlsClientStage.cc` | 适配器 | TLS 客户端握手 → `AsyncClient::SetStage` 的第二阶段（交付时机、超时、回收） |
| `src/AsyncTlsClient.cc` | 门面 | 一条 TLS 连接 = `TlsClientStage` + `AsyncClient` 的装配 |
| `src/tls_common.h` | 公共符号 | `last_error_info` / `SetLastError`、`AlertName`、`kErrAbort`、`kMinTxCapacity` |
| `src/tls_alert.h` / `.cc` | 排错探针 | 读对端 fatal alert 类型。单独成 TU 是为了把 `MBEDTLS_ALLOW_PRIVATE_ACCESS` 关在一处，避免同一个 mbedtls 头在不同宏状态下展开成两份类定义 |
| `src/tls_buffer.h` | 工具 | `ByteRing`（`tx_sec_ring_`，密文，必须 copy）；`ChunkedBuffer`（`tx_ring_`，明文，copy/nocopy 块混排） |

依赖方向单向：`my_tls.h` ← `tls_impl.h` / `tls_RecordEngine.h` ← `tls_RecordEngine.cc`。`TlsConnection` 与 mbedTLS 记录层隔离，`TlsRecordEngine` 与业务、回调和配额隔离。

---

## 使用示例

组件只做"升级"，所以任何一端都是固定三段：

```text
1. 控制面 Begin      进程一次     解析证书 / 建 ssl 模板 / 握手闸门
        ↓
2. 升级连接          每条连接一次   服务端 Accept / 客户端 Attach（AsyncTlsClient 代劳）
        ↓
3. 交出字节流        每条连接一次   经 net::ITransport 交给上层
```

第 3 段唯一推荐入口是 **`net::ITransport`**。最小闭环：客户端看 `main/tls_client_demo.cc`；服务端看 `my-asyncwebserver` 的 `EnableTls()`；多域名看本文「多域名」一节。

### 服务端示例

#### 1. 准备证书（一次性）

```bash
# ECDSA P-256；换成 RSA 2048 也可以
openssl ecparam -name prime256v1 -genkey -noout -out key.pem
openssl req -new -x509 -key key.pem -out cert.pem -days 3650 \
        -subj "/CN=192.168.4.1" \
        -addext "subjectAltName=IP:192.168.4.1"
```

- 这是**自签证书**，浏览器首次访问会报"不安全"，需要把 `cert.pem` 导入客户端的信任根。
- **SAN 必须和客户端用的 `hostname` 一致**：用 IP 访问写 `IP:...`，用域名访问写 `DNS:...`。只有 CN 没有 SAN 时，客户端会以 `BADCERT_CN_MISMATCH` 拒绝。
- 组件内嵌了一张默认证书（签发给 `192.168.4.1`）。`HttpServer::EnableTls()` 不传 `cert_pem` / `key_pem` 时用它，可省掉这一步；**量产必须换成自己的密钥对**。

嵌进固件：

```cmake
idf_component_register(
    SRCS "main.cc"
    INCLUDE_DIRS "."
    EMBED_TXTFILES "certs/cert.pem" "certs/key.pem"
)
```

```cpp
extern const char cert_pem[] asm("_binary_cert_pem_start");
extern const char key_pem[]  asm("_binary_key_pem_start");
// 符号名取 basename：不同组件嵌同名文件会撞符号（都嵌 404.html 时要改名）
```

#### 2. 第一段：`TlsServer::Begin`（进程一次）

```cpp
void TlsInit()
{
    TlsServerConfig cfg;
    cfg.cert_pem    = cert_pem;
    cfg.key_pem     = key_pem;
    cfg.tx_capacity = 0;      // 0 = 沿用 CONFIG_MYTLS_TX_BUFFER_SIZE（单位 KB）
    if (!TlsServer::GetInstance().Begin(cfg)) {
        ESP_LOGE("TLS", "begin failed: %s", TlsServer::GetInstance().LastError());
    }
}
```

解析证书、初始化 PSA、创建握手信号量。C3 上解析一次要几十毫秒，**不要放进 `OnAccept`**。

#### 3. 第二段：`Accept` + `WrapTls`（每条连接一次）

```cpp
// AsyncServer 的 OnAccept，跑在 MyBackground 线程
void OnAccept(void* arg, AsyncConnection* conn)
{
    auto& tls = TlsServer::GetInstance();

    // auto_release=false：把"谁 Release"留在下面的 TlsTransport 手里
    TlsConnection* t = tls.Accept(conn, /*auto_release=*/false);
    if (!t) { conn->Close(); return; }        // 连接数/握手槽位满，或内存不足

    conn->SetRxTimeout(3);                    // 握手期短超时，防半开连接占着槽位

    net::ITransport* transport = net::WrapTls(t, conn);
    if (!transport) { t->Release(); conn->Close(); return; }   // 只有 new 失败

    // 从这里开始和明文连接完全一样
    transport->SetRxTimeout(5);               // 交付后换成空闲超时（覆盖上面那个 3）
    transport->DataCallback([](void* ctx, const uint8_t* d, size_t n) {
        static_cast<Parser*>(ctx)->Feed(d, n);       // 明文，可直接喂解析器
    }, &parser);
    transport->ClosedCallback([](void* ctx) {
        delete static_cast<net::ITransport*>(ctx);   // 谁 new 谁 delete
    }, transport);
}
```

`Accept()` 返回即"握手已发起"，此时还没握完——但 `transport->Append()` 返回 true 是安全的：`TlsRecordEngine::Append` 在握手完成前会把明文排进 `tx_ring_`，握手成功那一刻由 `FlushPendingPlain()` 排空。**所以不需要等握手完成再交付。**

`Accept` 返回后，这几件事已经由组件接管，**不要再自己设置**：`OnRxWake` / `OnDrain` / `OnError` 被换成内部钩子，`OnData` 被清空（`kPull` 下它不再携带字节）。

`auto_release` 只决定一件事——**框架要不要替你挂 `OnRelease`**：

| 传入 | `conn->OnRelease` | 你要做什么 |
|---|---|---|
| `true`（默认） | 挂 `TlsCallbacks::OnRelease`，连接回收时自动 `Release()` | 不要再用 `WrapTls`：适配器会覆盖这个槽位，自动回收随之静默失效 |
| `false` | 清空，槽位让给调用方 | **必须**保证最终有人 `Release()`；交给 `WrapTls` 时由 `TlsTransport` 析构调用 |

只要打算把句柄交给 `net::WrapTls`，就传 `false`。传 `true` 不会崩（`Release()` 幂等），但那个标志会静默失效——留一个永远只有一种取值的开关比没有更误导。

#### 4. 第三段：交出字节流并收发

发送方向就是 `transport->Append(...)`：

```cpp
transport->Append(resp, len, net::kWriteCopy);   // copy 且不带 more → 自动 Flush
```

规则和明文 `AsyncConnection` 一模一样，`aw::HttpResponse` / `HttpClient` / `WsClient` 一行都不用改：

| flags | 自动 `Flush` | 用途 |
|---|:-:|---|
| `kWriteCopy` | 是 | 普通响应体：拷一份进队列，返回后调用方可以立即复用缓冲 |
| `kWriteCopy \| kWriteMore` | 否 | 分片（多段 body、WebSocket 帧），攒够一批后统一推 |
| `0`（nocopy） | 否 | 静态常驻资源（字符串常量、flash 里的数据） |
| `kWriteMore` | 否 | nocopy 分片 |

带 `kWriteMore` 的一律要自己调 `transport->Flush()`。取值与 lwIP 的 `TCP_WRITE_FLAG_*` 一致，原因与取舍见「明文发送：copy VS nocopy」。

#### 附录：直接使用 `TlsConnection`

只有两种情况值得绕过 `ITransport`：

- 要在 `OnHandshake` 里做额外校验（例如查客户端证书 CN 做 ACL）；
- 要拿 mbedTLS 原始错误码排错——`TlsTransport` **不挂** `OnTlsError` / `OnHandshake`，握手失败在业务侧只表现为一个 `ClosedCallback`，分不清"证书不对"和"对端关了"。

```cpp
TlsConnection* t = TlsServer::GetInstance().Accept(conn);   // auto_release=true
if (!t) { conn->Close(); return; }

t->OnHandshake([](void* ctx, TlsConnection* t) {
    ESP_LOGI("TLS", "handshake done, peer port=%u", t->Tcp()->GetRemotePort());
}, nullptr);
t->OnData([](void* ctx, void* data, size_t len) { /* 明文 */ }, nullptr);
t->OnTlsError([](void* ctx, int e) { ESP_LOGE("TLS", "tls error -0x%04X", -e); }, nullptr);
t->OnClose([](void* ctx) { /* 对端关闭 / 出错 */ }, nullptr);

t->Append(buf, len, TCP_WRITE_FLAG_COPY);   // ⚠️ 这里不会自动 Flush
t->Flush();
```

直连时 `Flush()` 必须自己写——"copy 即自动推"那条契约在 `TlsTransport::Append` 里，不在 `TlsConnection` 上。这是两条路径最容易踩的差异。

---

### 客户端示例

​	客户端和服务端共用 `TlsConnection` / `TlsRecordEngine` / `TlsTransport`，差别只在装配时填的那份配置和握手方向。客户端**不需要**准备证书——默认拿 IDF 内置根证书包当 CA，只有连自签服务端时才需要自己给 `ca_pem`：

| 类别 | 服务端 | 客户端 |
|:-:|:-:|:-:|
| `ssl_config_defaults` 角色 | `MBEDTLS_SSL_IS_SERVER` | `MBEDTLS_SSL_IS_CLIENT` |
| 自己的证书 | 必填（`own_cert` / `own_key`） | 可选（mTLS 才填） |
| 校验对端 | `VERIFY_NONE`（本组件写死，不验客户端证书） | `VERIFY_REQUIRED` + CA（`ca_chain` 或 IDF 证书包） |
| 对端名字 | 不设 | 每条连接各自的 hostname（SNI + 校验证书名） |

- 客户端与明文客户端的差异

  ​	交付之后完全一样：两边 `OnReady` 拿到的都是 `net::ITransport*`，`aw::HttpClient` / `WsClient` 一行都不用改。差异只在**连接建立期**：

  | | 明文 `AsyncClient` | `AsyncTlsClient` |
  |---|:-:|:-:|
  | `OnReady` 实参 | `ITransport*`，`IsTls()==false` | `ITransport*`，`IsTls()==true` |
  | `OnReady` 时机 | TCP 建链完成即回调 | **建链 + 握手都成功**才回调 |
  | `OnFail` 的 err | 建链错误 | 多了 `ERR_ABRT`（证书/alert）、`ERR_TIMEOUT`（握手超时）、`ERR_CLSD`（中途被关） |
  | 额外装配 | 无 | `TlsClient::Begin()` 一次 + 一个 `AsyncTlsClient` 对象 |
  | 域名 | 不需要 | 构造参数，**一个对象一个域名** |

#### 1. 第一段：`TlsClient::Begin`（进程一次）

> ```cpp
> #include "my_tls.h"
> 
> TlsClientConfig cfg;                  // 默认 verify=true + 用 IDF 内置证书包当 CA
> cfg.hostname = nullptr;               // 不设默认名：名字跟着每条连接走（多域名的写法）
> // cfg.ca_pem = my_ca_pem;            // 私有 CA：填了就不走证书包
> // cfg.cert_pem = my_cert; cfg.key_pem = my_key;   // mTLS 才需要
> // cfg.verify = false;                // 仅调试：谁都能冒充对端
> if (!TlsClient::GetInstance().Begin(cfg)) {
>     ESP_LOGE("TLS", "client begin failed: %s", TlsClient::GetInstance().LastError());
> }
> ```

- `Begin()` 会在这些情况下**当场失败**（不拖到握手）：

  - `verify=true`，却既没给 `ca_pem` 又关掉了证书包；

  - `hostname` ≥ 128 字节（`kTlsHostMax`）；

  - `tx_capacity` 非 0 且小于 512 字节；

  - `ca_pem` / 证书 / 私钥解析不过；

  - PSA 初始化失败。

#### 2. 第二、三段：`AsyncTlsClient`（推荐）

​	一个对象就是一条 TLS 连接，写法和 `AsyncClient` 完全一样，只多一个域名：

> ```cpp
> static AsyncTlsClient client("example.com", /*handshake_timeout_s=*/10);
> static aw::HttpClient* http = nullptr;    // 必须堆分配，且活得比回调久
> 
> client.OnReady([](void* arg, net::ITransport* t) {
>     // t 是 TLS 上的字节流：IsTls()==true，用法与明文完全一致
>     t->ClosedCallback([](void* ctx) { delete (net::ITransport*)ctx; }, t);
> 
>     // ⚠️ 不要写 `aw::HttpClient http(t, false);` —— 栈对象在回调返回时就析构并
>     //    Close 连接，请求根本发不出去。必须 new 出来自己管生命周期。
>     http = new aw::HttpClient(t, /*owns_transport=*/true);
>     http->Get("example.com", "/", [](bool ok, const aw::HttpClient::Response& r) {
>         if (ok) ESP_LOGI("TLS", "status=%d body=%u", r.status, r.body.size());
>     });
> }, nullptr);
> 
> client.OnFail([](void* arg, err_t err) {
>     // ERR_ABRT=握手被拒（证书/alert） / ERR_TIMEOUT=握手超时 / ERR_CLSD=中途被关
>     ESP_LOGW("TLS", "connect failed %d: %s", (int)err,
>              TlsClient::GetInstance().LastError());
> }, nullptr);
> 
> client.Connect("93.184.216.34", 443);     // 只收 IP 字面量，域名要自己解析
> ```

​	`OnReady` 比明文晚到，因为它等于"TCP 建链 + TLS 握手**都**成功"。握手期的失败全部走 `OnFail`，不会先给一条假的 Ready —— 这正是 `TlsClientStage` 存在的理由。

​	**内部有什么**：`TlsClientStage handshake_; AsyncClient client_;` 两个成员。

#### 3. 第二、三段：不用 `AsyncClient` 时

​	手里已经有裸连接（自己 accept、或从别处拿到），只想升级：

> ```cpp
> // 用 Begin 的默认 hostname：
> TlsConnection* tls = TlsClient::GetInstance().Attach(conn);   // auto_release=true
> if (!tls) { conn->Close(); return; }                          // 槽位/内存/名字不合法
> 
> // 给这条连接指定域名（多域名的底层用法）：
> TlsConnection* tls2 = TlsClient::GetInstance().Attach(conn2, /*auto_release=*/true,
>                                                      "another.example.org");
> ```

​	返回即"握手已发起"，推进靠底层 TCP 事件（`OnRxWake` / `OnDrain`），握手结果通过 `OnHandshake` / `OnTlsError` 告知，写法见服务端附录。

---

## 多域名

​	`mbedtls_ssl_set_hostname` 是 **ssl context 级**的，不是 `ssl_config` 级。`Begin()` 只准备共享的东西——CA 链、`ssl_config` 模板、握手闸门、连接数上限；hostname 落在**每条连接自己的 `ssl` 上下文**里。SNI 和"证书是不是发给这个名字"读的都是它，所以 `a.example.com` 与 `b.example.org` 可以**并发握手、并发收发**，互不干扰。

### 完整用法

一个域名一个 `AsyncTlsClient` 对象，`Begin` 只做一次且不设默认名：

```cpp
// ---------- 进程一次 ----------
void TlsInit()
{
    TlsClientConfig cfg;              // verify=true + IDF 内置证书包
    cfg.hostname = nullptr;           // 不设默认名：每条连接自带
    if (!TlsClient::GetInstance().Begin(cfg)) {
        ESP_LOGE("TLS", "begin failed: %s", TlsClient::GetInstance().LastError());
    }
}

// ---------- 域名 → 点分十进制（阻塞，放独立任务，别在 MyBackground 上调）----------
// 需要 #include "lwip/sockets.h" 与 "lwip/inet.h"
static bool ResolveTo(const char* host, char* out, size_t cap)
{
    struct addrinfo hints{}, *res = nullptr;
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, nullptr, &hints, &res) != 0 || !res) {
        if (res) freeaddrinfo(res);
        return false;
    }
    const auto* sa = reinterpret_cast<const struct sockaddr_in*>(res->ai_addr);
    snprintf(out, cap, "%s", inet_ntoa(sa->sin_addr));
    freeaddrinfo(res);
    return true;
}

// ---------- 每条连接一个对象（静态或堆上，不能放栈）----------
static AsyncTlsClient s_api("api.example.com");
static AsyncTlsClient s_cdn("cdn.example.net", /*handshake_timeout_s=*/10);

// 用 ctx 区分是哪一个：两个对象可以共用一个回调
void OnReady(void* ctx, net::ITransport* t) { /* ctx = &s_api 或 &s_cdn */ }
void OnFail (void* ctx, err_t err)          { /* 同上 */ }

void StartBoth()
{
    s_api.OnReady(&OnReady, &s_api);   s_api.OnFail(&OnFail, &s_api);
    s_cdn.OnReady(&OnReady, &s_cdn);   s_cdn.OnFail(&OnFail, &s_cdn);

    char ip[16];

    if (!ResolveTo("api.example.com", ip, sizeof(ip))) return;
    s_api.Connect(ip, 443);

    if (!ResolveTo("cdn.example.net", ip, sizeof(ip))) return;
    s_cdn.Connect(ip, 443);            // 两条连接同时握手、同时收发
}
```

`getaddrinfo` 是阻塞调用，要放在独立的低优先级任务里（`main/http_client_demo.cc` 里那段就是），解完再把地址投回后台线程发起连接。

要点：

- **一个 `AsyncTlsClient` 只服务一条连接**。要并发 N 个域名就建 N 个对象（每个只占几百字节）；两个对象共享 `Begin` 的 CA 与模板。
- **同一个对象不能换域名**。域名是构造参数，之后不可改。
- **没有"默认名"也能跑**：`config.require_hostname` 默认 `true`，此时每条连接都必须有名。缺了不是 `Connect()` 立刻失败，而是 TCP 连上之后在 `TlsClient::Attach` 被拒，表现为 `OnFail(ERR_MEM)` + `LastError()` 里那句"verify=on 需要 hostname"——比握手时报一个难懂的套件错误好查得多。
- 对象必须放静态存储或堆上：`MyBackground` 线程会长期引用它。

### `hostname` 的四种取值

| 传入 | 含义 |
|---|---|
| `AsyncTlsClient(nullptr)` / `Attach(conn, ar)` / `SetHostname(nullptr)` | 用 `Begin()` 的默认 hostname；没有默认名则等价于"缺名字"，会被拒 |
| `AsyncTlsClient("host")` / `Attach(conn, ar, "host")` / `SetHostname("host")` | 这条连接自己的 SNI + 校验名 |
| `AsyncTlsClient("")` / `Attach(conn, ar, "")` / `SetHostname("")` | 这条连接**显式不带名字**：不发 SNI、不校验名字。只有 `verify=false` 或 `require_hostname=false` 时才允许，否则直接失败 |
| 长度 ≥ `kTlsHostMax`（128） | 直接拒绝，**不截断**（截断后校验的是另一个名字，属最难查的一类故障） |

`verify=true` 且 `require_hostname=true` 时，缺名字必须被挡在握手之前：mbedTLS 4.x 客户端在 `VERIFY_REQUIRED` 下，若**从未**调用过 `mbedtls_ssl_set_hostname`，握手会直接报 `CERTIFICATE_VERIFICATION_WITHOUT_HOSTNAME`。本组件在 `Attach` 就拒掉并给出明确原因；`""` 则会真的传一次 `set_hostname(ssl, NULL)`，只清名字、不改信任链。

### 共享与不共享

| 资源 | 粒度 |
|---|---|
| CA 链、`ssl_config` 模板、握手闸门、连接总数上限 | **全进程共享**（`Begin` 一份） |
| hostname（SNI + 校验名） | **每条连接独立**（ssl context 级） |
| mTLS 客户端证书（`cert_pem` / `key_pem`） | 全进程共享 |
| `tx_ring_` / `tx_sec_ring_` / 解密缓冲 / 记录层状态 | 每条连接独立 |

**多个私有 CA**：几个域名由不同私有 CA 签发时，用 `TlsClient::AddCa(pem)` 往共享链追加（一个 PEM 里拼多张也可以）。必须在 `Begin()` 之后、第一条 `Attach()` 之前调用——CA 链是所有连接共享的，有连接在跑时改就是和正在遍历链的 mbedTLS 打架：

```cpp
TlsClientConfig cfg;
cfg.ca_pem = root_a_pem;
cfg.use_crt_bundle = false;
TlsClient::GetInstance().Begin(cfg);
TlsClient::GetInstance().AddCa(root_b_pem);   // 追加第二张
```

用 IDF 内置证书包时 `AddCa` 返回 false：证书包走 `verify` 回调，没有可追加的自建链。要"公网 CA + 私有 CA 同时可用"，把公网根证书和自己的 CA 一起拼进 `Begin` 的 `ca_pem`，并关掉 `use_crt_bundle`。

**做不到的**：几个域名用**不同的 mTLS 客户端证书**。`ssl_config` 只有一份，`own_cert` 是共享的。真需要就得引入多套控制面，超出当前范围。

### 出错时怎么定位

`TlsClient::LastError()` 是**进程级**的最后一条错误串（`last_error_info`），并发失败时会互相覆盖，只能当参考。真正能定位的是一行日志和一个 err：

```text
I (12345) MyTls: TLS handshake start, port=443, sni=api.example.com, heap=..., largest=...
```

多域名下这条日志就是第一现场：同一个模板、不同连接各自带了什么名字，一眼能对上。要按连接区分死因，看 `OnFail` 的 `err`：

| `err` | 来源 | 含义 / 排查 |
|---|---|---|
| `ERR_ABRT` | `OnTlsError` | TLS 层报错：证书校验不过、对端 alert。日志里有 `mbedtls -0xXXXX`，`LastError()` 是格式化的同一个原因 |
| `ERR_TIMEOUT` | `OnPoll` | 超过 `handshake_timeout_s`（默认 15s）。对端不可达或被静默丢包 |
| `ERR_CLSD` | `OnTcpRelease` | 握手中途连接没了：自己调了 `End()` / `Disconnect()`，或对端 RST / FIN |
| `ERR_USE` | `Run` 入口 | 上一个连接还没收尾，这个 stage 拒绝新连接。等 `IsBusy()` 变 false |
| `ERR_VAL` | `Run` 入口 | `SetHostname` 给过超长串 |
| `ERR_MEM` | `Attach` 失败 | 连接数/握手槽位满，或 `ssl_setup` 内存不足（常见 `-0x008D`）。看 `LastError()` |

### 并发上限

两条上限都在 Kconfig，且都是**非阻塞**判定——满了直接返回 `nullptr` / 报 `ERR_MEM`，绝不在后台线程排队（所有连接共用一条 `MyBackground` 线程，在这里等等于让全部连接停摆）：

- `CONFIG_MYTLS_MAX_CONNECTIONS`（默认 4）：同时存活的 TLS 连接数，含握手中的。
- `CONFIG_MYTLS_MAX_HANDSHAKE_CONNS`（默认 3）：同时处于握手期的连接数。**必须 ≤ 上一个值**，握手期还要额外分配证书链、ECDHE、PSA 会话对象。

---

## 握手失败与错误码

​	客户端（`AsyncTlsClient` / `TlsClientStage`）有三条失败路径，全部收敛到 `sink.failed(err)`，且只上报一次：

> | 路径 | 钩子 | 报给上层 |
> |---|---|---|
> | 对端 alert / 本端证书校验不过 | `OnTlsError` | `ERR_ABRT` |
> | 超过 `handshake_timeout_s` | `OnPoll`（挂在 `tcp_poll`，不另起定时器） | `ERR_TIMEOUT` |
> | 连接先没了（`End` / `Disconnect` / RST / FIN） | `conn->OnRelease` | `ERR_CLSD` |

​	服务端（走 `TlsTransport`）不挂 `OnTlsError`，握手失败最终只表现为一次 `ClosedCallback`，和"对端正常关闭""接收超时"长得一样。要区分就直连 `TlsConnection`（服务端附录）。

​	`OnFail` 之后没有 transport 需要销毁；`OnReady` 之后连接归 `ITransport` 管，适配器析构时会 `Release()` 掉 `TlsConnection`。

​	线程约束：所有回调都跑在 `MyBackground` 线程，与 `AsyncServer::OnAccept` 同一条。回调里可以发数据、发下一条请求，但**不能调 `End()` / `delete` 正在等待 `End()` 的对象**——`End()` 的等待要靠这条线程推进，自己等自己会死锁。收尾放回普通业务任务里。

​	收尾顺序：先 `delete http`（`owns_transport=true` 时它负责 `delete transport`），再 `client.End()`。反过来先 `End()` 的话，底层连接回收后适配器摘回调会串台。完整示例见 `main/http_client_demo.cc` 的 `OnReady()` 与 `RunOnce()`。

## 明文发送：`copy` VS `nocopy`

​	`Append` 的 `flags` 决定明文进队列时是拷贝还是只登记指针，语义与 `AsyncConnection::Append` / `tcp_write` 一致：**不带 `TCP_WRITE_FLAG_COPY` 就是 nocopy**。`cb` 只是可选的"发完了叫我一声"，不是所有权的前提条件。

| 情形 | 入队行为 | `Append` 返回后能否复用缓冲 |
|:-:|:-:|:-:|
| 带 `TCP_WRITE_FLAG_COPY` | 拷进 `tx_ring_` 的环区 | 能 |
| 不带 COPY | 只登记指针，不占环字节（只占一个块位） | 不能，须等 `cb`；不传 `cb` 则自己保证活到发完 |

四条路径按这个规则分流：挂了 `cb` / 握手未完成 / 正在 `ssl_read` / 队列非空 → 进队列；直写成功 → 只有没吃下的残余段入队；`WANT_WRITE` 或 `WANT_READ` → 整段入队。

另有一条不吃队列的快路径：队列空、没挂 `cb`、已握手、不在读时，明文直接交给 `mbedtls_ssl_write`。**有一次拷贝永远消不掉**：`mbedtls_ssl_write` 是 copy-in 契约，明文必须先拷进 mbedTLS 的输出缓冲（`MBEDTLS_SSL_OUT_BUFFER_LEN`，约等于 `CONFIG_MBEDTLS_SSL_OUT_CONTENT_LEN` + 记录头开销）才能加密。nocopy 省掉的是"进队列"那一次，不是这一次。所以大文件的真实效果是：

```text
一次 Append(64KB, flags=0)
  → 第一条记录 4096B 拷进 out_buf（不可避免）
  → 剩 60KB 只登记指针，FlushPendingPlain 每 4096B 取一段加密
```

块位上限由 `CONFIG_MYTLS_MAX_TX_CHUNKS`（默认 8）决定。nocopy 不占字节容量但占块位，满了 `Append` 返回 false，调用方按"稍后重试"处理。

`Append()` 返回 false 表示这块数据**没有被完整受理**。走队列时是全有或全无（一个字节都不入队）；直写路径下 `mbedtls_ssl_write` 可能先吃掉一部分，残余入队失败时返回 false——**此时连接已按 fatal 关闭**，不要在同一条连接上重试，否则前一段明文会重复。

## sdkconfig 依赖

- mbedTLS官方配置

| 配置项                                          | 当前/默认 | 建议     | 原因                                                         |
| :-------------------------------------------: | :-----------: | -------- | ---------------------------------------------------------- |
| `CONFIG_MBEDTLS_SSL_IN_CONTENT_LEN`             | 16384     | **4096** | 每连接 16KB 接收记录缓冲，4 条并发就是 64KB。纯 GET / 小请求 4096 足够，代价是超大请求头要分多轮读 |
| `CONFIG_MBEDTLS_SSL_OUT_CONTENT_LEN`            | 4096      | 保持     | 发送记录上限。调小会让 5.7KB 的响应被拆成更多记录，每条一轮往返，反而更慢 |
| `CONFIG_MBEDTLS_TLS_SERVER_AND_CLIENT`          | y         | 保持     | 两端都要用                                                   |
| `CONFIG_MBEDTLS_HARDWARE_AES` / `_SHA` / `_MPI` | y         | 保持     | 走硬件加速，否则加解密慢一个数量级                           |

本组件与其他组件的配置项：

| 配置项 | 当前/默认 | 建议 | 原因 |
|:--|:-:|:-:|:--|
| `CONFIG_STACK_SIZE`（my-background，**单位 KB**） | 10 | 先观察水位，必要时顶到 20（Kconfig 上限） | 握手（ECC + AES）栈需求高于普通任务，不够会直接 panic。用 `PrintBackgroundInfo` 看实际水位；要更大得先改组件 Kconfig 的 `range` |
| `CONFIG_SEND_POOL_CHUNK`（my-asynctcp） | 默认 32，当前 64 | 按「并发握手数 × 8」估 | 所有连接共享的发送管理块（每块约 40 字节，只存管理信息）。TLS 握手一轮要连续写 ServerHello / Certificate / Finished 多段，每段在 ACK 前占一个块位 |
| `CONFIG_MYTLS_SECRET_BUFFER_SIZE`（密文环，字节） | 4608 | ≥ `OUT_CONTENT_LEN` + 21 | 一条记录密文约 `OUT_CONTENT_LEN + 5 + 16`，环装不下就会每条记录拆两次提交 |
| `CONFIG_MYTLS_TX_BUFFER_SIZE`（明文环，KB/条） | 2 | 按最大 copy 片 | copy 入队是全有或全无：装不下本次调用就一个字节都不缓存。webserver 每片 1024B，2KB 可容两片 |
| `CONFIG_MYTLS_MAX_TX_CHUNKS` | 8 | 8~16 | 每条连接能同时挂多少块明文。nocopy 不占字节、只占块位，打满后 `Append` 返回 false |
| `CONFIG_MYTLS_MAX_CONNECTIONS` | 4 | 按内存预算 | 每条约 30KB 常驻，只在连接析构时归还 |
| `CONFIG_MYTLS_MAX_HANDSHAKE_CONNS` | 3 | ≤ 上一项 | 握手期额外分配证书链 / ECDHE / PSA 会话，瞬态峰值高 |

​	`CONFIG_STACK_SIZE` 与 `CONFIG_SEND_POOL_CHUNK` 属于别的组件，本组件不改它们，只说明依赖关系。`CONFIG_MYTLS_SECRET_BUFFER_SIZE` 的下限推导写在组件 `Kconfig` 里（`OUT_CONTENT_LEN=4096` 时一条记录约 4117 字节，取 `4096+512=4608` 让整条记录一次过手）。

## 接口约定

- `TlsServer::Accept` / `TlsClient::Attach` 会**接管** `AsyncConnection` 的 `OnRxWake` / `OnDrain` / `OnError`，并把 `OnData` 清空（`kPull` 下它不再携带字节）。`OnRelease` 只在 `auto_release=true` 时挂，`false` 时清空让给调用方。接管之后不要再自己设置这些回调；要数据请用 `TlsConnection::OnData`。
- **销毁一律用 `Release()`，不要 `delete`**。析构是私有的；`Release()` 用 `release_claimed_` 保证幂等、用 `refs_` 做引用计数，等最外层调用退出后才真正析构。`AsyncConnection::TryClose()` 会在 `Close()` 的调用栈里同步触发回收，直接 `delete` 会析构正在被使用的对象。
- 所有方法都应在后台线程调用（与 `AsyncConnection` 的回调线程一致），内部用 `recursive_mutex` 串行化，允许在 `OnData` 里直接 `Append`。
- `TlsConnection::Append(data, len, flags, cb, ctx)` 与 `AsyncConnection::Append` 同签名同语义：
  - `flags & TCP_WRITE_FLAG_COPY`：拷一份再返回，调用方可以立即复用缓冲；
  - 不带 COPY：nocopy，只登记指针，`data` 在被整块取走前不得改写或释放；
  - `cb` 可选，块被整块消费（或因关闭被丢弃）时回调，参数是实际消费的字节数。nocopy 且不需要通知时传 `nullptr`，生命周期完全由调用方负责；
  - `TCP_WRITE_FLAG_MORE` 不会让 TLS 把两次 `Append` 拼进同一条记录（TLS 自己按记录切分）；但经 `net::ITransport` 调用时，它仍决定是否自动 Flush：带 COPY 且不带 MORE 会当场 Flush，带 MORE 必须自己 Flush。
- `Flush()` 把队列里的明文加密、并把密文推给 lwIP。经 `net::ITransport` 调用时，copy 且不带 more 的 `Append` 会自动 Flush（与明文 `AsyncConnection` 行为一致）。

## 已知限制

- **不做 DNS**：`Connect` 只收 IP 字面量（或 `ip_addr_t`）。域名要自己用 `getaddrinfo`（阻塞，放独立任务）解析后再发起。
- **服务端不启用 mTLS**：`mbedtls_ssl_conf_authmode` 写死 `VERIFY_NONE`。要验客户端证书得改 `TlsServer::Begin` 并接上 CA 链。
- **服务端分不清握手失败与对端关闭**：经 `TlsTransport` 时只给 `ClosedCallback`（见「握手失败与错误码」）。
- **多域名共享同一套 mTLS 客户端证书**：`ssl_config` 只有一份。
- **时间前提**：证书有效期是拿 `time()` 比的，ESP32 冷启动停在 1970 年，公网证书会被判"尚未生效"。`Begin()` 只打一条警告，对时必须在应用层做（`esp_netif_sntp`，全局只能 init 一次，WiFi 拿到 IP 之后调用）。
