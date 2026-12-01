# coap

纯 MoonBit 实现的 CoAP 协议栈：消息编解码、分块传输、资源订阅、CoAP over TCP、服务器/客户端状态机，以及 OSCORE 端到端加密。核心逻辑全部 Sans-IO，不依赖任何系统调用，因此同一份协议代码可以跑在 UDP 之上、跑在 TCP 之上，也可以在没有网络的情况下被单元测试完整驱动。

```moonbit
let server = @server.Server::new()
server.add(
  @server.Resource::new("/sensors/temp", fn(_req) {
    @server.Response::text("21.5 C")
  }).with_type("temperature-c").with_observable(true),
)

// 一个完整的请求-响应，全程不碰 socket
let request = @wire.Message::new(@wire.Con, @wire.Code::get(), 1, b"\xaa\xbb")
  .set_uri_path("/sensors/temp")
let reply = server.handle_wire("192.0.2.10:5683", request.encode().unwrap())
```

## 为什么是 Sans-IO

CoAP 的难点几乎都不在收发字节，而在状态机：重传定时器该如何退避、空 ACK 之后怎么等独立响应、分块的边界条件、订阅的序号该怎么比较。把这些逻辑写进 socket 回调里，就只能靠抓包来验证。

这个库把「协议状态机」和「字节搬运」切开：

| 层 | 职责 | 是否碰 socket |
|---|---|---|
| `packages/wire` | 报文与选项编解码 | 否 |
| `packages/blockwise` | Block1/Block2 状态与偏移校验 | 否 |
| `packages/observe` | 订阅表与新鲜度判定 | 否 |
| `packages/server` | 资源树、分发、发现过滤、去重与条件请求 | 否 |
| `packages/client` | 重传、令牌匹配、独立响应 | 否 |
| `packages/stream` | RFC 8323 帧与信令 | 否 |
| `packages/crypto` | SHA-256 / HMAC / HKDF / AES-128 / CCM | 否 |
| `packages/oscore` | OSCORE 选项、密钥上下文、消息封装、重放窗口 | 否 |
| 使用方 | 收字节、调 `handle` / `tick`、发字节 | 是 |

收益是可验证性：本仓库 106 个测试全部不依赖网络，其中包含「丢包后重传」「分块乱序被拒」「订阅序号回绕」这类只有靠状态注入才能稳定复现的场景。

生成式测试是其中一例：`packages/wire/generative_wbtest.mbt` 用固定种子随机构造 300 条报文，选项值长度只取 0/12/13/14/268/269 这些扩展字节的边界，校验「编码→解码→再编码」三步的字节完全一致。种子固定，失败可复现。

## 包结构

```
packages/wire         RFC 7252 §3      Code / CoapOption / Message 编解码
packages/blockwise    RFC 7959         Block 选项、Block1 重组、Block2 切片
packages/observe      RFC 7641         Observe 选项、序号新鲜度、订阅表
packages/server       —               资源树、CoRE Link Format、分发规则
packages/client       —               消息 ID / 令牌分配、重传、响应匹配
packages/stream       RFC 8323         TCP 帧、CSM / Ping / Pong / Release / Abort
packages/crypto       —                SHA-256、HMAC、HKDF、AES-128、AES-CCM
packages/oscore       RFC 8613         OSCORE 选项、密钥派生、封装解封装、重放窗口
cmd/demo              —               完整会话的报文轨迹演示
```

依赖方向是单向的：`wire` 与 `crypto` 都没有内部依赖，`blockwise` / `observe` 只依赖 `wire`，`server` / `client` 组合前三者，其中 `server` 还借用 `crypto` 的 SHA-256 生成 ETag；`stream` 只依赖 `wire`，`oscore` 依赖 `wire` 与 `crypto`。`crypto` 不依赖 `wire`，因此可以被其他需要哈希或 AEAD 的项目单独引用。

## 运行演示

```bash
moon run cmd/demo
```

演示在一个进程内跑完七段真实会话，每段都打印线上字节：

```
=== 2. GET with a block-wise download of a 6 KiB representation ===
  block 0: 1024 bytes, more=true              | 64450001000000014458049d52812ab1...
  block 5: 1024 bytes, more=false             | 64450006000000064458049d52812ab1...
  reassembled 6144 bytes, checksum 96021, expected 96021

=== 3. Block1 upload of a 1500 byte configuration ===
  block 0 (512 bytes) -> 2.31 Continue    | 625f61007701d10e05
  block 2 (476 bytes) -> 2.04 Changed     | 624461027701ff73746f7265642031353030206279746573

=== 4. Observe: register, then two notifications ===
C->S CON mid=7 GET tok=00000007 path=/sensors/temp          | 4401000700000007605773656e736f72730474656d70
S->C ACK mid=7 2.05 Content tok=00000007                    | 6445000700000007445887cf3f2060ff32312e352043
S->C NON mid=28673 2.05 Content tok=00000007                | 54457001000000076101ff32322e352043

=== 7. OSCORE: the same request, encrypted end to end (RFC 8613) ===
  outer wire : 44025d1f00003974920900ffae8e2d107f9f42e4cd82a219af9133734b2cb30892ce
  server read: CON mid=23839 GET tok=00003974 path=/sensors/temp payload=0B
```

`cmd/demo` 覆盖发现、分块下载、分块上传、订阅、丢包重传、TCP 帧、OSCORE 七个场景，可直接录制为演示视频；完整输出见 [`docs/demo.txt`](docs/demo.txt)，上面这段就是从那个文件里摘的。

## 实现要点

这些位置是最容易写错、也是本仓库测试重点覆盖的地方：

| 位置 | 规则 | 代码 |
|---|---|---|
| Option 头 | delta/length 各 4 位，13 转义为 1 字节 `(v-13)`，14 转义为 2 字节 `(v-269)`，15 在 delta 位是 payload 标记、在 length 位非法 | `wire/option.mbt` |
| 空报文 | `0.00` 不得携带 Token、Option 或 Payload，否则整个报文非法 | `wire/message.mbt` |
| Payload 标记 | `0xFF` 之后必须至少有一个字节载荷 | `wire/message.mbt` |
| Block1 乱序 | 用选项自身的 NUM×SIZE 与已收字节数比较，而不是累加计数，这样对端中途缩小 SZX 也能对齐 | `blockwise/blockwise.mbt` |
| Block1 的 4.08 | 响应必须回带服务器期望的块号，客户端才能重新同步 | `server/server.mbt` |
| Block2 越界 | 请求的块起点 ≥ 表示长度时回 `4.02`，不是空 `2.05` | `server/server.mbt` |
| Observe 序号 | 24 位回绕，按模 2^24 差的一半比较，并有 128 秒时钟豁免 | `observe/observe.mbt` |
| 未知关键选项 | 奇数编号且不认识 → `4.02 Bad Option`；偶数编号是可选的，忽略即可 | `server/server.mbt` |
| TCP 帧长 | Length 只统计「选项起点到载荷末尾」，不含 Code 与 Token | `stream/stream.mbt` |
| 独立响应 | 空 ACK 停止重传但保留交换，真正的响应靠 Token 匹配 | `client/client.mbt` |
| OSCORE nonce | 标识符右对齐在中间 7 字节、PIV 右对齐在末 5 字节，首字节是标识符长度 | `oscore/context.mbt` |
| OSCORE 派生标签 | 规范写的是 `"Key"`（大写 K）与 `"IV"`；写成小写会得到一整套看似正常但互不兼容的密钥 | `oscore/context.mbt` |
| COSE 类型字节 | `info` 里的 `"Key"` 是 CBOR 文本串（首字节 `0x63`），写成字节串（`0x43`）派生结果完全不同 | `oscore/cbor.mbt` |
| OSCORE kid 标志 | 请求置 `k` 位即使标识符为空，通知必须清位，两者选项长度差一个字节 | `oscore/option.mbt` |
| 重复 CON | 同一对端、字节完全一致的 CON 视为重传：回放缓存的响应，不再执行一次处理函数；不同 Message ID 仍是新交换 | `server/server.mbt` |
| ETag | 表示的前 4 字节 SHA-256；GET 带相同 ETag 时回 `2.03 Valid` 且不带载荷，分块读仍返回块本身 | `server/server.mbt` |
| 前置条件 | `If-Match` 与当前表示比对，不符回 `4.12`；资源树是静态的，`If-None-Match` 必然失败 | `server/server.mbt` |
| Size1 | 声明长度超过上限时在收第一块之前回 `4.13`，并回带可接受的上限 | `server/server.mbt` |
| 发现过滤 | `?rt=` / `?if=` / `?ct=` / `?href=` 逐条匹配，尾部 `*` 是前缀匹配，未知属性不缩小结果 | `server/server.mbt` |
| RST 取消订阅 | 通知被 Reset 时按「对端 + Token」摘除订阅，不依赖路径 | `observe/observe.mbt` |

## 测试

```bash
moon test
```

当前 106 个测试，按包分布：

| 包 | 测试数 | 覆盖内容 |
|---|---|---|
| `wire` | 15 | 规范字节向量、选项排序、扩展字节边界、六类拒绝路径、300 例生成式往返 |
| `blockwise` | 12 | 块选项最小编码、600 字节分块上传、乱序/超大/超限拒绝、SZX 中途缩小 |
| `observe` | 8 | 注册语义、序号回绕、128 秒窗口、订阅表增删改 |
| `server` | 27 | 发现与过滤、未知资源、关键选项、分块收发、订阅与通知、重复 CON 去重、ETag 与条件请求、Size1 预检、RST 取消订阅 |
| `client` | 9 | 参数表、令牌匹配、空 ACK、RST、退避与放弃 |
| `stream` | 10 | Figure 5 向量、8/16 位扩展长度、拆包、多帧、CSM、Ping/Pong |
| `crypto` | 13 | FIPS 180-4 摘要、RFC 4231 HMAC、RFC 5869 HKDF、FIPS 197 AES、CCM 往返与篡改拒绝 |
| `oscore` | 12 | RFC 8613 附录 C 的 8 组官方向量、选项拒绝路径、重放窗口 |

## 明确不做

以下内容不在本库范围内，不做隐式降级：

- **DTLS 1.2 承载**（RFC 7252 §9）：传输层安全应在 socket 层解决，本库不内置 DTLS 握手。
- **组播**（RFC 7390）：需要 IGMP/MLD 与地址族支持，属于传输层职责。
- **LwM2M 对象模型**：建立在 CoAP 之上的设备管理协议，独立选题。
- **CoAP over WebSockets**：面向浏览器场景，当前生态需求不足。
- **Class I 选项的完整性保护**：RFC 8613 §4.1.2 明确「目前没有定义任何 Class I 选项」，因此 `aad_array` 的 `options` 字段恒为空。若将来注册了 Class I 选项，`oscore/message.mbt` 的 AAD 构造需要补上这一项，本库不会静默降级。
- **多上下文路由**：一个 `SecurityContext` 对应一对端点。`kid context` 的字段在编解码里已支持，但本库不维护「多个 context 按 kid 选择」的注册表，调用方需要自己按 kid 分派。
- **转发代理**：不做 CoAP-to-CoAP 代理（RFC 8613 §10）。本库只处理端点侧。

## 路线图

| 项 | 状态 |
|---|---|
| RFC 7252 消息与选项 | 完成 |
| RFC 7959 分块传输 | 完成 |
| RFC 7641 订阅通知 | 完成 |
| RFC 8323 TCP 与信令 | 完成 |
| RFC 6690 资源发现 | 完成 |
| RFC 8613 OSCORE | 完成：附录 C 的 8 组官方向量全部通过；限制见「明确不做」 |
| OSCORE + Observe 通知链 | 完成：通知自带 PIV，不重复 kid（附录 C.8） |
| 真实 UDP socket 适配器 | 待定，取决于 MoonBit 异步运行时成熟度 |

## 许可

Apache-2.0，见 `LICENSE`。
