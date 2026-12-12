# coap

纯 MoonBit 实现的 CoAP 协议栈：消息编解码、分块传输、资源订阅、客户端缓存、CoAP over TCP、CoAP over TLS、CoAP over DTLS、服务器/客户端状态机，以及 OSCORE 端到端加密。核心逻辑全部 Sans-IO，不依赖任何系统调用，因此同一份协议代码可以跑在 UDP 之上、跑在 TCP 之上，也可以在没有网络的情况下被单元测试完整驱动。

下面这段是 `mbt check` 块，`moon check` 与 `moon test` 会真的编译并执行它；改动任何签名而没同步这里，构建会直接失败。

```mbt check
///|
test "quickstart: one request and one response, no socket" {
  let server = @server.Server::new()
  server.add(
    @server.Resource::new("/sensors/temp", fn(_req) {
      @server.Response::text("21.5 C")
    }).with_type("temperature-c").with_observable(true),
  )

  let request = @wire.Message::new(@wire.Con, @wire.Code::get(), 1, b"\xaa\xbb")
    .set_uri_path("/sensors/temp")
  let reply = server
    .handle_wire("192.0.2.10:5683", request.encode().unwrap())
    .unwrap()
  // A CON request is always answered, so the reply is a full message.
  assert_true(reply is Some(_))
}
```

## 安装

已发布到 mooncakes，直接加依赖即可：

```sh
moon add cxh520-1/coap@0.1.0
```

按包引入，只取用得上的那几层：

```moonbit
import {
  "cxh520-1/coap/packages/wire",
  "cxh520-1/coap/packages/server",
}
```

协议核心的十个包（`wire`、`blockwise`、`observe`、`cache`、`server`、`client`、`stream`、`crypto`、`oscore`、`tls`）是纯计算，不碰系统调用，wasm、wasm-gc、js、native 四个目标都能编；`packages/udp` 与 `packages/tcp` 只在 native 上有意义，它们要打开真实 socket。要在本仓库里跑测试、演示与互通，检出后直接 `moon check && moon test`。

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
| `packages/tls` | TLS 1.2 / DTLS 1.2（PSK）、记录层、握手、重传 | 否 |
| `packages/oscore` | OSCORE 选项、密钥上下文、消息封装、重放窗口 | 否 |
| `packages/udp` | 把状态机的返回值变成 socket 调用，把收到的字节交回状态机（含 DTLS 端点） | 是（仅 native） |
| `packages/tcp` | 同上，外加 CSM 握手与连接生命周期（含 TLS 端点） | 是（仅 native） |
| 使用方 | 收字节、调 `handle` / `tick`、发字节 | 是 |

收益是可验证性：本仓库 173 个测试里有 161 个不依赖网络，其中包含「丢包后重传」「分块乱序被拒」「订阅序号回绕」「PSK 错误时 Finished 校验失败」这类只有靠状态注入才能稳定复现的场景。剩下 12 个反过来证明另一件事——`packages/udp` 与 `packages/tcp` 打开真实 socket，让这些字节确实离开进程再回来；其中 4 个还要先穿过一层 TLS 或 DTLS 握手，TCP 的两个还要在握手之后再走一遍 CSM。

生成式测试是其中一例：`packages/wire/generative_wbtest.mbt` 用固定种子随机构造 300 条报文，选项值长度只取 0/12/13/14/268/269 这些扩展字节的边界，校验「编码→解码→再编码」三步的字节完全一致。种子固定，失败可复现。

## 包结构

```
packages/wire         RFC 7252 §3      Code / CoapOption / Message 编解码
packages/blockwise    RFC 7959         Block 选项、Block1 重组、Block2 切片
packages/observe      RFC 7641         Observe 选项、序号新鲜度、订阅表
packages/server       —               资源树、CoRE Link Format、分发规则
packages/client       —               消息 ID / 令牌分配、重传、NSTART、响应与通知匹配
packages/stream       RFC 8323         TCP 帧、CSM / Ping / Pong / Release / Abort、连接状态机
packages/crypto       —                SHA-256、HMAC、HKDF、AES-128、AES-CCM
packages/tls          RFC 5246/6347    TLS 1.2 与 DTLS 1.2（PSK）、记录保护、握手、重传、Cookie
packages/oscore       RFC 8613         OSCORE 选项、密钥派生、封装解封装、重放窗口
packages/cache        RFC 7252 §5.6   客户端缓存、Max-Age 新鲜度、ETag 重验证、LRU 淘汰
packages/udp          —               native UDP 端点：明文与 DTLS 两套，把字节交给 socket
packages/tcp          RFC 8323         native TCP 端点：明文与 TLS 两套，CSM 握手、流式分帧
cmd/demo              —               完整会话的报文轨迹演示
cmd/udp-demo          —               同一会话跑在真实回环 socket 上的演示
cmd/tcp-interop       —               与 aiocoap 双向互通的驱动程序（配 tools/interop/）
cmd/udp-interop       —               与 libcoap 双向互通：明文 UDP 与 CoAP over DTLS
cmd/secure-interop    —               与 OpenSSL 双向握手：TLS 与 DTLS 的记录层字节管道
```

依赖方向是单向的：`wire` 与 `crypto` 都没有内部依赖，`blockwise` / `observe` 只依赖 `wire`；`server` 依赖 `wire` / `blockwise` / `observe`，并借用 `crypto` 的 SHA-256 生成 ETag；`client` 依赖 `wire` / `blockwise` / `observe`（订阅新鲜度判定复用同一份规则）；`stream` 只依赖 `wire`，`oscore` 依赖 `wire` 与 `crypto`，`cache` 只依赖 `wire`——它保存的是已经到手的表示，不需要知道它是怎么采到的。`tls` 也只依赖 `crypto`：它加密的是任意字节流，上面跑的是 CoAP 还是别的协议与它无关，所以它既可以被 `udp` / `tcp` 复用，也不拖累协议核心。`udp` 在最外层，依赖 `client` / `server` / `blockwise` / `tls` 与 `moonbitlang/async`，并且只在 native 后端构建——协议核心不因它的存在而依赖平台。`tcp` 同样在最外层，依赖 `stream` / `server` / `tls` 与 `moonbitlang/async`，同样只在 native 后端构建。

## 标准依据

只声明实现下面这些版本，章节号可以直接对照原文。表中没有列出的文档，不作为本库的符合性依据，也不做「看起来能用」的兼容。

| 文档 | 版本 | 实现范围 |
|---|---|---|
| RFC 7252 | 2014-06 | §3 报文与选项编解码、§4.5 消息去重、§4.7 NSTART、§4.8 传输参数、§5.6 缓存与 §5.10.5 Max-Age、§5.9.2 响应码（含 `4.05`）、§5.10.4 `Accept`、§5.10.6 ETag、§5.10.8 条件请求、§7.2.1 链接格式的 `ct` 属性 |
| RFC 7959 | 2016-08 | Block1 / Block2、NUM/M/SZX、`2.31 Continue`、`4.08` 与 `4.13` 重协商、Size1 / Size2 |
| RFC 7641 | 2015-09 | §2 `Observe` 选项、§3.4 乱序判定（2^23 与 128 秒）、§3.6 两种取消方式（RST 与 `Observe: 1`）、§4.1 服务端注册表、`obs` 链接属性 |
| RFC 6690 | 2012-10 | §4.1 通用查询过滤（`href` 与任意 link 参数，尾部 `*` 为前缀匹配）、`/.well-known/core`、链接格式语法 |
| RFC 8323 | 2018-02 | §3.2 TCP 帧（Len 的 13 / 269 / 65805 是三个扩展基数，分别接 8 / 16 / 32 位扩展）、§3.3 CSM 必须为首帧、§3.4 连接健康、§5.3 CSM 与选项、§5.4–5.6 Ping / Pong / Release / Abort、§8 CoAP over TLS（复用同一套帧）；§6 BERT 不实现，见「明确不做」 |
| RFC 7967 | 2016-08 | `No-Response` 选项（编号 258）：按响应类抑制，2.xx / 4.xx / 5.xx 的位图 |
| RFC 8613 | 2019-07 | OSCORE 选项、密钥派生、请求与响应封装、重放窗口；附录 C 的 C.1–C.5、C.7、C.8 共 7 组官方向量 |
| RFC 5246 | 2008-08 | TLS 1.2 的记录层与握手消息编码、P_hash PRF、密钥块切分、Finished 校验值；只走 PSK 密钥交换 |
| RFC 6347 | 2012-01 | DTLS 1.2：epoch 与 48 位显式序号、握手消息序号与分片、flight 重传与指数退避、`HelloVerifyRequest` 无状态 Cookie |
| RFC 4279 | 2005-12 | PSK 密钥交换：`premaster_secret = vec16(0…0) ‖ vec16(psk)`、`ClientKeyExchange` 的 identity、`ServerKeyExchange` 的 identity hint |
| RFC 6655 | 2012-08 | `TLS_PSK_WITH_AES_128_CCM_8`：16 字节密钥、4 字节固定 IV、8 字节 tag、12 字节 nonce（4 + 8）、AEAD 附加数据 `seq ‖ type ‖ version ‖ length` |
| RFC 7627 | 2015-09 | 扩展主密钥：转录哈希替代两个随机数参与 `master_secret` 派生，并协商该扩展 |
| RFC 5746 | 2010-02 | 安全重协商信令：ClientHello 与 ServerHello 里携带空的 `renegotiation_info` |

## 与既有 MoonBit CoAP 实现的差异

Mooncakes 上已有 `sujy123456/mooncoap@0.1.1`（2026-10-04 发布）。两个库在 RFC 7252 层面必然接近，因为报文格式与退避规则由规范写死；差别在覆盖范围与交付边界。下表只陈述双方的范围，不作评价：左列取自它 README 的「支持范围」章节与仓库内的 `PROTOCOL_MATRIX.md`（`moon view sujy123456/mooncoap`，2026-12-04），右列由本仓库代码与 CI 支撑。

| 维度 | `sujy123456/mooncoap@0.1.1`（其自述） | 本库 v0.1（本仓库代码与 CI） |
|---|---|---|
| 规范范围 | RFC 7252 单播子集 + RFC 6690 | RFC 7252 + 6690 + 7959 + 7641 + 8323 + 8613 + 7967，另加 RFC 5246 / 6347（TLS 1.2 与 DTLS 1.2，仅 PSK） |
| 分块 RFC 7959 | 不在其范围内 | `packages/blockwise`：Block1 重组、Block2 切片、`4.08` / `4.13` 重协商 |
| 订阅 RFC 7641 | 不在其范围内 | `packages/observe`：序号回绕 + 128 秒窗口、RST 与 `Observe: 1` 取消 |
| TCP 承载 RFC 8323 | 不在其范围内 | `packages/stream`：三段扩展长度、CSM 首帧、Ping 保活、Release/Abort |
| 端到端加密 RFC 8613 | 不在其范围内（README：「无加密与认证」） | `packages/oscore` + `packages/crypto`：自实现 SHA-256 / HMAC / HKDF / AES-128 / CCM |
| 传输层安全 | `PROTOCOL_MATRIX.md` 记为不支持 | `packages/tls`：TLS 1.2 与 DTLS 1.2，PSK + `TLS_PSK_WITH_AES_128_CCM_8`，自实现 PRF、密钥块、AEAD 记录、Cookie 与重传 |
| socket 层 | 自带 native UDP 端点，依赖 `moonbitlang/async`，默认 native | `packages/udp` 与 `packages/tcp` 分别提供 native UDP 与 TCP 端点；协议核心仍是 sans-IO，wasm / wasm-gc / js 三后端也照常构建 |
| 响应缓存 | LRU + Max-Age + `2.03` 重验证 | 同样的 Max-Age 与 `2.03` 重验证，另有 LRU 上限 |
| 内容协商 | 支持 `Accept`（README 列入资源能力） | 声明格式与 `Accept` 比对，不符回 `4.06`，不做编码转换 |
| 响应类抑制 RFC 7967 | 其 README 未列选项 258 | `No-Response` 位图抑制，CON 仍回空 ACK |
| 大表示订阅 RFC 7959 §3.4 | 其范围不含 Observe 与 Blockwise | 通知只带首块 + `Block2` + `Size2` + ETag，其余由普通 GET 补齐 |
| 外部互通 | 有 aiocoap 双向互通脚本 | 有：aiocoap 0.4.17（TCP 双向）、OpenSSL 3.5.5（TLS 双向；DTLS 由它的 `s_client` 当客户端，另一端由 libcoap 的 OpenSSL 后端承担）、libcoap 4.3.4（明文 UDP 与 DTLS 各双向），四组脚本都在 CI 里跑 |

被 RFC 本身决定的部分——编解码、退避、NSTART、去重、ETag、缓存、发现——两者行为接近，因为那是同一份规范的两处落点。差异在覆盖范围：本库把分块、订阅、TCP 承载、OSCORE 与 DTLS 五块纳入主体，并为此自带对称密码原语。这五块叠加后才有的一项能力——6 KiB 表示被订阅时，通知只带首块，其余块由普通 GET 补齐并按 ETag 校验版本（RFC 7959 §3.4）——依赖 Observe 与 Blockwise 同时存在。

右列的规模：12 个包、173 个测试，161 个在 wasm / wasm-gc / js 三后端各全通过，12 个只有 native 能跑。互通记录在 [`docs/interop.txt`](docs/interop.txt) 与 [`docs/interop-secure.txt`](docs/interop-secure.txt)，测试分布见「测试」一节。

## 生命周期与责任边界

Sans-IO 意味着「什么时候发什么」必须由调用方驱动。分工如下，没有隐式行为：

| 事项 | 本库负责 | 调用方负责 |
|---|---|---|
| UDP 重传 | `Client::tick(now)` 返回 `Retransmit` 或 `TimedOut`，退避按 §4.8 翻倍 | 按返回值重发；`TimedOut` 上报给应用 |
| 空 ACK 之后的独立响应 | 保留交换 247 秒（EXCHANGE_LIFETIME），到期返回 `TimedOut` | 同上；这是对端「收下了但不再回答」的唯一反馈 |
| CON 形式的响应 | `acknowledge(msg)` 生成空 ACK（无 Token、无选项、无载荷） | 收到 CON 响应后发出这个 ACK，否则服务端会重传 |
| 并发上限 | NSTART=1 满时 `Client::request` 只建交换不发，`tick` 用 `Send` 放行 | 只在收到 `Send` / `Retransmit` 时写 socket |
| 订阅新鲜度 | 按 RFC 7641 §3.4 丢弃乱序通知，返回 `Stale` | 只把 `Reply` 交给应用 |
| 取消订阅 | `cancel_observe` 生成引用最后一条通知 Message ID 的 Reset，`deregister` 生成 `GET + Observe: 1` | 发出返回的报文 |
| TCP 握手 | CSM 之前收到应用报文即判 `ProtocolViolation`，状态转 `Closing` | 收到后发 `abort_message` 并关闭连接 |
| TCP 保活 | `ping_due(now)` 给出该发的 Ping，`health(now)` 给出 `Alive` / `Checking` / `Unresponsive` / `Closing` / `Closed` | 定时调用两者；`Unresponsive` 时断开并通知上层 |
| 关闭 | `start_closing` / `close` 只记状态 | 发 `release()` / `abort_message()`，关闭 fd |

一句话：**协议核心不做计时也不做 I/O，把「该做什么」变成返回值；时钟、重发、断开由调用方执行。**

`packages/udp` 与 `packages/tcp` 是这张表右侧那一列的默认实现，不是例外：它们只是把「收字节、看返回值、发字节」这三步写好了，状态机一行没动。不想自己写这段胶水就用它们，想接别的运行时（KCP、串口、模拟器）就照这张表自己实现，两者可以共存。TCP 比 UDP 多一层：RFC 8323 要求每个方向先发 CSM，所以端点在第一个请求之前要先完成一次能力交换。

## 运行演示

```bash
moon run cmd/demo        # 进程内，纯 sans-IO
moon run cmd/udp-demo    # 真实回环 socket，native 后端
```

`cmd/demo` 在一个进程内跑完十一段真实会话，每段都打印线上字节：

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
S->C NON mid=28673 2.05 Content tok=00000007                | 5445700100000007610160ff32322e352043

=== 7. TCP connection lifecycle: CSM first, then keepalive (RFC 8323) ===
  idle 30 s -> ping token=0001 wire=02e20001
  no pong for 10 s -> health=unresponsive, the caller aborts and closes

=== 9. OSCORE: the same request, encrypted end to end (RFC 8613) ===
  outer wire : 44025d1f00003974920900ffae8e2d107f9f42e4cd82a219af9133734b2cb30892ce
  server read: CON mid=23839 GET tok=00003974 path=/sensors/temp payload=0B

=== 10. A cached representation revalidates instead of re-sending (RFC 7252 5.6) ===
  stored=true entries=1 etag=b88bfe8a
  at +61 s the entry is stale: age=61 s, max-age=60 s
S->C ACK mid=10 2.03 Valid tok=0000000a path=/ payload=0B          | 6443000a0000000a44b88bfe8a
  payload returned: 0 bytes; revalidated=true

=== 11. Observe a 6 KiB representation: one block per notification (RFC 7959 3.4) ===
  notification = block 0/1/1024, size2=6144
  block 1 via token 00000001: 1024 bytes, more=true
  block 5 via token 00000005: 1024 bytes, more=false
  reassembled 6144 bytes under one ETag, checksum 96021
```

`cmd/demo` 覆盖发现、分块下载、分块上传、订阅、丢包重传、TCP 帧、TCP 保活、CSM 违规、OSCORE、缓存重验证、大表示的订阅分块十一个场景，可直接录制为演示视频；完整输出见 [`docs/demo.txt`](docs/demo.txt)，上面这段就是从那个文件里摘的。

`cmd/tcp-interop` 是换另一条通路、再换一个实现：一个进程做客户端去连 aiocoap，另一个进程做服务端等 aiocoap 来连，两边都发 GET 与 POST。方向 A 里 aiocoap 是裁判（它解不出我们的帧就会拒绝），方向 B 里 aiocoap 的客户端是裁判（它拿不到 2.05 就会报错）。完整记录见 [`docs/interop.txt`](docs/interop.txt)，CI 在每次推送时重跑并断言 `GET -> 2.05` 与 `POST -> 2.04`。

`cmd/secure-interop` 换掉的是记录层：它不做 CoAP，只把 TLS 与 DTLS 当成一条字节管道——握手，发一行文本，把对端回来的东西打印出来。对端是 OpenSSL 3.5.5。TLS 方向 A 里 `s_server -rev` 会把收到的一行倒着写回来，所以客户端打印的 `tneilc tibnoom morf olleh` 正好证明 OpenSSL 解开的字节与我们发出的完全一致；方向 B 里 `s_client` 当裁判，它打印的 `hello from moonbit server` 来自我们的 TLS 服务端。两个方向都协商到 `PSK-AES128-CCM8`。DTLS 只有方向 B：`s_server -dtls1_2` 在 OpenSSL 3.5 上会在客户端连上之前就从 accept 循环返回（日志里是 ACCEPT 紧接 DONE，0 次握手），而且它明确拒绝 `-rev`；DTLS 的另一个方向由 libcoap 的 `coap-server` 承担，它的 DTLS 就是 OpenSSL。记录见 [`docs/interop-secure.txt`](docs/interop-secure.txt)。

`cmd/udp-interop` 换掉的是上层：CoAP 还是那套 `Server::handle_wire`，对端换成 libcoap 4.3.4。CI 现场用 OpenSSL 后端编译它，而不是装发行版包——发行版常常链 GnuTLS，PSK 的优先级字符串与可用套件是另一个问题，混在一起会让失败原因说不清。四个方向各跑一遍：`coap-client` 取我们明文的 `/hello`，我们的客户端取它 `/time`，再把这两趟换成 `coaps://`。方向 D 第一次跑是失败的，原因值得留在记录里：`coap-server -p N` 的 DTLS 端点在 `N+1`，我们把 ClientHello 发到了明文端口，libcoap 的日志是 `discard malformed PDU`——对一个「以为是 CoAP 报文、其实是握手」的数据报，这个判断完全正确。完整记录见 [`docs/interop-secure.txt`](docs/interop-secure.txt)。

有一处细节只在真实对端上暴露，值得写下来：`TLS_PSK_WITH_AES_128_CCM_8` 的 tag 只有 8 字节，OpenSSL 的默认安全等级（2）把它算作 64 位强度，直接从候选表里剔除，于是第一次运行得到的是 `no shared cipher`。脚本因此在两端显式要求 `@SECLEVEL=0`；libcoap 4.3.4 没有能指定套件的命令行开关（它的 `-c` 是 certfile），PSK 跑用的是 `PSK:!NULL`，安全等级改由 `OPENSSL_CONF` 指向的配置文件降低。这是测试配置的说明，不是本库对安全等级的主张：要装到真实设备上，应当换成带 16 字节 tag 的套件，而那不在本库范围内（见「明确不做」）。

`cmd/udp-demo` 是同一套协议换一条通路：服务端真的 `bind` 在 127.0.0.1 的临时端口上，客户端真的向它发包，一个 GET 加一次 24 块的 6 KiB 下载，末尾打印 socket 层面收到的数据报数与应答数。它证明的是「字节确实出去了」，`cmd/demo` 证明的是「字节是对的」，两者不重叠。CI 会把它这趟输出与 [`docs/demo-udp.txt`](docs/demo-udp.txt) 逐字节比对（只有临时端口被归一成 `<port>`），输出一变就红——所以那不是一个「看起来像」的样例，而是这次运行留下的证据。

## 在真实 socket 上使用

`packages/udp` 把上面的分工落地，只在 native 后端构建（`moonbitlang/async` 的 UDP 端点如此）。库的其余部分仍可在 wasm / wasm-gc / js 上跑，不受影响：

```moonbit
async fn main {
  let server = @server.Server::new()
  server.add(
    @server.Resource::new("/sensors/temp", fn(_req) {
      @server.Response::text("21.5 C")
    }),
  )
  let listener = @udp.ServerEndpoint::bind(server, "0.0.0.0:5683")
  let client = @udp.ClientEndpoint::connect("127.0.0.1:5683")
  @async.with_task_group() <| group => {
    // `idle_ms` only exists so this example terminates on its own; a real
    // server leaves it out and keeps serving until its task is cancelled.
    group.spawn(() => listener.run(idle_ms=500))
    let reply = client.get("/sensors/temp").unwrap()
    println(reply.code().to_dotted())          // 2.05
    println(@utf8.decode(reply.payload()))     // 21.5 C
  }
}
```

需要整段表示时用 `ClientEndpoint::get_whole`，它按 `Block2` 逐块取回并按 ETag 校验，块大小由服务端决定；需要自己发特殊请求（`Observe`、`No-Response`）时用 `client.client()` 拿到状态机，构造报文后交给 `drive`，`ClientEndpoint::clock()` 就是该给的时间戳。

TCP 的用法形状相同，但多了一次握手——`connect` 返回之前已经把 CSM 发出并等到对端的 CSM，所以拿到返回值就能直接请求：

```moonbit
async fn main {
  let server = @server.Server::new()
  server.add(
    @server.Resource::new("/sensors/temp", fn(_req) {
      @server.Response::text("21.5 C")
    }),
  )
  let listener = @tcp.ServerEndpoint::bind(server, "0.0.0.0:5683")
  let client = @tcp.ClientEndpoint::connect("127.0.0.1:5683").unwrap()
  @async.with_task_group() <| group => {
    group.spawn(() => listener.run(idle_ms=500))
    let reply = client.get("/sensors/temp").unwrap()
    println(reply.code().to_dotted())          // 2.05
    println(@utf8.decode(reply.payload()))     // 21.5 C
  }
}
```

服务端那一侧不必手写循环：`ServerEndpoint::run` 每个连接开一个任务，`Conn` 负责 CSM、分帧、Ping 与关闭；要观察单个连接时用 `accept` 拿 `Conn`，自己调 `Conn::run` 或 `Conn::requests`。

TLS 与 DTLS 的端点与它们同形，只多一个预共享密钥：`psk` 是密钥，`identity` 是本端在 `ClientKeyExchange` 里报的身份，`hint` 是服务端给出的身份提示（可为空），`seed` 供本端随机数与 DTLS Cookie 派生——`packages/tls` 自己没有熵源，随机数一律由调用方给，这样测试可以复现每一字节。

```moonbit
async fn main {
  let psk = b"a pre-shared key"
  let server = @server.Server::new()
  server.add(@server.Resource::new("/hello", fn(_req) { @server.Response::text("hi") }))
  let listener = @tcp.TlsServerEndpoint::bind(
    server, "0.0.0.0:5684", psk~, hint=b"", seed=@crypto.sha256(b"seed"),
  )
  let client = @tcp.TlsClientEndpoint::connect(
    "127.0.0.1:5684", psk~, identity=b"thermostat", seed=@crypto.sha256(b"seed"),
  )
  @async.with_task_group() <| group => {
    group.spawn(() => listener.run(idle_ms=500, max_connections=1))
    let reply = client.get("/hello").unwrap()
    println(reply.code().to_dotted())        // 2.05
  }
}
```

把 `@tcp.TlsServerEndpoint` / `@tcp.TlsClientEndpoint` 换成 `@udp.SecureServerEndpoint` / `@udp.SecureClientEndpoint` 就是 CoAP over DTLS：`connect` 不再等握手，第一次 `get` 会先把 Cookie 交换与握手走完；`get` 返回 `Message?`，因为数据报路径上没有「连接」可以保证应答一定到来。

握手失败不静默降级：密钥不匹配时客户端得到 `is_established() == false` 与一句 `error()`，服务端一个 CoAP 字节都不会看到——两端都在记录层就停下了，这一点由两个 native 测试分别断言。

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
| 独立响应 | 空 ACK 停止重传但保留交换，真正的响应靠 Token 匹配；CON 形式的独立响应必须回空 ACK，否则服务端重传到放弃 | `client/client.mbt` |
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
| 独立响应超时 | 空 ACK 只停止重传；交换再保留 247 秒，超时回 `TimedOut`，否则对端「收下但不回答」时调用方永远等不到结果 | `client/client.mbt` |
| NSTART | 同一时刻只允许一个未确认的 CON，第二个请求先排队，由 `tick` 的 `Send` 放行 | `client/client.mbt` |
| NON 不重传 | 非确认请求只在 247 秒后按超时结束，不进入重传循环；重传是 CON 专属行为（§4.3） | `client/client.mbt` |
| 通知乱序 | 客户端用 24 位序号与 128 秒窗口判定新鲜度，旧的直接丢弃并回 `Stale`，不再交给应用 | `client/client.mbt` |
| CSM 首帧 | TCP 上第一条不是 CSM 的应用报文即判违规，状态转 `Closing`；CSM 不能复活已失败的连接 | `stream/stream.mbt` |
| TCP 保活 | 空闲 30 秒发 Ping，10 秒内无 Pong 判 `Unresponsive`，用于发现半开连接 | `stream/stream.mbt` |
| 可靠传输的响应 | 没有 Type 与 Message ID 可写，响应必须是 `Non` 且 id 为 0；沿用数据报路径会发出对端看不懂的字段 | `server/server.mbt` |
| 可靠传输的抑制 | `No-Response` 在 TCP 上是「什么都不发」，没有空 ACK 可退而求其次 | `server/server.mbt` |
| 读空闲后的探测 | TCP 读超时不等于断开；超时后发 Ping，只有 Pong 也超时才 Abort，否则会把慢对端误判成死连接 | `tcp/server_endpoint.mbt` |
| 帧缓冲上限 | 对端可以声明 4 GiB 的帧长；缓冲超过 `MAX_FRAME` 即 Abort，而不是继续分配 | `tcp/server_endpoint.mbt` |
| 方法不允许 | 资源声明支持的方法集合，未声明的回 `4.05` 且处理函数不执行；默认只有 GET | `server/resource.mbt` |
| 内容协商 | 资源声明了 Content-Format 时，`Accept` 中没有它就回 `4.06`，声明了就必须能兑现 | `server/server.mbt` |
| No-Response | 请求声明不关心某一类响应时不再回它；CON 请求仍回空 ACK，否则客户端会重传到放弃 | `server/server.mbt` |
| 大表示的通知 | 表示超过一个块时，通知只带第一块加 `Block2: 0/1/SZX`、`Size2` 与 ETag；客户端用普通 GET 取剩余块 | `server/server.mbt` |
| Block2 重组 | 按块自身的 NUM×SIZE 定位，ETag 中途变化即判失败，绝不把两个表示的块拼在一起 | `blockwise/collect.mbt` |
| 缓存新鲜度 | 只存 `2.05` 且带载荷的响应，`Max-Age` 缺失按 60 秒，`Max-Age: 0` 不存；`2.03` 只刷新时间不换载荷 | `cache/cache.mbt` |
| hello 的版本字段 | DTLS 的 hello 里写 DTLS 1.2（`0xFEFD`），TLS 的写 TLS 1.2（`0x0303`）；两者共用同一套 handshake 编码，只有这个字段不同，写错时对端直接拒绝协商而不是报格式错 | `tls/handshake.mbt` |
| 随机数的角色顺序 | 密钥块派生永远按「client_random 在前」；服务端若按「自己的在前」传参，扩展开启时 master secret 一致、密钥块不一致，所有记录在解密时才失败 | `tls/session.mbt` |
| 扩展主密钥的截断点 | 转录哈希算到 ClientKeyExchange 为止（RFC 7627 §4）；早一步或晚一步都会得到另一把 master secret | `tls/session.mbt` |
| CCM 的 nonce 与 AAD | 4 字节固定 IV 拼 8 字节 explicit（epoch‖seq）成 12 字节 nonce；AAD 是 `seq‖type‖version‖length`，且 explicit 必须与记录上的序号相同 | `tls/record.mbt` |
| 空的重协商声明 | 每个 hello 都带空的 `renegotiation_info`（RFC 5746）；OpenSSL 不接受沉默的对端 | `tls/handshake.mbt` |
| DTLS Cookie | `HelloVerifyRequest` 不进转录、占消息序号 0；Cookie 是 HMAC-SHA-256 前 16 字节，服务器不为此分配任何状态 | `tls/dtls.mbt` |
| DTLS 重传 | flight 1 秒起倍增重发，重发时记录序号递增而握手序号不变，对端据此区分「重传」与「重放」 | `tls/dtls.mbt` |
| DTLS 重放窗口 | 32 位滑动窗口；序号落后 32 以上或已见过的记录直接丢弃，不再解密 | `tls/dtls.mbt` |
| 一记录一消息 | CoAP over DTLS 下每条记录恰好一条 CoAP 消息，所以解密结果按记录逐条交付，绝不拼接 | `udp/dtls_endpoint.mbt` |
| 握手先于 CSM | CoAP over TLS 上先完成 TLS 握手，再走 RFC 8323 的 CSM；两层握手顺序颠倒时，对端会把 CSM 当成明文帧 | `tcp/tls_endpoint.mbt` |

## 测试

```bash
moon test                    # wasm, the default target
moon test --target wasm-gc
moon test --target js
moon test --target native    # needs a C toolchain; opens real sockets
```

当前 173 个测试。161 个在 wasm / wasm-gc / js 三个后端各自全部通过；另外 12 个只在 native 上运行，因为它们真的要绑定端口、收发数据报或建立 TCP 连接。CI 在 ubuntu-latest 上逐条执行（`native` 用系统 gcc；`moonbitlang/async` 的 Windows 后端只支持 MSVC，所以本机 Windows 检出跑不了 native，这条命令以 CI 结果为准）。按包分布：

| 包 | 测试数 | 覆盖内容 |
|---|---|---|
| 根包（本文件的示例块） | 1 | 快速开始从包外编译并执行，签名一变就失败 |
| `wire` | 15 | 规范字节向量、选项排序、扩展字节边界、六类拒绝路径、300 例生成式往返 |
| `blockwise` | 18 | 块选项最小编码、600 字节分块上传、乱序/超大/超限拒绝、SZX 中途缩小 |
| `observe` | 8 | 注册语义、序号回绕、128 秒窗口、订阅表增删改 |
| `server` | 31 | 发现与过滤、未知资源、关键选项、分块收发、订阅与通知、重复 CON 去重、ETag 与条件请求、Size1 预检、RST 取消订阅、4.05 方法不允许 |
| `client` | 20 | 参数表、令牌匹配、空 ACK、RST、退避与放弃、247 秒独立响应超时、NSTART 排队、通知乱序丢弃、RST 与 `Observe: 1` 两种取消方式；另有 2 个黑盒测试只调用公开 API |
| `stream` | 15 | Figure 5 向量、8/16 位扩展长度、拆包、多帧、CSM 首帧违规、Ping/Pong 保活与失联、Release/Abort |
| `crypto` | 13 | FIPS 180-4 摘要、RFC 4231 HMAC、RFC 5869 HKDF、FIPS 197 AES、CCM 往返与篡改拒绝 |
| `tls` | 17 | PRF 与密钥块的独立向量、TLS/DTLS 记录保护、错误序号/内容类型/改动 tag 拒绝、双端握手、错误 PSK、扩展主密钥一致、Cookie 交换、flight 重传、错误 Cookie 拒绝、hello 的版本与扩展编码 |
| `oscore` | 12 | RFC 8613 附录 C 的 C.1–C.5、C.7、C.8 共 7 组官方向量、选项拒绝路径、重放窗口 |
| `cache` | 11 | Max-Age 新鲜与过期、缺省 60 秒、`Max-Age: 0` 不存、`2.03` 刷新、失败淘汰、按 peer 分键、LRU |
| `udp` | 5 | 回环 socket 上的 GET 往返；畸形数据报被丢弃后仍继续服务；6 KiB 表示经 24 个块取回并逐字节比对；DTLS 上的 GET 与握手计数；错误 PSK 无应答 |
| `tcp` | 7 | CSM 握手后 GET；未发 CSM 直接请求被 Abort；Ping 得到同 token 的 Pong；6 KiB 经 24 个块取回；一帧拆成两次写入仍能解码；TLS 握手后 GET；TLS 上错误 PSK 无应答 |

## 明确不做

以下内容不在本库范围内，不做隐式降级：

- **组播**（RFC 7390）：需要 IGMP/MLD 与地址族支持，属于传输层职责。
- **LwM2M 对象模型**：建立在 CoAP 之上的设备管理协议，独立选题。
- **RFC 8613 附录 C 的 C.6 向量**：未纳入测试向量集；请求侧同一代码路径已由 C.4 / C.5 覆盖，但没有该向量的独立断言。
- **BERT（RFC 8323 §6，SZX 7）**：只在可靠传输上启用，且规范明确「声明支持也不强制使用」。本库不做隐式降级：收到 SZX 7 直接按 `BertNotSupported` 返回 `4.02`，而不是当成 SZX 6 继续解析。
- **CoAP over WebSockets**：面向浏览器场景，当前生态需求不足。
- **Class I 选项的完整性保护**：RFC 8613 §4.1.2 明确「目前没有定义任何 Class I 选项」，因此 `aad_array` 的 `options` 字段恒为空。若将来注册了 Class I 选项，`oscore/message.mbt` 的 AAD 构造需要补上这一项，本库不会静默降级。
- **多上下文路由**：一个 `SecurityContext` 对应一对端点。`kid context` 的字段在编解码里已支持，但本库不维护「多个 context 按 kid 选择」的注册表，调用方需要自己按 kid 分派。
- **转发代理**：不做 CoAP-to-CoAP 代理（RFC 8613 §10）。本库只处理端点侧。
- **证书与公钥密钥交换**：`packages/tls` 只实现 PSK（RFC 4279）。没有 X.509、没有 RSA/ECDHE、没有 `CertificateRequest`；这三个都需要公钥运算与一套证书解析，本库的 `packages/crypto` 里没有，也不打算用「先把字节结构拼出来」的方式假装支持。要证书就换成别的实现，本库不会在协商时悄悄退回 PSK。
- **TLS 1.3 / DTLS 1.3**：只声明 1.2。1.3 的密钥调度、`EncryptedExtensions` 与记录层格式都不同，属于另一套实现；收到 1.3 的 ClientHello 时本库按 1.2 协商，若对端坚持 1.3 则握手失败，而不是降级到「看起来能用」。
- **会话恢复与重协商**：不发 `NewSessionTicket`，不认 `session_id`，不实现重协商。`renegotiation_info` 只作为「不支持重协商」的空声明出现。
- **其他密码套件**：只实现 `TLS_PSK_WITH_AES_128_CCM_8` 一套。AES-256、GCM、CCM（16 字节 tag）与 ECDHE-PSK 都不做，协商不到这一套就失败。

## 路线图

| 项 | 状态 |
|---|---|
| RFC 7252 消息与选项 | 完成 |
| RFC 7959 分块传输 | 完成 |
| RFC 7641 订阅通知 | 完成 |
| RFC 8323 TCP 与信令 | 完成（§3–§5）；§6 BERT 不做 |
| RFC 6690 资源发现 | 完成 |
| RFC 7252 §5.6 客户端缓存 | 完成：Max-Age 新鲜度、ETag 重验证、LRU 上限 |
| RFC 7967 No-Response | 完成：按响应类抑制，CON 仍回空 ACK |
| RFC 7959 §3.4 大表示订阅 | 完成：通知只带首块，其余由普通 GET 补齐 |
| RFC 7252 §4.7 NSTART 与 §4.8 传输参数 | 完成：重传退避、247 秒独立响应超时、单 CON 并发上限 |
| RFC 8323 连接生命周期 | 完成：CSM 首帧、Ping 保活、`Unresponsive` 判定、Release/Abort |
| RFC 8613 OSCORE | 完成：附录 C 的 C.1–C.5、C.7、C.8 共 7 组官方向量全部通过；限制见「明确不做」 |
| OSCORE + Observe 通知链 | 完成：通知自带 PIV，不重复 kid（附录 C.8） |
| 真实 UDP socket 适配器 | 完成：`packages/udp`，native 后端，3 个回环测试 + `cmd/udp-demo` |
| 真实 TCP socket 适配器 | 完成：`packages/tcp`，native 后端，5 个回环测试 + `cmd/tcp-interop` |
| TLS 1.2 / DTLS 1.2（PSK） | 完成：`packages/tls`，`TLS_PSK_WITH_AES_128_CCM_8` 一套；没有证书与 DH，见「明确不做」 |
| CoAP over TLS / over DTLS 端点 | 完成：`packages/tcp/tls_endpoint.mbt` 与 `packages/udp/dtls_endpoint.mbt`，各 2 个 native 测试 |
| 与 aiocoap 的双向互通 | 完成：CI 每次运行都做两个方向，GET 与 POST 均通过 |

## 安全

漏洞报告渠道（GitHub 私密安全通告，邮箱备用）、支持范围、哪些是设计边界而非缺陷，以及采用前应当知道的强度边界，见 [`SECURITY.md`](SECURITY.md)。

本库没有做过安全审计。与规范逐值一致、与三个实现互通，说明的是「符合规范」，不是「没有侧信道」。

## 许可

项目代码采用 Apache-2.0，见 `LICENSE`。

例外写在 [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md)：四组从 IETF 文档复制的值按 IETF Trust 的 Revised BSD License 分发，不适用 Apache-2.0。

| 文件 | 来源 | 复制的内容 |
|---|---|---|
| `packages/oscore/oscore_wbtest.mbt` | RFC 8613（2019） | 附录 C 的 C.1–C.5、C.7、C.8（`cmd/demo` 另复用 C.1 的主密钥与盐作输入） |
| `packages/crypto/crypto_wbtest.mbt` | RFC 5869（2010） | 附录 A.1 的 IKM、salt、info、L、PRK、OKM |
| `packages/crypto/crypto_wbtest.mbt` | RFC 4231（2005） | 用例 2 与 6 的 key、data、HMAC-SHA-256 值 |
| `packages/stream/stream_wbtest.mbt` | RFC 8323（2018） | 图 5 的帧 `01 43 7f`，断言为 `01437f` |

依据是 IETF Trust 对「Code Components」的定义——ABNF 定义、ASN.1 模块与结构、MIB 与 PIB 模块、TLS 表述语法、XDR、XML 模式与 DTD 与 RelaxNG、**tables of values**、classical programming code、YANG、JSON、CBOR（[Code Components 3.0](https://trustee.ietf.org/documents/trust-legal-provisions/code-components-list-3/)，2009-04-23 生效）。四份文档的三份（RFC 5869、RFC 8323、RFC 8613）在正文里写明「Code Components extracted from this document must include … as described in Section 4.e of the Trust Legal Provisions」；RFC 5869 出版时在效的是 TLP 4.0（2009-12-28 生效、2015-03-25 废止），RFC 8613 与 RFC 8323 出版时在效的是 TLP 5.0（2015-03-25 生效），两版小节编号相同——§4.c 是许可正文、§4.e 允许「BSD 正文」或「§6.d 图例」择一，§4.b 只是说明哪些文本算 Code Component。RFC 4231（2005）早于 TLP，正文没有这句话，因此它的 2005 年版权声明按原文复制，并叠加同一套 Revised BSD 条件。

TLP 允许「完整许可正文」或「§6.d 简短通知」二者择一，这里两者都在：完整正文、四份文档各自的版权行、三项条件与免责声明在 `THIRD-PARTY-NOTICES.md`，§6.d 图例原文在三个测试文件的头部。两处的版权行措辞不同，但都是 Trust 自己的原文：文档所印、也是再分发条件要求保留的那一行是「…identified as the document authors」；§4.c 的许可正文与 §6.d 的图例写作「…identified as authors of the code」。声明文件把两种措辞各归其位并说明区别。RFC 5869、RFC 8323 与 RFC 8613 里印的是 "Simplified BSD License"，那是出版时的措辞；IETF Trust 已于 2021-09-21 更正为 Revised BSD，并说明许可正文自始即为此文本、未作改动。

不属于这四组的部分（本实现自编码的 RFC 7252 报文字节、NIST FIPS 197 / 180-4 的向量、本地计算的 TLS PRF 向量）在声明文件的 Scope 一节逐条写明来源。
