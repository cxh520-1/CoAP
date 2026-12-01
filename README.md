# coap

纯 MoonBit 实现的 CoAP 协议栈：消息编解码、分块传输、资源订阅、CoAP over TCP 与服务器/客户端状态机。核心逻辑全部 Sans-IO，不依赖任何系统调用，因此同一份协议代码可以跑在 UDP 之上、跑在 TCP 之上，也可以在没有网络的情况下被单元测试完整驱动。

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
| `packages/server` | 资源树、分发、发现 | 否 |
| `packages/client` | 重传、令牌匹配、独立响应 | 否 |
| `packages/stream` | RFC 8323 帧与信令 | 否 |
| 使用方 | 收字节、调 `handle` / `tick`、发字节 | 是 |

收益是可验证性：本仓库 67 个测试全部不依赖网络，其中包含「丢包后重传」「分块乱序被拒」「订阅序号回绕」这类只有靠状态注入才能稳定复现的场景。

生成式测试是其中一例：`packages/wire/generative_wbtest.mbt` 用固定种子随机构造 300 条报文，选项值长度只取 0/12/13/14/268/269 这些扩展字节的边界，校验「编码→解码→再编码」三步的字节完全一致。种子固定，失败可复现。

## 包结构

```
packages/wire         RFC 7252 §3      Code / CoapOption / Message 编解码
packages/blockwise    RFC 7959         Block 选项、Block1 重组、Block2 切片
packages/observe      RFC 7641         Observe 选项、序号新鲜度、订阅表
packages/server       —               资源树、CoRE Link Format、分发规则
packages/client       —               消息 ID / 令牌分配、重传、响应匹配
packages/stream       RFC 8323         TCP 帧、CSM / Ping / Pong / Release / Abort
cmd/demo              —               完整会话的报文轨迹演示
```

依赖方向是单向的：`wire` 无内部依赖，`blockwise` / `observe` 只依赖 `wire`，`server` / `client` 组合前三者，`stream` 只依赖 `wire`。

## 运行演示

```bash
moon run cmd/demo
```

演示在一个进程内跑完六段真实会话，每段都打印线上字节：

```
=== 2. GET with a block-wise download of a 6 KiB representation ===
  block 0: 1024 bytes, more=true              | 6445000100000001c12ab10e521800ff...
  block 5: 1024 bytes, more=false             | 6445000600000006c12ab156521800ff...
  reassembled 6144 bytes, checksum 96021, expected 96021

=== 3. Block1 upload of a 1500 byte configuration ===
  block 0 (512 bytes) -> 2.31 Continue    | 625f61007701d10e05
  block 2 (476 bytes) -> 2.04 Changed     | 624461027701ff73746f7265642031353030206279746573

=== 4. Observe: register, then two notifications ===
C->S CON mid=7 GET tok=00000007 path=/sensors/temp          | 4401000700000007605773656e736f72730474656d70
S->C ACK mid=7 2.05 Content tok=00000007                    | 64450007000000076060ff32312e352043
S->C NON mid=28673 2.05 Content tok=00000007                | 54457001000000076101ff32322e352043
```

`cmd/demo` 覆盖发现、分块下载、分块上传、订阅、丢包重传、TCP 帧六个场景，可直接录制为演示视频。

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

## 测试

```bash
moon test
```

当前 68 个测试，按包分布：

| 包 | 测试数 | 覆盖内容 |
|---|---|---|
| `wire` | 15 | 规范字节向量、选项排序、扩展字节边界、六类拒绝路径、300 例生成式往返 |
| `blockwise` | 12 | 块选项最小编码、600 字节分块上传、乱序/超大/超限拒绝、SZX 中途缩小 |
| `observe` | 8 | 注册语义、序号回绕、128 秒窗口、订阅表增删改 |
| `server` | 14 | 发现、未知资源、关键选项、分块收发、订阅与通知 |
| `client` | 9 | 参数表、令牌匹配、空 ACK、RST、退避与放弃 |
| `stream` | 10 | Figure 5 向量、8/16 位扩展长度、拆包、多帧、CSM、Ping/Pong |

## 明确不做

以下内容不在本库范围内，不做隐式降级：

- **DTLS 1.2 承载**（RFC 7252 §9）：传输层安全应在 socket 层解决，本库不内置 DTLS 握手。
- **组播**（RFC 7390）：需要 IGMP/MLD 与地址族支持，属于传输层职责。
- **LwM2M 对象模型**：建立在 CoAP 之上的设备管理协议，独立选题。
- **CoAP over WebSockets**：面向浏览器场景，当前生态需求不足。
- **OSCORE**（RFC 8613）：本版不含。端到端加密会引入 AES-CCM 与密钥派生，需要独立验证，不与协议编解码混在同一个版本里发布。

## 路线图

| 项 | 状态 |
|---|---|
| RFC 7252 消息与选项 | 完成 |
| RFC 7959 分块传输 | 完成 |
| RFC 7641 订阅通知 | 完成 |
| RFC 8323 TCP 与信令 | 完成 |
| RFC 6690 资源发现 | 完成 |
| RFC 8613 OSCORE | 未开始，本版不含（见「明确不做」） |
| 真实 UDP socket 适配器 | 待定，取决于 MoonBit 异步运行时成熟度 |

## 许可

Apache-2.0，见 `LICENSE`。
