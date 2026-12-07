# CoAP 项目申报书

**项目定位：** MoonBit 物联网协议栈 / 设备接入与网关基础设施
**参赛者：** 曹显灏　　**身份：** 个人开发者　　**联系电话：** 18894776513（邮箱 3856909365@qq.com）
**GitHub：** [cxh520-1](https://github.com/cxh520-1)　　**项目仓库：** [https://github.com/cxh520-1/CoAP](https://github.com/cxh520-1/CoAP)　　**开源协议：** Apache-2.0

## 生态定位：补齐「报文能解」到「设备能长期在线」的断层

CoAP 的难点不在单个报文的编解码，而在长期正确性：confirmable 消息要按规范给定的数值退避重传，重复的 CON 不能让业务再执行一次；空 ACK 之后可能永远等不到独立响应；订阅的新旧必须在 24 位序号回绕处判对；TCP 承载下 socket 不报错也不等于对端还活着；分块的偏移只能信选项里的 NUM，靠累计计数推断就会在跳号时错位；OSCORE 的 nonce 与 AAD 差一个字节位置，结果就是「自己能解开、对端解不开」。MoonBit 目前没有承接这些语义的原生库：直接绑 C 的 libcoap 无法在 MoonBit 内组合与调试，只封装 HTTP 又要把重试、去重、订阅重新实现一遍。

成熟参照是 C 的 libcoap、Java 的 Californium 与 Python 的 aiocoap，它们都不能作为 MoonBit 包直接组合。优势不在 API 数量，而在 MoonBit 原生组合、sans-IO 下故障可复现，以及每个故障点都有测试钉住。

Mooncakes 上已有一个 MoonBit 原生 CoAP 库 `sujy123456/mooncoap@0.1.1`（2026-10-04 发布，截至 2026-12-05 为 192 次下载）。差异必须逐项写明，否则「又写了一个 CoAP」就是重复劳动：

| 维度 | `sujy123456/mooncoap@0.1.1`（README 自述 + 0.1.1 源码检索确认） | 本项目 v0.1（本仓库代码与 CI 实测） |
|---|---|---|
| 规范范围 | RFC 7252 单播子集 + RFC 6690 | RFC 7252 + 6690 + 7959 + 7641 + 8323 + 8613 + 7967，另加 RFC 5246 / 6347（TLS 1.2 与 DTLS 1.2，仅 PSK） |
| 分块 RFC 7959 | 声明不支持 | Block1 重组、Block2 切片、Size1 预检回 `4.13`、`4.08` 回带期望块号 |
| 订阅 RFC 7641 | 声明不支持 | 订阅表、24 位序号回绕 + 128 秒窗口、RST 与 `Observe: 1` 两种取消 |
| TCP 承载 RFC 8323 | 声明不支持 | 三段扩展长度分帧、CSM 首帧强制、Ping/Pong 保活、Release/Abort |
| 端到端加密 RFC 8613 | 声明不支持，README 自述「无加密与认证」 | OSCORE 封装，自带 SHA-256 / HMAC / HKDF / AES-128 / CCM，附录 C 7 组向量 |
| socket 层 | 自带 native UDP（依赖 `moonbitlang/async`），默认 native 目标 | `packages/udp` 与 `packages/tcp` 分别提供 native UDP 与 TCP 端点；协议核心仍是 sans-IO，wasm / wasm-gc / js 三后端照常构建 |
| 响应缓存 | LRU + Max-Age + `2.03` 重验证 | 同样实现（`cache` 包）：Max-Age 新鲜度、`2.03` 只刷新时间不换载荷、失败淘汰、按 peer 分键，另有 LRU 上限 |
| 内容协商 | `Accept` 支持单表示，不做编码转换 | 声明格式与 `Accept` 比对，不符回 `4.06` |
| 响应类抑制 RFC 7967 | 未实现（选项 258 未在选项表登记） | `No-Response` 按 2.xx / 4.xx / 5.xx 位图抑制，CON 请求仍回空 ACK 以免重传 |
| 传输层安全 | `PROTOCOL_MATRIX.md` 自述 `DTLS/OSCORE \| 不支持` | `packages/tls`：TLS 1.2 与 DTLS 1.2，PSK 与 `TLS_PSK_WITH_AES_128_CCM_8`，自实现 PRF、密钥块、AEAD 记录、Cookie 交换与 flight 重传；CoAP over TLS / over DTLS 各有一个真实 socket 端点 |
| 大表示订阅 RFC 7959 §3.4 | 结构上不可能：无 Observe 也无 Blockwise | 通知只带首块 + `Block2: 0/1/SZX` + `Size2` + ETag，其余块由普通 GET 补齐，ETag 中途变化即判失败 |
| 外部互通 | 有 aiocoap 双向互通脚本 | 有：aiocoap 0.4.17（TCP 双向）、OpenSSL 3.5.5（TLS 双向；DTLS 由它的 `s_client` 当客户端，另一方向交给 libcoap 的 OpenSSL 后端）、libcoap 4.3.4（明文 UDP 与 DTLS 各双向），四组脚本都在 CI 里每次重跑 |

被 RFC 本身决定的部分——编解码、退避、NSTART、去重、ETag、缓存、发现——两者行为必然接近，这不是相似实现，而是同一份规范的两个切面。真正的分界是：本项目把对方明确排除的五块（分块、订阅、TCP 承载、OSCORE、DTLS）做成主体，并为此自带密码学原语；这四块叠加之后出现的能力，对方结构上没有——6 KiB 表示被订阅时，通知只带第一块，客户端用普通 GET 补完余下块并按 ETag 校验是否同一版本（RFC 7959 §3.4），没有 Observe 和 Blockwise 就无从实现。两边曾经各有一处对方没有的东西：对方有 native socket 与 aiocoap 互通，本项目有七份 RFC 的覆盖。这两处本版都补上了——`packages/udp` / `packages/tcp` 提供真实端点，`cmd/tcp-interop` 与 aiocoap 双向握手（GET 与 POST 均通过，记录见仓库 `docs/interop.txt`）。第三处是传输层安全：对方 `PROTOCOL_MATRIX.md` 把 `DTLS/OSCORE` 并列写成「不支持」，而本版两者都实现了；`packages/tls` 的 TLS 1.2 与 DTLS 1.2 不是只与自己的另一端握手，它和 OpenSSL 3.5.5 协商到同一个套件、和 libcoap 4.3.4 互换 `coaps://` 报文（记录见 `docs/interop-secure.txt`）。差距回到协议覆盖本身。

「不支持」不是转述它的文档：我克隆 0.1.1 源码（HEAD `2668648`）逐项检索过——已知选项表（`options.mbt`）只登记 1 / 3 / 4 / 5 / 7 / 8 / 11 / 12 / 14 / 15 / 17 / 35 / 39 / 60 十四项，没有 6（Observe）、9（OSCORE）、23（Block2）、27（Block1），未登记的关键选项（奇数编号）一律以 `Unsupported("unknown critical option")` 拒绝（`validate_options` 的每个调用点都传空的支持表）；全仓库检索不到 Blockwise 状态、RFC 7641 的订阅逻辑（14 处 `observe` 全是 `observe_time` 这类读时钟的内部方法）、`CSM` / `Ping` / `Pong` 信令，也没有 `AES` / `HMAC` / `HKDF` 任何对称密码实现，更没有 DTLS 的记录层。规模上库部分是根包加 `udp/` 子包（另有 `cmd/` 与 `examples/` 驱动）、60 个测试块（57 个 `test` 加 3 个 `async test`）、默认 `preferred_target = "native"`；本项目 12 个包、173 个测试：161 个在 wasm / wasm-gc / js 三后端各自全通过，12 个只有 native 能跑（5 个 UDP、7 个 TCP，其中 2 个要先完成 TLS 握手、2 个要先完成 DTLS 握手），native 那一轮跑全部 173 个。

## 交付范围：以一条可验收的设备会话为边界

v0.1 交付 12 个包：`wire`（报文与选项）、`blockwise`（分块与 Block2 重组）、`observe`（订阅）、`cache`（客户端缓存）、`server`（资源树与分发）、`client`（重传与匹配）、`stream`（TCP 帧与信令）、`crypto`（SHA-256 / HMAC / HKDF / AES-128 / AES-CCM）、`oscore`（端到端保护）、`tls`（TLS 1.2 与 DTLS 1.2 的 PSK 记录层与握手）、`udp`（native UDP 端点，明文与 DTLS 两套）、`tcp`（native TCP 端点，明文与 TLS 两套，含 CSM 握手、流式分帧与连接生命周期）。验收边界是一条完整会话：发现 → 带 ETag 的 GET 并分块下载 6 KiB → 1500 字节分块上传 → 订阅与两条通知 → 丢包重传 → TCP 承载 → CSM 保活 → CSM 首帧违规被拒 → OSCORE 加解密 → 缓存过期后以 `2.03 Valid` 重验证 → 6 KiB 表示被订阅时的分块通知与补齐，`cmd/demo` 把它跑成 11 段并打印线上字节；同一套协议再由 `cmd/udp-demo` 在真实回环 socket 上跑一遍——一次 GET 加一次 24 块的 6 KiB 下载，末尾打印 socket 收到与应答的数据报数；`cmd/tcp-interop` 再换一个实现跑两个方向——本项目做客户端连 aiocoap、做服务端等 aiocoap 来连，各自完成一次 GET 与一次 POST；`cmd/secure-interop` 与 OpenSSL 3.5.5 双向握手（TLS 两个方向、DTLS 由它的客户端当裁判），`cmd/udp-interop` 与 libcoap 4.3.4 在明文 UDP 与 `coaps://` 上各跑双向。

本版不做 CoAP over WebSockets，不做 BERT（SZX 7 收到即回 `4.02`）、组播、LwM2M 对象模型、转发代理与多上下文路由；UDP / TCP / TLS / DTLS 四种承载都有真实端点。传输层安全只做 PSK：没有证书、没有 DH / ECDHE，也只实现 `TLS_PSK_WITH_AES_128_CCM_8` 一套套件（含 8 字节 tag），TLS 1.3、会话恢复与其他套件不在范围内，收到 1.3 的 ClientHello 不降级。跨实现互通做了 aiocoap（TCP，双向）、OpenSSL（TLS 双向、DTLS 由它的客户端做一端）、libcoap（明文 UDP 与 DTLS 各双向），真实硬件仍未验证，所以「与任何实现互通」这个更宽的说法仍然不成立。RFC 8613 附录 C 有 8 组官方向量，其中 C.1–C.5、C.7、C.8 已作为断言，C.6 未纳入，不按「全部通过」表述。

## 实现路径：先固定字节，再固定状态

常见路径是照着 RFC 写出一个能收发的最小实现，再逐个补特性。我选择先用规范里印出来的字节把编码钉死，再让状态长在上面：`wire` 先固定选项的 13/14 转义（边界 12/13、268/269）、载荷标记与五类拒绝路径（载荷标记后无载荷、保留 TKL、版本不是 1、空消息带体、截断的选项值）；`blockwise`、`observe` 只加状态、不改编码；`server` 与 `client` 在此之上做分发与交换；`stream` 复用同一套选项编码，只把长度与 TKL 合成首字节、去掉版本与 Message ID；`oscore` 最后接入，因为它要改写外层 Code 与选项。`tls` 排在这条链的末端，因为它要用 `crypto` 的 AES-CCM 与 HMAC-SHA-256，而对上层只提供一条字节管道——CoAP 的代码一行都不用为它改：`Server::handle_reliable` 在 TLS 上照旧、`Server::handle_wire` 在 DTLS 上照旧，变的只是记录层。

关键不变量是：Block1 的跳号判断只信选项里的 NUM 与已收字节数，Block2 重组同样只认块自身偏移、且 ETag 一变就作废；缓存只存 `2.05` 且 `Max-Age > 0` 的响应，`2.03` 只刷新时间不换载荷；`No-Response` 抑制的是响应本身，CON 请求的空 ACK 仍然要发；订阅比较用 `(V1 < V2 且 V2−V1 < 2^23) 或 (V1 > V2 且 V1−V2 > 2^23)`，并保留「距上次接收超过 128 秒」的豁免；TCP 上第一条不是 CSM 的应用报文一律判违规并 Abort；OSCORE 的派生标签必须是 `"Key"` / `"IV"`，nonce 里标识符右对齐 7 字节、部分 IV 右对齐 5 字节；DTLS 的 hello 里版本字段必须写 `0xFEFD`（TLS 写 `0x0303`），两者共用同一套 handshake 编码、只有这一处不同，写错时对端直接拒绝协商而不是报格式错；每条 DTLS 记录恰好携带一条 CoAP 消息，解密结果按记录逐条交付、绝不拼接。

协议核心为 sans-IO：不打开套接字、不持有时钟，把「该做什么」变成返回值——`Retransmit`、`TimedOut`、`Send`、`ProtocolViolation`——由调用方执行；TCP 端点的连接健康则是另一类输出，`Health` 枚举的 `Unresponsive` 表示 Ping 超时、连接按半开处理，不是动作而是状态。`packages/udp` 与 `packages/tcp` 是最外层的默认执行者，它们只做「收字节、看返回值、发字节」，状态机一行没动；TCP 端点额外承担 CSM 握手与连接生命周期，因为 RFC 8323 把这两件事放在传输边界上。丢包、空 ACK 后不回、TCP 半开这些故障因此可以确定复现，不必等真实网络凑巧出现。一次 GET 的字节也是这样固定的：请求 `44 01 00 07 00 00 00 07 B7 73 65 6E 73 6F 72 73 04 74 65 6D 70`，响应 `64 45 00 07 00 00 00 07 44 58 87 CF 3F 80 FF 32 31 2E 35 20 43`；其中 `B7` 是 delta 11、长度 7 的 Uri-Path `sensors`，`04` 是 delta 0、长度 4 的 `temp`，`44` 起是选项 4（ETag）、长度 4，值 `58 87 CF 3F` 即 `21.5 C` 的 SHA-256 前 4 字节，`80` 是从选项 4 起 delta 8 的 Content-Format 0（text/plain）。

## 当前基础、验收与维护

截至 2026 年 12 月 5 日，上述 12 个包均已实现：15876 行 MoonBit 源码（库 10786 行、演示与互通驱动 1178 行、测试 3912 行；按排除空行与注释的口径计，有效代码 11624 行，其中库 7447 行），173 项测试：161 项在 wasm、wasm-gc、js 三个后端各自全部通过；另有 12 项只有 native 能跑——它们要绑定真实 socket（5 项 UDP、7 项 TCP，其中 2 项要先穿过 TLS 握手、2 项要先穿过 DTLS 握手），native 那一轮跑的是全部 173 项。CI 覆盖 fmt 检查、`check --deny-warn`（默认目标与 native 各一次）、三后端 test、native test、两个回环 demo、四组跨实现互通的构建与运行：aiocoap 0.4.17（TCP 双向）、OpenSSL 3.5.5（TLS 双向、DTLS 由它的 `s_client` 做客户端）、libcoap 4.3.4（明文 UDP 与 `coaps://` 各双向）。验收不靠自述：规范附录的字面字节写成断言，编解码往返用 300 例伪随机报文覆盖，`docs/demo.txt` 与 `docs/demo-udp.txt` 是两次 `moon run` 的真实输出（后者由 CI 逐字节比对，只有临时端口归一），`docs/interop.txt` 是与 aiocoap 两个方向的握手记录、`docs/interop-secure.txt` 是与 OpenSSL 和 libcoap 的记录（CI 每次重跑并断言状态码、载荷与握手计数），README 的快速开始本身就是一个被 `moon test` 执行的测试（公开签名一改就编译失败），另有一个测试把上面那对请求/响应字节钉死，改动代码就会红。TLS 互通有一个只为测试存在的开关：`TLS_PSK_WITH_AES_128_CCM_8` 的 tag 只有 8 字节，OpenSSL 默认安全等级（2）把它按 64 位强度剔除，两端因此显式要求 `@SECLEVEL=0`——这是测试配置，不是对套件的推荐，装到设备上应换 16 字节 tag 的套件。真实设备互通、证书与 DH 类密钥交换、TLS 1.3 与 LwM2M 仍属后续范围，本版不声称已验证。native 后端在 CI 的 Ubuntu 上运行（系统 gcc；`moonbitlang/async` 的 Windows 实现只支持 MSVC，本机 Windows 检出跑不了 native），所以 native 的结论以 CI 记录为准，不是本机自述。项目为原创、非移植，采用 Apache-2.0，以真实提交公开开发。唯一的例外写在仓库根的 `THIRD-PARTY-NOTICES.md`：`packages/oscore/oscore_wbtest.mbt` 里 RFC 8613 附录 C 的测试向量属于从该文档提取的 Code Components，依 IETF Trust Legal Provisions（TLP 5）§4.c 按 Revised BSD License 分发，该文件同时带有 §6.d 通知，完整正文、版权声明、条件与免责声明随仓库分发。开发过程使用 AI 辅助起草代码、比对规范条文与枚举测试；范围取舍、验收标准与发布由我负责。
