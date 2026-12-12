# CoAP 项目申报书

**项目定位：** MoonBit 物联网协议栈 / 设备接入与网关基础设施
**参赛者：** 曹显灏　　**身份：** 个人开发者　　**联系电话：** 18894776513（邮箱 3856909365@qq.com）
**GitHub：** [cxh520-1](https://github.com/cxh520-1)　　**项目仓库：** [https://github.com/cxh520-1/CoAP](https://github.com/cxh520-1/CoAP)　　**开源协议：** Apache-2.0

## 生态定位：补齐「报文能解」到「设备能长期在线」的断层

CoAP 的难点不在单个报文的编解码，而在长期正确性：confirmable 消息要按规范给定的数值退避重传，重复的 CON 不能让业务再执行一次；空 ACK 之后可能永远等不到独立响应；订阅的新旧必须在 24 位序号回绕处判对；TCP 承载下 socket 不报错也不等于对端还活着；分块的偏移只能信选项里的 NUM，靠累计计数推断就会在跳号时错位；OSCORE 的 nonce 与 AAD 差一个字节位置，结果就是「自己能解开、对端解不开」。这些语义目前在 MoonBit 生态里还没有对应的原生实现：已发布的 MoonBit CoAP 库覆盖 RFC 7252 单播子集（见下表），直接绑 C 的 libcoap 无法在 MoonBit 内组合与调试，只封装 HTTP 又要把重试、去重、订阅重新实现一遍。

成熟参照是 C 的 libcoap、Java 的 Californium 与 Python 的 aiocoap，它们都不能作为 MoonBit 包直接组合。优势不在 API 数量，而在 MoonBit 原生组合、sans-IO 下故障可复现，以及每个故障点都有测试钉住。

Mooncakes 上已有一个 MoonBit 原生 CoAP 库 `sujy123456/mooncoap@0.1.1`（2026-10-04 发布，截至 2026-12-05 为 192 次下载）。下面按维度列出两者在覆盖范围上的差异：左列取自该实现 README 的「支持范围」与仓库内的 `PROTOCOL_MATRIX.md`（`moon view`，2026-12-04），右列由本仓库代码与 CI 支撑。表只陈述范围，不评价该实现。

| 维度 | `sujy123456/mooncoap@0.1.1`（其自述） | 本项目 v0.1（本仓库代码与 CI 实测） |
|---|---|---|
| 规范范围 | RFC 7252 单播子集 + RFC 6690 | RFC 7252 + 6690 + 7959 + 7641 + 8323 + 8613 + 7967，另加 RFC 5246 / 6347（TLS 1.2 与 DTLS 1.2，仅 PSK） |
| 分块 RFC 7959 | 不在其范围内 | Block1 重组、Block2 切片、Size1 预检回 `4.13`、`4.08` 回带期望块号 |
| 订阅 RFC 7641 | 不在其范围内 | 订阅表、24 位序号回绕 + 128 秒窗口、RST 与 `Observe: 1` 两种取消 |
| TCP 承载 RFC 8323 | 不在其范围内 | 三段扩展长度分帧、CSM 首帧强制、Ping/Pong 保活、Release/Abort |
| 端到端加密 RFC 8613 | 不在其范围内；README 自述「无加密与认证」 | OSCORE 封装，自带 SHA-256 / HMAC / HKDF / AES-128 / CCM，附录 C 7 组向量 |
| socket 层 | 自带 native UDP（依赖 `moonbitlang/async`），默认 native 目标 | `packages/udp` 与 `packages/tcp` 分别提供 native UDP 与 TCP 端点；协议核心仍是 sans-IO，wasm / wasm-gc / js 三后端照常构建 |
| 响应缓存 | LRU + Max-Age + `2.03` 重验证 | 同样实现（`cache` 包）：Max-Age 新鲜度、`2.03` 只刷新时间不换载荷、失败淘汰、按 peer 分键，另有 LRU 上限 |
| 内容协商 | 支持 `Accept`（README 列入资源能力） | 声明格式与 `Accept` 比对，不符回 `4.06`，不做编码转换 |
| 响应类抑制 RFC 7967 | 其 README 未列选项 258 | `No-Response` 按 2.xx / 4.xx / 5.xx 位图抑制，CON 请求仍回空 ACK 以免重传 |
| 传输层安全 | `PROTOCOL_MATRIX.md` 记为不支持 | `packages/tls`：TLS 1.2 与 DTLS 1.2，PSK 与 `TLS_PSK_WITH_AES_128_CCM_8`，自实现 PRF、密钥块、AEAD 记录、Cookie 交换与 flight 重传；CoAP over TLS / over DTLS 各有一个真实 socket 端点 |
| 大表示订阅 RFC 7959 §3.4 | 其范围不含 Observe 与 Blockwise | 通知只带首块 + `Block2: 0/1/SZX` + `Size2` + ETag，其余块由普通 GET 补齐，ETag 中途变化即判失败 |
| 外部互通 | 有 aiocoap 双向互通脚本 | aiocoap 0.4.17（TCP 双向）、OpenSSL 3.5.5（TLS 双向；DTLS 由它的 `s_client` 当客户端，另一端由 libcoap 的 OpenSSL 后端承担）、libcoap 4.3.4（明文 UDP 与 DTLS 各双向），四组脚本在 CI 里每次重跑 |

被 RFC 本身决定的部分——编解码、退避、NSTART、去重、ETag、缓存、发现——两者行为接近，因为那是同一份规范的两处落点。差异在覆盖范围：本项目把分块、订阅、TCP 承载、OSCORE 与 DTLS 五块纳入主体，并为此自带对称密码原语。这五块叠加后才有的一项能力——6 KiB 表示被订阅时，通知只带第一块，客户端用普通 GET 补完余下块并按 ETag 校验是否为同一版本（RFC 7959 §3.4）——依赖 Observe 与 Blockwise 同时存在，因此只在同时覆盖这两项的实现里成立。本项目的互通记录见仓库 `docs/interop.txt` 与 `docs/interop-secure.txt`。

右列的规模：12 个包、173 个测试，161 个在 wasm / wasm-gc / js 三后端各自全通过，12 个只有 native 能跑（5 个 UDP、7 个 TCP，其中 2 个要先完成 TLS 握手、2 个要先完成 DTLS 握手）。

## 交付范围：以一条可验收的设备会话为边界

v0.1 交付 12 个包：`wire`（报文与选项）、`blockwise`（分块与 Block2 重组）、`observe`（订阅）、`cache`（客户端缓存）、`server`（资源树与分发）、`client`（重传与匹配）、`stream`（TCP 帧与信令）、`crypto`（SHA-256 / HMAC / HKDF / AES-128 / AES-CCM）、`oscore`（端到端保护）、`tls`（TLS 1.2 与 DTLS 1.2 的 PSK 记录层与握手）、`udp`（native UDP 端点，明文与 DTLS 两套）、`tcp`（native TCP 端点，明文与 TLS 两套，含 CSM 握手、流式分帧与连接生命周期）。验收边界是一条完整会话：发现 → 带 ETag 的 GET 并分块下载 6 KiB → 1500 字节分块上传 → 订阅与两条通知 → 丢包重传 → TCP 承载 → CSM 保活 → CSM 首帧违规被拒 → OSCORE 加解密 → 缓存过期后以 `2.03 Valid` 重验证 → 6 KiB 表示被订阅时的分块通知与补齐，`cmd/demo` 把它跑成 11 段并打印线上字节；同一套协议再由 `cmd/udp-demo` 在真实回环 socket 上跑一遍——一次 GET 加一次 24 块的 6 KiB 下载，末尾打印 socket 收到与应答的数据报数；`cmd/tcp-interop` 再换一个实现跑两个方向——本项目做客户端连 aiocoap、做服务端等 aiocoap 来连，各自完成一次 GET 与一次 POST；`cmd/secure-interop` 与 OpenSSL 3.5.5 双向握手（TLS 两个方向、DTLS 由它的客户端当裁判），`cmd/udp-interop` 与 libcoap 4.3.4 在明文 UDP 与 `coaps://` 上各跑双向。

本版不做 CoAP over WebSockets，不做 BERT（SZX 7 收到即回 `4.02`）、组播、LwM2M 对象模型、转发代理与多上下文路由；UDP / TCP / TLS / DTLS 四种承载都有真实端点。传输层安全只做 PSK：没有证书、没有 DH / ECDHE，也只实现 `TLS_PSK_WITH_AES_128_CCM_8` 一套套件（含 8 字节 tag），TLS 1.3、会话恢复与其他套件不在范围内，收到 1.3 的 ClientHello 不降级。跨实现互通做了 aiocoap（TCP，双向）、OpenSSL（TLS 双向、DTLS 由它的客户端做一端）、libcoap（明文 UDP 与 DTLS 各双向），真实硬件仍未验证，所以「与任何实现互通」这个更宽的说法仍然不成立。RFC 8613 附录 C 有 8 组官方向量，其中 C.1–C.5、C.7、C.8 已作为断言，C.6 未纳入，不按「全部通过」表述。

## 实现路径：先固定字节，再固定状态

常见路径是照着 RFC 写出一个能收发的最小实现，再逐个补特性。我选择先用规范里印出来的字节把编码钉死，再让状态长在上面：`wire` 先固定选项的 13/14 转义（边界 12/13、268/269）、载荷标记与五类拒绝路径（载荷标记后无载荷、保留 TKL、版本不是 1、空消息带体、截断的选项值）；`blockwise`、`observe` 只加状态、不改编码；`server` 与 `client` 在此之上做分发与交换；`stream` 复用同一套选项编码，只把长度与 TKL 合成首字节、去掉版本与 Message ID；`oscore` 最后接入，因为它要改写外层 Code 与选项。`tls` 排在这条链的末端，因为它要用 `crypto` 的 AES-CCM 与 HMAC-SHA-256，而对上层只提供一条字节管道——CoAP 的代码一行都不用为它改：`Server::handle_reliable` 在 TLS 上照旧、`Server::handle_wire` 在 DTLS 上照旧，变的只是记录层。

关键不变量是：Block1 的跳号判断只信选项里的 NUM 与已收字节数，Block2 重组同样只认块自身偏移、且 ETag 一变就作废；缓存只存 `2.05` 且 `Max-Age > 0` 的响应，`2.03` 只刷新时间不换载荷；`No-Response` 抑制的是响应本身，CON 请求的空 ACK 仍然要发；订阅比较用 `(V1 < V2 且 V2−V1 < 2^23) 或 (V1 > V2 且 V1−V2 > 2^23)`，并保留「距上次接收超过 128 秒」的豁免；TCP 上第一条不是 CSM 的应用报文一律判违规并 Abort；OSCORE 的派生标签必须是 `"Key"` / `"IV"`，nonce 里标识符右对齐 7 字节、部分 IV 右对齐 5 字节；DTLS 的 hello 里版本字段必须写 `0xFEFD`（TLS 写 `0x0303`），两者共用同一套 handshake 编码、只有这一处不同，写错时对端直接拒绝协商而不是报格式错；每条 DTLS 记录恰好携带一条 CoAP 消息，解密结果按记录逐条交付、绝不拼接。

协议核心为 sans-IO：不打开套接字、不持有时钟，把「该做什么」变成返回值——`Retransmit`、`TimedOut`、`Send`、`ProtocolViolation`——由调用方执行；TCP 端点的连接健康则是另一类输出，`Health` 枚举的 `Unresponsive` 表示 Ping 超时、连接按半开处理，不是动作而是状态。`packages/udp` 与 `packages/tcp` 是最外层的默认执行者，它们只做「收字节、看返回值、发字节」，状态机一行没动；TCP 端点额外承担 CSM 握手与连接生命周期，因为 RFC 8323 把这两件事放在传输边界上。丢包、空 ACK 后不回、TCP 半开这些故障因此可以确定复现，不必等真实网络凑巧出现。一次 GET 的字节也是这样固定的：请求 `44 01 00 07 00 00 00 07 B7 73 65 6E 73 6F 72 73 04 74 65 6D 70`，响应 `64 45 00 07 00 00 00 07 44 58 87 CF 3F 80 FF 32 31 2E 35 20 43`；其中 `B7` 是 delta 11、长度 7 的 Uri-Path `sensors`，`04` 是 delta 0、长度 4 的 `temp`，`44` 起是选项 4（ETag）、长度 4，值 `58 87 CF 3F` 即 `21.5 C` 的 SHA-256 前 4 字节，`80` 是从选项 4 起 delta 8 的 Content-Format 0（text/plain）。

## 当前基础、验收与维护

截至 2026 年 12 月 12 日，上述 12 个包均已实现：15942 行 MoonBit 源码（库 10786 行、演示与互通驱动 1178 行、测试 3978 行；按排除空行与注释的口径计，有效代码 11624 行，其中库 7447 行），173 项测试：161 项在 wasm、wasm-gc、js 三个后端各自全部通过；另有 12 项只有 native 能跑——它们要绑定真实 socket（5 项 UDP、7 项 TCP，其中 2 项要先穿过 TLS 握手、2 项要先穿过 DTLS 握手），native 那一轮跑的是全部 173 项。CI 覆盖 fmt 检查、`check --deny-warn`（默认目标与 native 各一次）、三后端 test、native test、两个回环 demo、四组跨实现互通的构建与运行：aiocoap 0.4.17（TCP 双向）、OpenSSL 3.5.5（TLS 双向、DTLS 由它的 `s_client` 做客户端）、libcoap 4.3.4（明文 UDP 与 `coaps://` 各双向）。验收不靠自述：规范附录的字面字节写成断言，编解码往返用 300 例伪随机报文覆盖，`docs/demo.txt` 与 `docs/demo-udp.txt` 是两次 `moon run` 的真实输出（后者由 CI 逐字节比对，只有临时端口归一），`docs/interop.txt` 是与 aiocoap 两个方向的握手记录、`docs/interop-secure.txt` 是与 OpenSSL 和 libcoap 的记录（CI 每次重跑并断言状态码与载荷，记录里另打印握手与数据报计数），README 的快速开始本身就是一个被 `moon test` 执行的测试（公开签名一改就编译失败），另有一个测试把上面那对请求/响应字节钉死，改动代码就会红。TLS 互通有一个只为测试存在的开关：`TLS_PSK_WITH_AES_128_CCM_8` 的 tag 只有 8 字节，OpenSSL 默认安全等级（2）把它按 64 位强度剔除，两端因此显式要求 `@SECLEVEL=0`——这是测试配置，不是对套件的推荐，装到设备上应换 16 字节 tag 的套件。真实设备互通、证书与 DH 类密钥交换、TLS 1.3 与 LwM2M 仍属后续范围，本版不声称已验证。native 后端在 CI 的 Ubuntu 上运行（系统 gcc；`moonbitlang/async` 的 Windows 实现只支持 MSVC，本机 Windows 检出跑不了 native），所以 native 的结论以 CI 记录为准，不是本机自述。项目为原创、非移植，采用 Apache-2.0，以真实提交公开开发。代码同时以 `cxh520-1/coap@0.1.0` 发布在 mooncakes（2026-12-12），`moon add cxh520-1/coap@0.1.0` 取到的就是本节描述的这版——发布包由 `67d2588` 的干净检出直接打包，按包引入即可组合，不必先克隆仓库。唯一的例外写在仓库根的 `THIRD-PARTY-NOTICES.md`：四组值复制自 IETF 文档，按 IETF Trust 的 Revised BSD License 分发——`oscore_wbtest.mbt` 的 RFC 8613（2019）附录 C、`crypto_wbtest.mbt` 的 RFC 5869（2010）附录 A.1 与 RFC 4231（2005）用例 2 和 6、`stream_wbtest.mbt` 的 RFC 8323（2018）图 5。依据是 Trust 对 Code Components 的定义（含 tables of values）；RFC 5869 适用 TLP 4.0（2009-12-28 生效、2015-03-25 废止），RFC 8613 与 RFC 8323 适用 TLP 5.0，两版小节编号相同——§4.c 是许可正文、§4.e 允许「全文」或「§6.d 图例」择一，§4.b 只界定哪些文本算 Code Component；RFC 4231 早于 TLP，其 2005 年版权声明按原文保留并叠加同一套条件。三个测试文件头部各有 §6.d 通知，完整正文、四份文档各自的版权行、条件与免责声明随仓库分发；未复制部分（本实现自编码的 RFC 7252 报文字节、NIST 向量、本地计算的 PRF 向量）在声明文件的 Scope 一节逐条说明。开发过程使用 AI 辅助起草代码、比对规范条文与枚举测试；范围取舍、验收标准与发布由我负责。

本文件是验收基准：`docs/audit.md` 第二十节按本文件列出的功能逐条给出符合或不符合的判断，每条写明代码位置或运行记录，并记录两个环境的实测输出（本机 Windows 无 C 编译器、CI `ubuntu-latest`），其基准为 `6835411`，其后到 `75358a7` 只有审计文字与文档提交，代码未动。该节与本节数字一致：三后端各 161/161、native 173/173、15942 行、有效 11624 行。后续维护以本文件为准——仓库改动先核对是否仍落在本文件描述的范围内，超出范围的功能不在本版声称之内。
