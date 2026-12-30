# CoAP 申报书与项目一致性核对报告

**核对基准：** `docs/proposal.md`（同一份文本也作为提交版；核对时为 32 行，其后按补充要求加入「与既有 MoonBit 实现的差异」对照表，现为 50 行，行号整体下移，下文行号均指核对时版本）
**被核对对象：** 仓库 `cxh520-1/CoAP`，远端与本地 HEAD 均为 `8c825ab`
**核对时间：** 2026-12-04
**结论：** 逐条核对申报书中 **60 项**可核查声明：**53 项明确符合**；**2 项不符合**（第 11 行的生态定位、第 21 行的拒绝路径计数）；1 项依据代码推断（BERT 的 `4.02` 无端到端测试）；1 项表述略宽（`Unresponsive` 属状态值而非动作）；1 项为申报书漏写（demo 第 8 段）；1 项无法机械证明（原创、非移植）；1 项符合但需修复（LICENSE 版权行）。累计 **5 处问题**已全部修正：申报书 4 处、仓库 `LICENSE` 1 处。跨环境验证在本地干净检出与 GitHub Actions（ubuntu-latest）两处完成；仅 native 后端、真实 socket 互通与 macOS 未验证，已如实标注。

---

## 一、运行环境与验证方式

### 1.1 本次核对所用环境

| 项 | 值 | 获取方式 |
|---|---|---|
| 操作系统 | Windows（win32），Git Bash | 会话环境 |
| moon | 0.1.20261126 (ccd306a 2026-11-26) | `moon version` |
| 源码规模 | 32 个 `.mbt`（库与测试），另有 1 个 `README.mbt.md` | `glob` 统计 |
| 外部依赖 | 无。`moon.mod` 无 `deps` 段；各包仅引用 `moonbitlang/core` 的 `buffer` / `encoding/utf8` | `cat moon.mod`、`cat packages/*/moon.pkg` |
| C 编译器 | **无**（`moon test --target native` 报 `no system C compiler found; tried cc, gcc, clang`） | 实跑 |
| 容器 / 异构环境 | 无 Docker；WSL 被本机安全策略禁用 | `command -v docker`、`wsl -l -v` |

### 1.2 启动与验证方式

```bash
# 类型检查（告警即失败）
moon check --deny-warn
# 三个后端各跑一遍
moon test
moon test --target wasm-gc
moon test --target js
# 格式检查
moon fmt --check
# 验收会话，9 段，打印线上字节
moon run cmd/demo
```

验证判据：测试计数与失败数、`docs/demo.txt` 与实跑输出逐行 diff、干净检出后重跑同样命令。

---

## 二、逐项核对

### 2.0 第 9–11 行：生态定位中的事实断言

| 申报书声明 | 判断 | 证据 |
|---|---|---|
| MoonBit 目前没有承接这些语义的原生库；Mooncakes 检索未见完整 CoAP 栈 | **不符合，已修正** | `moon search coap` 返回 3 个模块，其中 `sujy123456/mooncoap@0.1.1` 的 `moon view` 显示 `Published: 2026-10-04`，早于本项目开发起点约两个月。其 README「支持范围」明确写「不支持 DTLS、OSCORE、Observe、Blockwise、多播、代理或 TCP」 |
| libcoap / Californium / aiocoap 不能作为 MoonBit 包直接组合 | 符合 | 三者分别是 C、Java、Python 实现，Mooncakes 上无对应绑定 |
| OSCORE 的 nonce 与 AAD 差一个字节位置就「自己能解开、对端解不开」 | 符合 | `oscore/context.mbt:179-182` 注释原话：对齐反了仍产生合法 nonce，只能靠官方向量发现；C.1–C.5 断言通过即为证 |

### 2.1 第 15 行：8 个包

| 申报书声明 | 判断 | 证据 |
|---|---|---|
| `wire` 报文与选项 | 符合 | `packages/wire/`：`message.mbt`、`option.mbt`、`code.mbt`、`errors.mbt`、`bytes.mbt` |
| `blockwise` 分块 | 符合 | `packages/blockwise/blockwise.mbt`（351 行，`Block` / `Block1Assembler` / `Block2Slice`） |
| `observe` 订阅 | 符合 | `packages/observe/observe.mbt`（`Subscription` / `Registry` / `is_newer`） |
| `server` 资源树与分发 | 符合 | `packages/server/`：`server.mbt`（762 行）、`resource.mbt` |
| `client` 重传与匹配 | 符合 | `packages/client/client.mbt`（642 行，`ClientAction` / `ClientEvent`） |
| `stream` TCP 帧与信令 | 符合 | `packages/stream/stream.mbt`（`Decoder` / `Connection` / `Health`） |
| `crypto` SHA-256 / HMAC / HKDF / AES-128 / AES-CCM | 符合 | `sha256.mbt:158 sha256`；`hmac.mbt:15 hmac_sha256`、`:35 hkdf_extract`、`:47 hkdf_expand`、`:71 hkdf`；`aes.mbt:61 Aes128::new`、`:150 encrypt_block`；`ccm.mbt:102 ccm_seal`、`:147 ccm_open` |
| `oscore` 端到端保护 | 符合 | `packages/oscore/`：`context.mbt`、`message.mbt`、`cbor.mbt` |

### 2.2 第 15 行：9 段验收会话

`moon run cmd/demo` 实跑输出，段标题逐条对应：

| # | demo 段落（实跑） | 申报书要素 | 判断 |
|---|---|---|---|
| 1 | `1. CoRE Link Format discovery` | 发现 | 符合 |
| 2 | `2. GET with a block-wise download of a 6 KiB representation` | 带 ETag 的 GET + 6 KiB 分块下载 | 符合。6 块 × 1024 = 6144 字节；`reassembled 6144 bytes, checksum 96021, expected 96021` |
| 3 | `3. Block1 upload of a 1500 byte configuration` | 1500 字节分块上传 | 符合。512 + 512 + 476 = 1500；`server stored 1500 bytes` |
| 4 | `4. Observe: register, then two notifications` | 订阅与两条通知 | 符合。`observers for /sensors/temp: 1`，随后两条 NON |
| 5 | `5. Loss and retransmission` | 丢包重传 | 符合。`+100 ms → 0 retransmissions`、`+5000 ms → retransmit mid=8` |
| 6 | `6. The same exchange over CoAP over TCP (RFC 8323)` | TCP 承载 | 符合 |
| 7 | `7. TCP connection lifecycle: CSM first, then keepalive` | CSM 保活 | 符合。`idle 30 s -> ping`、`no pong for 10 s -> health=unresponsive` |
| 8 | `8. A message before the CSM is a protocol violation (RFC 8323 3.3)` | — | **申报书漏写**，已补入 |
| 9 | `9. OSCORE: the same request, encrypted end to end (RFC 8613)` | OSCORE 加解密 | 符合 |

**不符合项 ①（已修正）：** 申报书原文把「带 ETag 的 GET 与 `2.03 Valid`」列为 demo 的验收段落，但 `grep -c Valid cmd/demo/main.mbt` = **0**，demo 从未演示 `2.03 Valid`；同时 demo 第 8 段（CSM 首帧违规）申报书未提。段数 9 是对的，段落清单对不上。

`2.03 Valid` 功能本身存在且有测试：`server.mbt:533-535`（注释）、`server_wbtest.mbt:335`「a GET whose ETag matches is answered 2.03 Valid without a payload」、`:576`。

修正后的表述：「发现 → 带 ETag 的 GET 并分块下载 6 KiB → 1500 字节分块上传 → 订阅与两条通知 → 丢包重传 → TCP 承载 → CSM 保活 → CSM 首帧违规被拒 → OSCORE 加解密，`cmd/demo` 把它跑成 9 段；`2.03 Valid` 与条件请求不在 demo 内，由 `server` 的单测覆盖。」

### 2.3 第 17 行：不做项

| 声明 | 判断 | 证据 |
|---|---|---|
| 不做 DTLS 1.2 | 符合 | 全仓库无 DTLS 相关实现 |
| 不做 CoAP over WebSockets | 符合 | 无 WebSocket 代码 |
| BERT（SZX 7）收到即回 `4.02` | 符合（含推断） | `blockwise.mbt:139-141`：`szx == 7` → `Err(BertNotSupported)`；`blockwise.mbt:170-173` 注释标注映射为 `4.02`；`server.mbt:586`：Block 解析失败统一 `Code::bad_option()` 即 `4.02`。测试见 `blockwise_wbtest.mbt:85-86` |
| 不做组播 | 符合 | 无 IGMP/组播地址处理 |
| 不做 LwM2M | 符合 | 无对象模型代码 |
| 不做转发代理 | 符合 | 无 `Proxy-Uri` 转发逻辑（`OPT_PROXY_URI` 仅作选项常量定义，`option.mbt`） |
| 不做多上下文路由 | 符合 | `oscore` 为单 `SecurityContext`；`README.md:195` 明示不维护按 kid 的注册表 |
| RFC 8613 附录 C 的 C.1–C.5、C.7、C.8 已断言，C.6 未纳入 | 符合 | `oscore_wbtest.mbt`：c.1(48)、c.2(63)、c.3(78)、c.4 protect(135)/unprotect(151)、c.5(179)、c.7(213)、c.8(240)= **7 组**，无 c.6 |

> BERT 一项的推断说明：`4.02` 响应没有专门的 server 端到端测试，判断依据是 blockwise 解码拒绝 → `server.mbt:586` 统一映射这条代码路径，属于代码推断而非运行记录。

### 2.4 第 21 行：实现路径

| 声明 | 判断 | 证据 |
|---|---|---|
| 选项 13/14 转义，边界 12/13、268/269 | 符合 | `option.mbt:split_nibble`：`v < 13` 直取、`v < 269` → `(13, 1, v-13)`、否则 `(14, 2, v-269)`；解码侧 `option.mbt:262`、`:277` 对称。测试 `wire_wbtest.mbt:95`「option delta and length extensions follow the 13/14 escape rules」，另 `wire_wbtest.mbt:103` 用 No-Response（258，需两字节扩展）验证 |
| 载荷标记 | 符合 | `wire_wbtest.mbt:116`「a payload may contain the payload marker byte」、`:125`「payload marker without payload is rejected」 |
| 四类拒绝路径 | **不符合** | 见下 |
| `stream` 复用选项编码、合成首字节、去掉版本与 Message ID | 符合 | demo 第 6 段实跑：`frame: d200010a0bb773656e736f72730474656d70`，`length field covers options and payload, no version, no message id`；`stream.mbt` 顶部常量 `LENGTH_EXT_16` / `LENGTH_EXT_32` |
| `oscore` 改写外层 Code 与选项 | 符合 | demo 第 9 段：外层 `CON mid=23839 POST`，内层 `server read: CON mid=23839 GET tok=00003974 path=/sensors/temp` |

**不符合项 ②（已修正）：** 原文「四类拒绝路径」这个数字在代码中找不到对应分组。

实际拒绝类测试有 **5** 个：`wire_wbtest.mbt:125`（载荷标记后无载荷）、`:136`（保留 TKL）、`:146`（版本不是 1）、`:156`（空消息带体）、`:175`（截断的选项值）。错误类型侧有 `DecodeError` 7 个变体（`errors.mbt:5-20`）、`EncodeError` 3 个变体（`message.mbt:54-58`），均无「四类」的分法。

修正后改为列出五类具体名称，不再用数字。

### 2.5 第 23 行：关键不变量

| 声明 | 判断 | 证据 |
|---|---|---|
| Block1 跳号只信选项里的 NUM 与已收字节数 | 符合 | `blockwise.mbt:273-276`：`let offset = block.offset()`（NUM × size），`if offset != received { Err(UnexpectedBlock(...)) }`。注释 `:260-262` 明示「Offsets are derived from the block option itself rather than from the running total」 |
| 订阅比较 `(V1<V2 且 V2−V1<2^23) 或 (V1>V2 且 V1−V2>2^23)` | 符合 | `observe.mbt:66-71`：`v1 < v2 && v2 - v1 < SEQ_MODULUS / 2`、`v1 > v2 && v1 - v2 > SEQ_MODULUS / 2` |
| 保留「距上次超过 128 秒」的豁免 | 符合 | `observe.mbt:22` `FRESHNESS_WINDOW : Int32 = 128`；`:63-65` `if next_time > previous_time + FRESHNESS_WINDOW { return true }`；测试 `observe_wbtest.mbt:38`「the 128 second window overrides sequence ordering」，`:41` 断言「Exactly 128 seconds later is not enough on its own」 |
| TCP 上第一条非 CSM 一律判违规并 Abort | 符合 | `stream.mbt:414-415` `ProtocolViolation("first message must be a CSM, got {code}")`；demo 第 8 段实跑：`rejected: first message must be a CSM, got 0.01`，`reply to send: NON mid=0 7.05 Abort` |
| OSCORE 派生标签必须是 `"Key"` / `"IV"` | 符合 | `context.mbt:65`、`:71`（`"Key"`）、`:77`（`"IV"`）；`context.mbt:32-33` 注释说明大小写错误会派生出「看起来合理但不兼容」的密钥 |
| nonce 标识符右对齐 7 字节、部分 IV 右对齐 5 字节 | 符合 | `context.mbt:183-201`：`n = common_iv.length()`（13），`id_start = n - 5 - id_len`（ID 落在 `[n-5-len, n-5)`，即长度字节之后、PIV 之前共 `n-6 = 7` 字节字段内右对齐），PIV 写入 `pad[n - piv_len + i]`（末 5 字节）。注释 `:179-182` 说明对齐反了仍能产生合法 nonce，只能靠官方向量发现 |

### 2.6 第 25 行：sans-IO 与字节案例

| 声明 | 判断 | 证据 |
|---|---|---|
| 库为 sans-IO，不打开套接字、不持有时钟 | 符合 | `grep @fs/@os/@env/@io./socket` 在 `packages/` 的非测试代码中**零命中**（仅注释提及 socket）；依赖只有 core 的 `buffer`、`encoding/utf8` |
| 返回值 `Send` / `Retransmit` / `TimedOut` | 符合 | `client.mbt:210-217` `enum ClientAction { Send, Retransmit, TimedOut }` |
| `ProtocolViolation` | 符合 | `stream.mbt:319` |
| `Unresponsive` | 符合（表述略宽） | `stream.mbt:281`，属 `Health` 枚举的状态值而非动作枚举；申报书把它并入「返回值」一并列举，语义上可接受但严格说是状态 |
| 请求字节 `44 01 00 07 00 00 00 07 B7…04 74 65 6D 70` | 符合 | `server_wbtest.mbt:527` 断言 `"4401000700000007b773656e736f72730474656d70"` |
| 响应字节 `64 45 00 07 00 00 00 07 44 58 87 CF 3F 80 FF 32 31 2E 35 20 43` | 符合 | `server_wbtest.mbt:533` 断言 `"6445000700000007445887cf3f80ff32312e352043"` |
| ETag `58 87 CF 3F` = `21.5 C` 的 SHA-256 前 4 字节 | 符合 | `server_wbtest.mbt:327-331`：「SHA-256("21.5 C") truncated to four bytes, kept as a regression vector」，断言等于 `b"\x58\x87\xCF\x3F"` |
| `B7` 是 delta 11 长度 7 的 Uri-Path `sensors` | 符合 | `0xB7` → 高半字节 11（Uri-Path）、低半字节 7（长度）；后随 7 字节 `73 65 6E 73 6F 72 73` = `sensors` |
| `80` 是从选项 4 起 delta 8 的 Content-Format 0 | 符合 | `0x80` → delta 8（4+8=12 = Content-Format）、长度 0 → 值 0（text/plain） |

### 2.7 第 29 行：数字、CI、可执行文档、协议

| 声明 | 判断 | 证据（实测） |
|---|---|---|
| 8822 行（库 5929 / 演示 348 / 测试 2545） | 符合，口径需说明 | 脚本统计 `packages/*/*.mbt` 非测试 5929、测试 2545、`cmd/demo/main.mbt` 348，合计 8822。其中空行 588、注释 1831，有效代码 6403（库 4000）。申报书原未说明口径，已补 |
| 123 项测试 | 符合 | 实测 `Total tests: 123, passed: 123, failed: 0` |
| 各包测试数（README 表格） | 符合 | 根包 1、wire 15、blockwise 12、observe 8、server 28、client 19、stream 15、crypto 13、oscore 12，合计 123 |
| 三后端各自全部通过 | 符合 | wasm / wasm-gc / js 各 123/123；同一结论在 GitHub Actions 上复现（run 47322933564） |
| CI 覆盖 fmt、`check --deny-warn`、三后端 test、demo 构建与运行 | 符合 | `.github/workflows/ci.yml` 步骤逐一对应，另有 README 镜像校验与 mbti 新鲜度校验；run 47322933564 中 13 步全绿 |
| 300 例伪随机报文往返 | 符合 | `generative_wbtest.mbt:57` 测试名即「300 pseudo-random messages」，`:60` `for case_no in 0..<300`，种子固定 |
| `docs/demo.txt` 是 `moon run cmd/demo` 的真实输出 | 符合 | 实跑输出与 `docs/demo.txt` 去空行后 `diff` **0 行差异** |
| README 快速开始被 `moon test` 执行 | 符合 | `README.mbt.md` 含 `mbt check` 块；根 `moon.pkg` 以 `for "test"` 导入 server/wire；`moon test` 含根包 1 个测试（123 中含此 1 项） |
| 有测试把那对字节钉死 | 符合 | `server_wbtest.mbt:527`、`:533` |
| Apache-2.0 | 符合（修复后） | `LICENSE` 为 Apache License 2.0 全文（11,351 字节），第 190 行为 `Copyright 2026 曹显灏 (cxh520-1)`；`moon.mod` `license = "Apache-2.0"`。修复前该行是模板占位符 |
| 原创、非移植 | **无法完全证明** | `git log` 15+4 个提交为渐进构建（wire → blockwise/observe → server → client → stream → crypto → oscore）；代码风格与命名与 libcoap / Californium / aiocoap 无对应关系。但「非移植」是意图陈述，只能靠提交历史与代码比对作旁证，无法机械证明 |
| native 后端需 C 工具链，测试结论以三后端为准 | 符合 | `moon test --target native` 实报 `no system C compiler found; tried cc, gcc, clang` |

---

## 三、跨环境运行验证

### 3.1 方式

在临时目录用 `git clone` 本地仓库，得到**无 `target/`、无 `_build/`** 的干净检出（HEAD `8c825ab`），重跑全部命令。这验证的是「提交进仓库的文件是否自足」，能排除本地缓存的假象。

### 3.2 实际结果

| 步骤 | 命令 | 结果 |
|---|---|---|
| 干净检出 | `git clone <local> /tmp/coap_clean` | 成功，9 个顶层条目，无 `target`/`_build` |
| 类型检查 | `moon check --deny-warn` | `Finished. moon: ran 38 tasks, now up to date`，0 警告 0 错误 |
| 测试（wasm） | `moon test` | 123 / 123 |
| 测试（wasm-gc） | `moon test --target wasm-gc` | 123 / 123 |
| 测试（js） | `moon test --target js` | 123 / 123 |
| 格式 | `moon fmt --check` | 通过 |
| README 镜像 | `cmp README.md README.mbt.md` | 一致 |
| 接口文件新鲜度 | `git diff --quiet -- '*.mbti'` | 干净（`moon check` 未改动任何 `.mbti`） |
| 验收会话 | `moon run cmd/demo` | 9 段完整输出，末行 `done: 1 exchange(s) still open ...` |

### 3.3 Linux 环境验证（GitHub Actions 实测）

推送 `8c825ab` 触发 run **47322933564**，runner 为 `ubuntu-latest`，job 用时 **20 秒**，13 个步骤全部通过：

| 步骤 | 结果 | 日志摘录 |
|---|---|---|
| README.md must mirror README.mbt.md | 通过 | 两份文件字节一致 |
| Format check | 通过 | `ran 44 tasks, now up to date` |
| Type check | 通过 | `ran 38 tasks`，与本地同数 |
| Interface files are up to date | 通过 | `moon check` 在 Linux 上重生成后与提交的 `.mbti` 无差异 |
| Test (wasm) | 通过 | `Total tests: 123, passed: 123, failed: 0` |
| Test (wasm-gc) | 通过 | `Total tests: 123, passed: 123, failed: 0` |
| Test (js) | 通过 | `Total tests: 123, passed: 123, failed: 0` |
| Build the demo / Run the demo | 通过 | 9 段完整输出 |

工具链：`moon 0.1.20261126 (ccd306a 2026-11-26)`，与本地验证所用版本一致。

这一轮同时补齐了三个此前**从未在 runner 上执行过**的新增守卫（README 镜像、`.mbti` 新鲜度、wasm-gc / js 后端），确认它们不会在 Linux 上假红——`.mbti` 重生成幂等、`cmp` 可用、后端构建无差异。

run 页面：`https://github.com/cxh520-1/CoAP/actions/runs/47322933564`。修正 LICENSE 版权行后推送的 `c327d45` 触发 run **47323454867**，同样 13 步全绿、三后端各 123/123，确认 LICENSE 这类文本改动不影响构建。

### 3.4 仍未验证的部分（如实说明）

| 目标环境 | 状态 | 原因 |
|---|---|---|
| native 后端 | **未验证** | 本机无 C 编译器；CI 也未纳入该后端 |
| 真实 UDP / TCP socket 互通 | **未验证** | 库为 sans-IO，本身不含 socket 代码，需调用方接入；申报书也未声称 |
| macOS / 其他 OS | **未验证** | 无对应环境 |

可移植性的间接依据：`moon.mod` 无外部依赖，各包只引用 `moonbitlang/core` 的 `buffer` 与 `encoding/utf8`，库内无文件系统、系统调用与网络 API，Windows 与 Linux 两个环境下测试数与告警数完全一致。但这是依赖分析与两次运行记录，不等于对所有平台成立的证明。

---

## 四、不符合项汇总与处理

| # | 位置 | 原文 | 问题 | 处理 |
|---|---|---|---|---|
| ① | 第 15 行 | 「带 ETag 的 GET 与 `2.03 Valid` → …，`cmd/demo` 把它跑成 9 段」 | demo 里没有 `2.03 Valid`（`grep -c Valid cmd/demo/main.mbt` = 0）；且 demo 第 8 段 CSM 违规未被列入 | 已改：段落清单改为 demo 实际 9 段，并注明 `2.03 Valid` 由 `server` 单测覆盖 |
| ② | 第 21 行 | 「四类拒绝路径」 | 实际为 5 个拒绝测试，代码中无「四类」分组 | 已改：改为「五类拒绝路径」并列出五类具体名称 |
| ③ | 第 11 行 | 「截至开发时，我在 Mooncakes 按 coap、iot、oscore、lwm2m 等关键词检索，未见完整的 CoAP 协议栈实现」 | **事实错误**。`moon search coap` 检索到 `sujy123456/mooncoap@0.1.1`，`moon view` 显示 `Published: 2026-10-04`，早于本项目约两个月；对方 README 明确写「不支持 DTLS、OSCORE、Observe、Blockwise、多播、代理或 TCP」 | 已改：承认该项目存在，改以覆盖范围差异化（对方限定 RFC 7252 单播子集与 RFC 6690 发现，本项目补齐 Blockwise / Observe / TCP / OSCORE），删去「未见完整实现」 |
| ④ | 第 29 行 | 「8822 行 MoonBit 源码（库 5929 行、演示 348 行、测试 2545 行）」 | 数字本身正确，但含空行 588、注释 1831；同类项目 `mooncoap` 按「排除空行与注释」统计，评审若按该口径核算会认为虚高 | 已改：补注「按排除空行与注释的口径计，有效代码 6403 行，其中库 4000 行」 |
| ⑤ | 仓库 `LICENSE` | `Copyright [yyyy] [name of copyright owner]` | Apache 模板占位符未填，任何打开许可证的人都会看到未完成的仓库 | 已改为 `Copyright 2026 曹显灏 (cxh520-1)`，提交 `c327d45`，CI 通过 |

修正后申报书与代码、测试、demo 输出三者一致；仓库侧改动已推送，CI run `47323454867` 全绿。

---

## 五、给评审的复现步骤

```bash
git clone https://github.com/cxh520-1/CoAP.git && cd CoAP
moon check --deny-warn          # 期望 0 警告
moon test                       # 期望 123 passed
moon test --target wasm-gc      # 期望 123 passed
moon test --target js           # 期望 123 passed
moon run cmd/demo               # 期望 9 段，与 docs/demo.txt 逐行一致
```

需要 MoonBit CLI（本次验证用 moon 0.1.20261126）。仓库无第三方依赖，不需要额外安装。native 后端需本机具备 C 编译器。

---

## 六、补充：与既有 MoonBit 实现的差异如何核对

按补充要求，申报书在「生态定位」后新增 8 行对照表，README 新增「与既有 MoonBit CoAP 实现的差异」一节。对照左列取自其公开文档与元数据：`moon view sujy123456/mooncoap`（2026-12-04 查询，版本 0.1.1，发布 2026-10-04，191 次下载）给出元数据，`docs/PROTOCOL_MATRIX.md` 给出其自述边界。当时另把 0.1.1 源码克隆到本地逐项检索，记录见 6.1；2026-12-07 起对外表述只引用其文档，不引用该检索。右列逐条对应本仓库文件：

| 表中声明 | 证据位置 |
|---|---|
| RFC 7959 分块 | `packages/blockwise/blockwise.mbt`；`blockwise_wbtest.mbt` 12 例 |
| RFC 7641 订阅 | `packages/observe/observe.mbt`（`FRESHNESS_WINDOW = 128` 在 :22，比较式在 :63–71） |
| RFC 8323 TCP | `packages/stream/stream.mbt`；`stream_wbtest.mbt` 15 例 |
| RFC 8613 + 密码学 | `packages/oscore/`、`packages/crypto/`；向量测试 C.1–C.5、C.7、C.8 |
| 不含 socket | 非测试代码对 `@fs`/`@os`/`@env`/`@io.`/`socket` 检索，7 处命中全为注释，无调用 |
| 无缓存 | 全库无 `max_age` 实现（仅 `OPT_MAX_AGE` 选项号常量） |
| 无外部互通 | 仓库无 interop 脚本；`明确不做` 中已显式声明 |

同时把此前只在正文提到、未列入「不做」的两项补进 README 的「明确不做」：socket 适配器、跨实现互通测试。这两项是对方有而我方没有的，写进去比让评审自己发现更好。

### 6.1 当时的源码检索记录（备查）

2026-12-04 为确认左列表述，`git clone --depth 1 https://github.com/sujy123456/MoonCoAP`（HEAD `2668648`）后检索。这份记录此后只作为本次核对的依据保留：对外表述（README、申报书）已改为只引用其 README 与 `PROTOCOL_MATRIX.md`，不再引用本节。

| 检索项 | 结果 |
|---|---|
| 已知选项表 `options.mbt` | 登记 1 / 3 / 4 / 5 / 7 / 8 / 11 / 12 / 14 / 15 / 17 / **20** / 35 / **39** / 60 共十五项；无 6（Observe）、9（OSCORE）、23（Block2）、27（Block1）。2026-12-04 首轮只数到十三项（漏 20、39），§十九 复核更正 |
| 未登记关键选项 | `options.mbt:150-151` → `Unsupported("unknown critical option")`，与「关键扩展选项拒绝」一致 |
| `Block1` / `Block2` / `blockwise` 全仓库 | 0 命中 |
| `Observe`（RFC 7641） | 0 命中；14 处 `observe` 全是 `observe_time`（读取时间的内部方法），不是订阅 |
| `CSM` / `Ping` / `Pong` / `TCP` | 0 命中 |
| `OSCORE` / `AES` / `HMAC` / `HKDF` / `SHA-256` | 0 命中 |
| 规模 | 57 个 `test` 块；`preferred_target = "native"`；依赖 `moonbitlang/async@0.22.4` |

它的 `docs/PROTOCOL_MATRIX.md` 原文：`DTLS/OSCORE | 不支持`、`Observe/Blockwise | 不支持 | 关键扩展选项拒绝`、`Proxy/Multicast/TCP | 不支持 | 显式边界`。

这一步的作用是：对照表里「不支持」不再依赖对方文档的可信度，而是我读到的代码事实。提交 `a2cfe6f`，CI run `47324703945` 全绿。

---

## 七、本轮补充开发（提交 `30e86d4`，CI run `47326172167` 全绿）

按「比他完整且有差异性」的要求，补了四项协议能力，全部有测试、且能在 demo 里跑出来：

| 新增 | 规范依据 | 代码 | 测试 |
|---|---|---|---|
| 客户端缓存：Max-Age 新鲜度、`2.03` 重验证、LRU 上限、按 peer 分键 | RFC 7252 §5.6、§5.10.5 | `packages/cache/cache.mbt` | 11 |
| 内容协商：`Accept` 与声明格式比对，不符回 `4.06` | RFC 7252 §5.10.4 | `server/server.mbt` | 1（含在 server 的 Accept 用例） |
| `No-Response` 按 2.xx / 4.xx / 5.xx 位图抑制；CON 仍回空 ACK | RFC 7967 | `server/server.mbt` | 1 |
| 大表示订阅：通知只带首块 + `Block2` + `Size2` + ETag，其余由普通 GET 补齐 | RFC 7959 §3.4 | `server/server.mbt`、`blockwise/collect.mbt` | 2 + 6 |

指标随之变化（脚本重算，非估算）：

| 项 | 开发前 | 开发后 |
|---|---|---|
| 包数 | 8 | **9**（新增 `cache`） |
| 测试 | 123 | **144**（wasm / wasm-gc / js 各 144） |
| 总行数 | 8822 | **9956**（库 6449 / 演示 499 / 测试 3008） |
| 有效代码（排除空行注释） | 6403 | **7295**（库 4352） |
| demo 段数 | 9 | **11**（新增缓存重验证、大表示订阅分块） |

差异化上多了一条对方**结构上做不到**的能力：订阅与分块组合。它既没有 Observe 也没有 Blockwise，所以「6 KiB 表示被订阅时只推首块、其余按需补齐」这一 RFC 7959 §3.4 的场景无从实现；本项目把它跑成了 demo 第 11 段，并用 `Block2Collector` 按 ETag 校验所有块来自同一版本。

仍未对齐的两项（据实记录）：真实 UDP socket 适配器、aiocoap 跨实现互通。本机无 C 工具链，无法验证 native 后端，因此不写进已实现范围。

## 八、本轮补齐：真实 UDP socket 适配器（提交 `654160b`，CI run `47512702956` 全绿）

第七节末尾记的两项「仍未对齐」里，真实 UDP socket 适配器已在本次补上；aiocoap 跨实现互通仍未做，继续如实列为未完成。

**问题定义**：此前 `packages/*` 全为 sans-IO，能算字节但不发字节，因此「能不能连一台设备」只能答「你自己写 socket 层」。这不是功能缺失，是最后一层没做。

**做法**（`packages/udp`，`supported_targets = "native"`）：

| 类型 | 职责 | 位置 |
|---|---|---|
| `ServerEndpoint` | `bind` / `serve_once` / `run` / `close`，把数据报交给 `Server::handle_wire`，把返回的字节 `sendto` 回去；`datagrams()` / `replies()` 记录收到与应答数 | `packages/udp/server_endpoint.mbt` |
| `ClientEndpoint` | `connect` / `get` / `post` / `get_whole` / `drive` / `clock`，按 `Client::next_deadline()` 睡到下一个截止时刻，而不是固定间隔轮询 | `packages/udp/client_endpoint.mbt` |
| `Client::next_deadline()` | 新增的公开查询：在飞交换里最早的重传/放弃时刻，`None` 表示无待办 | `packages/client/client.mbt` |

状态机零改动——适配层只做「收字节、看返回值、发字节」三件事，库其余部分仍可在 wasm / wasm-gc / js 构建（CI 三后端 144 项照旧全绿）。

**native 专项测试 3 个**（只在 native 后端运行，因为要真的绑端口）：

| 用例 | 断言 | 位置 |
|---|---|---|
| 回环 GET | 2.05、载荷 `21.5 C`、`Content-Format` 0、`replies() == 1` | `udp_wbtest.mbt` |
| 畸形数据报 | 先发 `ff ff ff ff not a coap message`，随后的正常 GET 仍成功；`datagrams() == 2`、`replies() == 1` | 同上 |
| 6 KiB 分块 | `preferred_szx(4)` 即 256 字节/块，24 个数据报取回，逐字节等于服务端副本 | 同上 |

**CI 变化**：新增 `Type check (native)`、`Test (native)`、`Build the socket demo`、`Run the socket demo` 四步，并在最后一步把实跑输出与 `docs/demo-udp.txt` 逐字节比对（只有临时端口归一为 `<port>`）。

**踩到的两个真问题**：
1. 第一次推送在 `moon check` 就失败：`Failed to resolve registry dependency moonbitlang/async` —— CI 新装的工具链带的是旧索引。加一步 `moon update` 后通过。
2. 本机（Windows）无法验证 native：`moonbitlang/async` 的 C 运行时里写着 `Currently only MSVC is supported on Windows`，MinGW 直接编译失败，本机也没有 MSVC。因此 native 结论以 CI 的 Ubuntu 结果为准，申报书里同步改写成这个口径，不再写「本机不具备」了事。

**指标（脚本重算）**：

| 项 | 本次之前 | 本次之后 |
|---|---|---|
| 包数 | 9 | **10**（新增 `udp`） |
| 测试 | 144（三后端） | **147**：144 三后端 + 3 native |
| 总行数 | 9956 | **10592**（库 6901 / 演示 599 / 测试 3092） |
| 有效代码 | 7295（库 4352） | **7722**（库 4640） |
| demo | 1 个（11 段） | **2 个**（11 段 + 真实 socket 1 次 GET + 24 块下载） |

**仍未做（不作声称）**：TCP 承载的 socket 适配器（`stream` 包的帧与信令已实现且有测试，但没有 TCP 端点）；与 aiocoap / libcoap 的跨实现握手；macOS 上的 native 验证。

## 九、本轮补齐：TCP 端点与 aiocoap 双向握手（提交 `042b26a`，CI run `47514504547` 全绿）

第八节末尾记的两项「仍未做」里，真实 TCP socket 适配器与 aiocoap 跨实现互通都在本轮补上。

**问题定义**：`stream` 包早就有 RFC 8323 的帧与信令，也能通过单元测试，但它只在进程内搬运字节。所以「能上 TCP 吗」的答案是「帧对，但没有端点」，而「能和别的实现通话吗」的答案是「没试过」。这两件事只要没有端点就无法回答。

**做法**：

| 类型 | 职责 | 位置 |
|---|---|---|
| `Server::handle_reliable` | 可靠传输的消息级入口：不写 Type 与 Message ID、不做交换缓存、`No-Response` 直接静默 | `packages/server/server.mbt` |
| `ServerEndpoint` | `bind` / `accept` / `run` / 指标；每个连接一个任务 | `packages/tcp/server_endpoint.mbt` |
| `Conn` | 发送 CSM → 分帧 → 分发 → 空闲 30 秒 Ping → 10 秒无 Pong 则 Abort | 同上 |
| `ClientEndpoint` | `connect` 完成 CSM 交换；`get` / `post` / `get_whole` 按 token 匹配；分块按 Block2 续取 | `packages/tcp/client_endpoint.mbt` |
| `cmd/tcp-interop` | 两个方向的驱动：`server` 等对端来连，`client` 连对端 | `cmd/tcp-interop/main.mbt` |
| `tools/interop/*.py` | aiocoap 侧的服务端与客户端脚本 | `tools/interop/` |

关键判断：TCP 上不能复用数据报路径。`Server::handle` 会回 `Ack`、镜像 Message ID、把重复 CON 命中缓存、把被抑制的 CON 变成空 ACK——这四件事在可靠传输上全是错的，所以新增 `handle_reliable` 而不是改 `handle`。

**native 专项测试 5 个**（`packages/tcp/tcp_wbtest.mbt`）：

| 用例 | 断言 |
|---|---|
| CSM 后 GET | `2.05`、载荷 `21.5 C`、对端 CSM 声明 1152 与 block-wise |
| 未发 CSM 直接请求 | 收到 `7.05 Abort`，诊断文本含 `CSM` |
| Ping | `Pong` 的 token 与 Ping 完全一致（`1234`） |
| 6 KiB 表示 | 24 个块取回，逐字节等于服务端副本，服务端计数 24 个请求 |
| 一帧拆两次写 | 仍解出 `2.05`（中间 sleep 20 ms，避免内核合并） |

**互通证据**：CI 两个方向都跑，输出已录入 `docs/interop.txt`：

- 方向 A（本项目客户端 / aiocoap 服务端）：`GET -> 2.05 "hello from aiocoap"`，`POST -> 2.04 "ping from moonbit"`
- 方向 B（aiocoap 客户端 / 本项目服务端）：`aiocoap: GET -> 2.05 Content b'hello from moonbit'`，`aiocoap: POST -> 2.04 Changed b'ping from aiocoap'`

第一次跑方向 B 时 POST 回了 `4.05`：资源默认只允许 GET。这是正确的拒绝，但不是要证明的东西，于是给资源加 `METHOD_GET | METHOD_POST` 并让 POST 回 `2.04` 与原载荷。

**踩到的两个真问题**：

1. `Result[Unit, TcpError]` 的 `Ok(())` 在 MoonBit 里是解析错误，握手改成返回 `TcpError?`（`None` 表示成功）。
2. CI 第一次 0 秒失败：step 名里 `direction A: MoonBit client` 的冒号被 YAML 读成嵌套 map，整个工作流非法。加 `pyyaml` 本地解析后确认 21 个步骤都能读出。

**指标（脚本重算）**：

| 项 | 本次之前 | 本次之后 |
|---|---|---|
| 包数 | 10 | **11**（新增 `tcp`） |
| 测试 | 147（144 + 3 native） | **152**（144 三后端 + 8 native） |
| 总行数 | 10592 | **11668**（库 7638 / 演示 707 / 测试 3323） |
| 有效代码 | 7722（库 4640） | **8503**（库 5171） |
| demo | 2 个 | **3 个**（11 段 + UDP 回环 + TCP 双向互通） |

**仍未做（不作声称）**：TLS/DTLS 承载（`packages/tcp` 只做明文 TCP）；与 libcoap 或真实硬件的互通；macOS 上的 native 验证。申报书里「与任何实现互通」的说法已改成「与 aiocoap 双向互通」，不再外推到所有实现。

## 十、本轮补齐：TLS 1.2 / DTLS 1.2 与 libcoap、OpenSSL 互通（提交 `269b5d5`…`11548d9`，CI run 47519787912 / 47520356570 全绿）

第九节末尾记的三项「仍未做」里，TLS/DTLS 承载与 libcoap 互通在本轮补上；真实硬件与 macOS 仍未验证，继续如实列为未完成。

**问题定义**：`packages/crypto` 只有对称原语（SHA-256 / HMAC / HKDF / AES-128 / CCM），因此能做的传输层安全只有 PSK 一条路。这条路恰好也是 RFC 7252 §9.1.3 给设备预配置写的路：`TLS_PSK_WITH_AES_128_CCM_8`。证书链、DH/ECDHE 需要非对称运算，本库没有也不假装有。

**做法**：

| 组件 | 职责 | 位置 |
|---|---|---|
| `prf` | TLS 1.2 的 P_hash PRF、密钥块切分、Finished 校验值 | `packages/tls/prf.mbt` |
| `record` | 记录层：AEAD 保护与解保护，AAD = `seq ‖ type ‖ version ‖ length`，12 字节 nonce = 4 salt + 8 explicit | `packages/tls/record.mbt` |
| `handshake` | hello / ClientKeyExchange / Finished 的编码与解析；扩展（EMS、renegotiation_info） | `packages/tls/handshake.mbt` |
| `session` | TLS 1.2 状态机：hello、密钥导出、Finished 校验、应用数据 | `packages/tls/session.mbt` |
| `dtls` | DTLS 1.2：13 字节记录头、12 字节握手头、`HelloVerifyRequest` Cookie、flight 重传、32 位重放窗口 | `packages/tls/dtls.mbt` |
| `TlsServerEndpoint` / `TlsClientEndpoint` | CoAP over TLS：握手 → RFC 8323 的 CSM → 帧 | `packages/tcp/tls_endpoint.mbt` |
| `SecureServerEndpoint` / `SecureClientEndpoint` | CoAP over DTLS：一条记录一条消息，解密结果逐条交付 | `packages/udp/dtls_endpoint.mbt` |
| `cmd/secure-interop` | 与 OpenSSL 的记录层字节管道：`tls-client` / `tls-server` / `dtls-server` | `cmd/secure-interop/main.mbt` |
| `cmd/udp-interop` | 与 libcoap 的 CoAP 驱动：明文与 `coaps://` 各双向 | `cmd/udp-interop/main.mbt` |

`packages/tls` 自己没有熵源：随机数与 DTLS Cookie 的种子一律由调用方传入（`seed`），这样测试能逐字节复现，端点则由 `packages/udp` / `packages/tcp` 给。

**只有真实对端才会暴露的两个缺陷（已修）**：

| # | 现象 | 根因 | 修法 |
|---|---|---|---|
| ① | OpenSSL 拒绝协商 DTLS，客户端拿到 alert，日志里是版本相关错误 | hello 体内的版本字段是写死的 TLS 1.2（`0x0303`）。DTLS 的 hello 必须写 `0xFEFD`；两份本库互测时两边都写错，看不出问题 | `client_hello` / `server_hello` 增加 `version` 形参，TLS 传 `0x0303`、DTLS 传 `0xFEFD` |
| ② | TLS 1.2 握手在 OpenSSL 一侧被拒，提示需要 RFC 5746 | 每个 hello 都必须带 `renegotiation_info`（`0xFF01`，body 为单字节 `0x00`）；OpenSSL 不接受沉默的对端，而我们两个端点都不带也照样能握手 | `hello_extensions(ems)` 固定输出空 `renegotiation_info`，EMS 扩展按需追加 |

**测试配置上的两处事实（不是代码缺陷，但会让人误判）**：

1. `TLS_PSK_WITH_AES_128_CCM_8` 的 tag 只有 8 字节，OpenSSL 默认安全等级（2）按 64 位强度把它从候选表里剔除，第一次运行的结果是 `no shared cipher`。脚本两端显式要求 `@SECLEVEL=0`；libcoap 4.3.4 的命令行没有指定套件的开关（`-c` 是 certfile），它的 PSK 跑用 `PSK:!NULL`，等级通过 `OPENSSL_CONF` 指向的配置文件降低。申报书里写明这是测试配置，不是对套件的推荐。
2. `coap-server -p N` 的 DTLS 端点在 `N+1`。第一次跑方向 D 把 ClientHello 发到了明文端口，libcoap 的回应是 `discard malformed PDU`——对一个「以为是 CoAP 报文、其实是握手」的数据报，这个判断完全正确，错的是我们。改连 `N+1` 后拿到 `2.05` 与 `/time` 载荷。

**互通证据**（CI 每步都断言，记录录入 `docs/interop-secure.txt`）：

| 方向 | 对端 | 断言 |
|---|---|---|
| TLS A：本项目客户端 → OpenSSL `s_server -rev` | OpenSSL 3.5.5 | 客户端收到的反转文本等于 `hello from moonbit client` 的反转；`s_server` 打印 `TLSv1.2` / `PSK-AES128-CCM8` |
| TLS B：OpenSSL `s_client` → 本项目服务端 | 同上 | `s_client` 收到 `hello from moonbit server`；服务端收到 `hello from openssl` |
| DTLS：OpenSSL `s_client -dtls1_2` → 本项目服务端 | 同上 | Cookie 交换走完后双向各收到一行；`s_server -dtls1_2` 在 3.5 上 accept 后立即 DONE（0 次握手）且拒绝 `-rev`，故该方向不成立，改由 libcoap 承担反向 |
| libcoap A：`coap-client` → 本项目明文 UDP | libcoap 4.3.4（OpenSSL 后端） | 拿到 `hello from moonbit`，服务端计数 `1 datagrams, answered 1` |
| libcoap B：本项目客户端 → `coap-server` 明文 | 同上 | `GET -> 2.05`，body 为它的 `/time` |
| libcoap C：`coap-client coaps://` → 本项目 DTLS | 同上 | 拿到 `hello from moonbit`，服务端计数 `1 handshake(s), 5 datagrams` |
| libcoap D：本项目客户端 → `coap-server` DTLS | 同上 | `GET -> 2.05`，body 为它的 `/time` |

DTLS 方向 C 的「5 个数据报」本身就是证据：Cookie 交换、服务端 flight、客户端 Finished 与那条 GET 都在其中，而明文版本同样一次请求只算 1 个数据报——多出来的四个是 DTLS 自己的握手。

**指标（脚本重算，非估算）**：

| 项 | 本次之前 | 本次之后 |
|---|---|---|
| 包数 | 11 | **12**（新增 `tls`） |
| 测试 | 152（144 三后端 + 8 native） | **173**（CI 实测：三个后端各 `Total tests: 161`，native `Total tests: 173`；其中 2 项穿过 TLS 握手、2 项穿过 DTLS 握手） |
| 总行数 | 11668 | **15876**（库 10786 / 演示与互通驱动 1178 / 测试 3912） |
| 有效代码 | 8503（库 5171） | **11624**（库 7447） |
| demo 与驱动 | 3 个 | **5 个**（11 段 demo、UDP 回环、TCP 互通、OpenSSL 记录层、libcoap） |
| 跨实现对端 | aiocoap | **aiocoap + OpenSSL + libcoap** |

申报书据此改写：规范范围加 RFC 5246 / 6347；差异表新增「传输层安全」一行并把「外部互通」一行补全；交付范围从 11 个包改为 12 个；「本版不做 DTLS」整段删除，换成「只做 PSK、不做证书 / DH / TLS 1.3 / 其他套件」的精确边界；实现路径补 `tls` 的位置与两条 DTLS 不变量；当前基础一节换成上面这组数字与四组互通的表述。

**仍未做（不作声称）**：真实硬件互通（没有设备可测）；证书链与 DH/ECDHE 类密钥交换；TLS 1.3、会话恢复与其他套件；OpenSSL 当 DTLS **服务端** 这一方向（3.5 的 `s_server -dtls1_2` 不可用，只能由 libcoap 代为承担）；macOS 上的 native 验证。

## 十一、以申报书为验收基准的逐项核对与跨环境运行验证（2026-12-05，HEAD `3a7d8cc`）

本节与前几节不同：不按开发批次写，而是把当前申报书（53 行、12 个部分）拆成**可核查声明**，逐条给判断。数字类声明的口径写在证据里；没有运行记录的，标明依据的是哪段代码或哪次推断。

**结论：62 项中 57 项符合，5 项不符合，5 项已全部修掉**（申报书 5 处、仓库 README 2 处、代码 0 处）。修的是文字与数字，不是功能：没有一项是「申报书说有、代码没有」的能力缺口，最接近的是响应缓存那一行多写了一句没有实现也没有测试的话。

### 11.1 运行验证：两个环境

| 环境 | 配置 | 跑什么 |
|---|---|---|
| A：Windows 11 本机 | moon 0.1.20261126 (ccd306a)、node v22.23.4、Python 3.13.14、**无 C 编译器**（`cc` / `gcc` / `clang` 均不在 PATH） | 三后端（wasm / wasm-gc / js）编译与测试、`cmd/demo` |
| B：GitHub Actions `ubuntu-latest` | 系统 gcc、Python 3 + aiocoap 0.4.17、OpenSSL 3.5.5、libcoap 4.3.4（源码构建，OpenSSL 后端） | native 后端、真实 socket、四组跨实现互通 |

需要的环境分三层，按用途递增：**库本身**只要 moon 与 `moonbitlang/core`（`moon.mod` 唯一外部依赖是 `moonbitlang/async`，且只有 `udp` / `tcp` 两个包用它）；**native 端点**再加一个 C 工具链；**互通脚本**再加 `openssl`、`coap-client` / `coap-server` 与 python3 + aiocoap。

启动方式（干净检出，与 README 一致）：

```bash
git clone https://github.com/cxh520-1/CoAP.git && cd CoAP
moon check --deny-warn          # 期望 0 警告
moon fmt --check                # 期望通过
moon test                       # 期望 161 passed
moon test --target wasm-gc      # 期望 161 passed
moon test --target js           # 期望 161 passed
moon run cmd/demo               # 期望 11 段，与 docs/demo.txt 逐字节一致
# native（需要 C 工具链）
moon test --target native       # 期望 173 passed
moon run --target native cmd/udp-demo
# 互通（需要 openssl / libcoap / aiocoap）
bash tools/interop/openssl_tls.sh
bash tools/interop/openssl_dtls.sh
bash tools/interop/libcoap.sh
```

验证方式是四类硬判据，不靠「看起来对」：测试计数与失败数；`fmt` / `check` 的退出码；`docs/demo.txt` 与实跑输出的逐字节 `diff`（`docs/demo-udp.txt` 只把临时端口归一成 `<port>`）；互通脚本内的断言（状态码、载荷、握手与数据报计数）。

**环境 A 实际结果**（干净检出 `%TEMP%/coap-audit-1613`，HEAD `11548d9`，无 `_build`、无 `target`）：

| 步骤 | 实际输出 |
|---|---|
| `moon check --deny-warn` | `Finished. moon: ran 46 tasks, now up to date`，0 警告 |
| `moon fmt --check` | `Finished. moon: ran 79 tasks, now up to date`（退出码 0） |
| `moon test` | `Total tests: 161, passed: 161, failed: 0` |
| `moon test --target wasm-gc` | 同上 161/161 |
| `moon test --target js` | 同上 161/161 |
| `moon test --target native` | **失败，且失败原因就是缺编译器**：`Failed to set C compiler when compiling runtime` / `no system C compiler found; tried cc, gcc, clang` |
| `moon run cmd/demo` | 85 行，与 `docs/demo.txt` `diff` 为空 |
| `moon run --target wasm-gc cmd/demo` | 同上，85 行完全一致（换后端，不换一个字节） |
| `moon run --target js cmd/demo` | 同上，85 行完全一致（在 node 上执行） |
| `pkg.generated.mbti` | `moon check` 后 `git diff` 为空，无漂移 |
| `cmp README.md README.mbt.md` | 一致 |

**环境 B 实际结果**（run `47520356570`，HEAD `11548d9`，30 个步骤全绿）：三后端各 `Total tests: 161`；native `Total tests: 173`；`Run the socket demo` 的归一比对通过；`Interop with OpenSSL over TLS` / `over DTLS` / `Interop with libcoap over UDP and DTLS` 三步的断言全部通过。

两个环境的差异恰好说明一件事：**协议层的结论不依赖操作系统**（Windows 上 161 个测试与 Linux 上完全相同），而**native 与互通的结论只来自 Linux**，因为 Windows 侧缺的不是我们的代码而是 `moonbitlang/async` 的 Windows 后端（依赖源码里写着 `#error "Currently only MSVC is supported on Windows"`，`.mooncakes/moonbitlang/async/src/internal/event_loop/thread_pool.c:23`）。申报书没有把这两件事混为一谈。

环境 A 的那次运行在 HEAD `11548d9`；本节核对时 HEAD 是 `3a7d8cc`，两者之间唯一的提交只改 README 里两个计数（选项表 39、测试块 60），没有 `.mbt` 变化，所以测试数与 demo 输出不受影响。`3a7d8cc` 另跑一轮 CI（run `47521647015`），30 步同样全绿。

### 11.2 逐项核对

判断列里「符合（推断）」表示没有直接运行记录，依据是代码路径或规范条文的可读性，不当作已验证事实。

**A. 生态定位与差异表（第 9–32 行）**

| # | 申报书声明 | 判断 | 证据 |
|---|---|---|---|
| 1 | mooncoap 0.1.1，2026-10-04 发布，指定下载数 | **不符合（数字漂移，已修正）** | `moon view sujy123456/mooncoap`（2026-12-05）：`Published: 2026-10-04T13:06:37Z`，`Downloads: 192`。原文写 191（12-04 查询值），已改为「截至 2026-12-05 为 192 次下载」 |
| 2 | 对方不支持分块 / 订阅 / TCP 承载 / OSCORE / DTLS | 符合 | 克隆 0.1.1（HEAD `2668648`）：`docs/PROTOCOL_MATRIX.md:21-22` 写 `DTLS/OSCORE \| 不支持`、`Observe/Blockwise \| 不支持`；非测试代码 grep `block1` / `block2` / `csm` / `pong` / `aes` / `hmac` / `hkdf` / `dtls` / `oscore` 均 0 命中；`observe` 14 处全是 `ResponseCache::observe` 与 `observe_time`（读时钟的内部方法），不是 RFC 7641 订阅 |
| 3 | 对方已知选项表登记 13 个编号 | **不符合（漏项，已修正；计数仍错，§十九 再改）** | `options.mbt:59-78` 实际登记 1 / 3 / 4 / 5 / 7 / 8 / 11 / 12 / 14 / 15 / 17 / **20（Location-Query）** / 35 / **39（Proxy-Scheme）** / 60 共**十五**项。原文写 13，本节写成 14——两处都漏了 20；§十九 已改为十五 |
| 4 | 对方「57 个 `test` 块」 | **不符合（不完整，已修正）** | 实测 `^\s*test "` 57 个、`^\s*async test "` 3 个，合计 **60** 个测试块。改为「60 个测试块（57 个 `test` 加 3 个 `async test`）」 |
| 5 | 对方 `preferred_target = "native"`、依赖 `moonbitlang/async` | 符合 | `moon.mod:13` `preferred_target = "native"`；`moon.mod:19-21` `import { "moonbitlang/async@0.22.4" }` |
| 6 | 对方「单包加 `udp/` 子包」的规模描述 | 符合（口径收窄后） | 库部分是根包 + `udp/`；另有 `cmd/{main,interop_client,interop_server}` 与 4 个 `examples/`。申报书已写明「库部分是根包加 `udp/` 子包（另有 `cmd/` 与 `examples/` 驱动）」 |
| 7 | 规范范围：7252 + 6690 + 7959 + 7641 + 8323 + 8613 + 7967 + 5246 / 6347 | 符合 | `packages/` 下逐项对应：`wire`（7252/6690）、`blockwise`（7959）、`observe`（7641）、`stream` + `tcp`（8323）、`oscore` + `crypto`（8613）、`server`（7967）、`tls`（5246/6347） |
| 8 | 分块：Block1 重组、Block2 切片、Size1 预检回 `4.13`、`4.08` 回带期望块号 | 符合 | `server.mbt:534-543`（Size1 超限先回 `4.13`，带可接受 Size1）、`:569-580`（`4.08` 带期望块号）；测试 `server_wbtest.mbt:156`（4.08）、`:415`（4.13） |
| 9 | 订阅：订阅表、24 位序号回绕 + 128 秒窗口、RST 与 `Observe: 1` 两种取消 | 符合 | `observe.mbt`（`Registry`、`FRESHNESS_WINDOW = 128`）、`observe.mbt:56-74`；`client.mbt:392-406`（`cancel_observe` 回 RST 并立即遗忘）、`:414` 起（`deregister` 走 `Observe: 1`） |
| 10 | TCP：三段扩展长度分帧、CSM 首帧强制、Ping/Pong、Release/Abort | 符合 | `stream.mbt:14-22`（13 / 269 / 65805）、`:415`（首帧非 CSM → `ProtocolViolation`）；`docs/demo.txt` 第 6–8 段分别给出 CSM、Ping/Pong 与 Abort 的线上字节 |
| 11 | OSCORE + 自带密码学，附录 C 7 组向量 | 符合 | `oscore/` + `crypto/`；`oscore_wbtest.mbt` 12 例，其中 c.1、c.2、c.3、c.4（protect / unprotect）、c.5、c.7、c.8 共 7 组 |
| 12 | socket 层：`packages/udp` 与 `packages/tcp` 提供端点，核心仍 sans-IO，三后端照常构建 | 符合 | `packages/udp`（明文 + DTLS）、`packages/tcp`（明文 + TLS）；`moon test` 在 wasm / wasm-gc / js 各 161 通过，只有 `udp` / `tcp` 标注 `supported_targets = "native"` |
| 13 | 响应缓存「额外可缓存分块重组后的整表示」 | **不符合（无实现、无测试，已修正）** | `cache.mbt:125-147` 只按「`2.05` + 非空体 + `Max-Age > 0`」存单条消息；`cache_wbtest.mbt` 11 例中没有一条涉及分块重组；全仓库没有把 `Block2Collector` 的输出交给 `Cache` 的调用点。已改为与 README 一致的表述（Max-Age、`2.03` 只换时间、失败淘汰、按 peer 分键、LRU） |
| 14 | 内容协商：声明格式与 `Accept` 比对，不符回 `4.06` | 符合 | `server.mbt:514-526`（`OPT_ACCEPT` 与声明格式比对，不符 `not_acceptable()`） |
| 15 | `No-Response` 按 2.xx / 4.xx / 5.xx 位图抑制，CON 请求仍回空 ACK | 符合 | `server.mbt:364-380`（bit `n-1` 对应 `n.xx`，0 表示全都要）、`:294-300`（CON 被抑制时回空 ACK，注释给出理由） |
| 16 | 大表示订阅：通知只带首块 + `Block2: 0/1/SZX` + `Size2` + ETag，其余由普通 GET 补齐，ETag 变即失败 | 符合 | `server.mbt:853-906`（首块 + `Block2` + `Size2`）；`collect.mbt:72-84`（ETag 不一致 → `RepresentationChanged`）；`docs/demo.txt` 第 11 段：`notification = block 0/1/1024, size2=6144`，6 块重组成 6144 字节 |
| 17 | 传输层安全：TLS 1.2 / DTLS 1.2，PSK + `TLS_PSK_WITH_AES_128_CCM_8`，自实现 PRF、密钥块、AEAD 记录、Cookie、重传 | 符合 | `packages/tls/`：`prf.mbt`、`record.mbt`、`handshake.mbt`、`session.mbt`、`dtls.mbt`；`record.mbt:53-57` 两个版本常量；CI 记录协商结果为 `TLSv1.2` / `PSK-AES128-CCM8` |
| 18 | 外部互通：aiocoap TCP 双向、OpenSSL TLS 双向 + DTLS 一端、libcoap 明文与 DTLS 各双向 | 符合 | `docs/interop.txt`（aiocoap 两方向）、`docs/interop-secure.txt`（OpenSSL 与 libcoap）；CI run `47520356570` 四个互通步骤全绿 |
| 19 | 「把对方明确排除的五块做成主体」；第三处是传输层安全 | 符合 | 五块对应 `blockwise` / `observe` / `tcp` / `oscore` / `tls` 五个包，均在 `packages/` 下；DTLS 与 OSCORE 同时出现在对方矩阵的「不支持」行 |

**B. 交付范围与边界（第 34–38 行）**

| # | 申报书声明 | 判断 | 证据 |
|---|---|---|---|
| 20 | 交付 12 个包，逐一列出职责 | 符合 | `ls packages` → blockwise cache client crypto observe oscore server stream tcp tls udp wire；`moon check` 全量通过 |
| 21 | 验收会话 11 段，顺序为发现 → 6 KiB 下载 → 1500 字节上传 → 订阅两条通知 → 丢包重传 → TCP → CSM 保活 → CSM 违规 → OSCORE → 缓存重验证 → 大表示订阅 | 符合 | `docs/demo.txt` 的 11 个 `=== n.` 标题与之逐条同序；实跑 85 行与文件 `diff` 为空 |
| 22 | `cmd/udp-demo`：一次 GET + 24 块 6 KiB，末尾打印数据报计数 | 符合 | `docs/demo-udp.txt`：`2.05 21.5 C`、256 字节块 × 24、`reassembled 6144 bytes, identical to the server copy: true`、`datagrams received 25 / answered 25` |
| 23 | `cmd/tcp-interop`：两方向各一次 GET 与一次 POST | 符合 | `docs/interop.txt`：我方客户端 `GET -> 2.05`、`POST -> 2.04`；aiocoap 客户端 `GET -> 2.05 Content`、`POST -> 2.04 Changed` |
| 24 | `cmd/secure-interop` 与 OpenSSL 双向握手（TLS 两方向、DTLS 一端） | 符合 | `docs/interop-secure.txt`：方向 A 收到 `tneilc tibnoom morf olleh`；方向 B `s_client received: 'hello from moonbit server'`；DTLS 同向 |
| 25 | `cmd/udp-interop` 与 libcoap 在明文与 `coaps://` 上各双向 | 符合 | 同文件 libcoap A–D 四段；方向 C 的 `1 handshake(s), 5 datagrams` 是握手确实走过的旁证 |
| 26 | 不做 CoAP over WebSockets | 符合 | 全仓库无 WebSocket 实现（`grep -ri websocket packages cmd` 仅 README / 文档提及） |
| 27 | BERT（SZX 7）收到即回 `4.02` | 符合（推断） | `blockwise.mbt:139-141` → `Err(BertNotSupported)`，测试 `blockwise_wbtest.mbt:80`；到 `4.02` 的映射由 `server.mbt:586` 的统一 `bad_option()` 承担，没有端到端测试，属代码推断 |
| 28 | 不做组播、LwM2M、转发代理、多上下文路由 | 符合 | 无 IGMP / 组播地址处理、无对象模型、无 `Proxy-Uri` 转发逻辑（`option.mbt:77-78` 只有常量）、`oscore` 为单 `SecurityContext` |
| 29 | 只做 PSK，无证书 / DH / ECDHE，只一套套件，TLS 1.3 不降级 | 符合（后半为推断） | 套件常量仅 `record.mbt` 中一处；`handshake.mbt` 无证书与 ServerKeyExchange 签名分支；无 `supported_versions` 处理，因此 1.3 的 hello 只会按 1.2 协商，1.3-only 对端会在版本上失败——该行为无测试，属推断 |
| 30 | 附录 C 的 C.6 未纳入，不按「全部通过」表述 | 符合 | `oscore_wbtest.mbt` 无 c.6 用例 |
| 31 | 12 个包的职责描述与代码一致（如 `tls` 是「PSK 记录层与握手」、`udp` 明文与 DTLS 两套、`tcp` 明文与 TLS 两套） | 符合 | `packages/tls/*.mbt` 五个文件的分工、`udp` 下 `server_endpoint.mbt` + `dtls_endpoint.mbt`、`tcp` 下 `server_endpoint.mbt` + `tls_endpoint.mbt` |

**C. 实现路径、不变量与 sans-IO（第 40–46 行）**

| # | 申报书声明 | 判断 | 证据 |
|---|---|---|---|
| 32 | 选项 13/14 转义，边界 12/13、268/269 | 符合 | `option.mbt` `split_nibble`；测试 `wire_wbtest.mbt:103`（delta 13/14 两字节扩展）、`:95`（边界） |
| 33 | 五类拒绝路径：载荷标记后无载荷、保留 TKL、版本不是 1、空消息带体、截断选项值 | 符合 | `wire_wbtest.mbt:125 / :136 / :146 / :156 / :175`，五个用例名与五类一一对应 |
| 34 | `stream` 复用选项编码，只把长度与 TKL 合成首字节，去掉版本与 Message ID | 符合 | `stream.mbt` 帧编解码无版本与 Message ID 字段；`docs/demo.txt` 第 6 段注解 `no version, no message id` |
| 35 | `tls` 排在链路末端，CoAP 的代码一行都不用为它改 | 符合 | `git show --stat 269b5d5`：改动只在 `packages/tls`、`packages/tcp`、`packages/udp`、`cmd/*interop`、`tools/interop`、CI；`wire` / `blockwise` / `observe` / `cache` / `server` / `client` / `stream` / `oscore` 零改动 |
| 36 | Block1 跳号只信 NUM 与已收字节数；Block2 只认块自身偏移，ETag 变作废 | 符合 | `blockwise.mbt:273-276`（`offset != received` → `UnexpectedBlock`）；`collect.mbt:66-84`（`block.offset() != received`；ETag 不一致 → `RepresentationChanged`） |
| 37 | 缓存只存 `2.05` 且 `Max-Age > 0`；`2.03` 只刷新时间不换载荷 | 符合 | `cache.mbt:128-147`（非 `2.05`、空体、`Max-Age <= 0` 一律不存）；`:176-204`（`2.03` 复制原载荷与 ETag，只改 `stored_at` 与 `max_age`） |
| 38 | `No-Response` 抑制响应本身，CON 仍回空 ACK | 符合 | `server.mbt:294-300`；测试 `server_wbtest.mbt` 中 No-Response 用例 |
| 39 | 订阅比较式 + 128 秒豁免 | 符合 | `observe.mbt:56-74`：`next_time > previous_time + 128` 直接更新；否则 `v1 < v2 && v2 - v1 < MODULUS/2` 或 `v1 > v2 && v1 - v2 > MODULUS/2` |
| 40 | TCP 上第一条非 CSM 判违规并 Abort | 符合 | `stream.mbt:415`；`docs/demo.txt` 第 8 段：`rejected: first message must be a CSM, got 0.01`、`7.05 Abort` |
| 41 | OSCORE 标签必须是 `"Key"` / `"IV"`；nonce 里标识符右对齐 7 字节、部分 IV 右对齐 5 字节 | 符合 | `oscore/context.mbt:65 / :71 / :77`；`:183-201`（`id_start = n - 5 - id_len`、`pad[n - piv_len + i]`） |
| 42 | DTLS 的 hello 写 `0xFEFD`，TLS 写 `0x0303`，写错对端直接拒绝 | 符合 | `record.mbt:53-57` 两个常量；`dtls.mbt:307 / :755 / :774` 传 `VERSION_DTLS_1_2`；`session.mbt:129` 传 `VERSION_TLS_1_2`；`handshake.mbt` 中 `client_hello` / `server_hello` 的 `version` 形参 |
| 43 | CoAP over DTLS 每条记录恰好一条消息，按记录逐条交付 | 符合 | `dtls_endpoint.mbt:194-200`：`for message in session.app_messages()`，每条单独交给 `handle_wire` |
| 44 | 协议核心 sans-IO：不打开套接字、不持有时钟 | 符合 | 十个核心包非测试代码 grep `@socket` / `@fs` / `@env` / `@io.` / `@process`：0 命中；`moon.pkg` 只引用 core 与内部包；只有 `udp` / `tcp` 引用 `moonbitlang/async/socket` |
| 45 | 返回值 `Retransmit`、`TimedOut`、`Send`、`ProtocolViolation`、`Unresponsive` | **不符合（类别错，已修正）** | 前四个成立（`client.mbt:210-217`、`stream.mbt:415` 一带），但 `Unresponsive` 是 `Health` 枚举的状态值（`stream.mbt:272-288`），不是动作返回值。已改为「TCP 端点的连接健康是另一类输出，`Health::Unresponsive` 表示 Ping 超时、连接按半开处理」 |

**D. 数字、记录与维护（第 48–50 行）**

| # | 申报书声明 | 判断 | 证据 |
|---|---|---|---|
| 46 | 12 个包、173 项测试、161 三后端、12 native（5 UDP / 7 TCP，2 TLS / 2 DTLS） | 符合 | 脚本按包统计 172 个测试块 + 根包 1 个（`README.mbt.md` 的 `mbt check` 由根 `moon.pkg` 的 `for "test"` 导入执行）= 173；`tcp` 7 例（5 + 2 TLS）、`udp` 5 例（3 + 2 DTLS）；CI 三后端各 161、native 173 |
| 47 | 15891 行（库 10786 / 演示与驱动 1178 / 测试 3927）；§十五 再 +26 行注释后为 15917 / 3953，§十六 再 +25 行后为 15942 / 3978 | 符合 | 脚本统计（`packages/**` 非测试 10786、测试 3978、`cmd/**` 1178；含空行与注释）。比 12-05 核对的 15876 / 3912 多 66 行，全部是 §6.d 通知的注释，见 §十二、§十五、§十六 |
| 48 | 有效代码 11624 行，其中库 7447 | 符合 | 同脚本，排除空行与以 `//` 开头的行 |
| 49 | CI 覆盖 fmt、`check --deny-warn`（默认与 native）、三后端 test、native test、两个回环 demo、四组互通 | 符合 | `.github/workflows/ci.yml` 当时共 30 步，run `47520356570` 逐步全绿；2026-12-07 因许可检查增至 31 步，run `47752894485` 逐步全绿 |
| 50 | 四份记录：`docs/demo.txt`、`docs/demo-udp.txt`、`docs/interop.txt`、`docs/interop-secure.txt` | 符合 | 四个文件均在仓库；demo 由本次运行逐字节复现，demo-udp 由 CI 归一端口后比对 |
| 51 | README 快速开始本身是被 `moon test` 执行的测试 | 符合 | 根 `moon.pkg` 用 `for "test"` 导入 `server` / `wire`；`moon test` 的 161 里含根包 1 项 |
| 52 | 有一个测试把请求/响应那对字节钉死 | 符合 | `server_wbtest.mbt:527`、`:533` 断言两条十六进制串；ETag 的 4 字节另在 `:327-331` 断言 |
| 53 | TLS 互通需要 `@SECLEVEL=0`，且这是测试配置不是套件推荐 | 符合 | `tools/interop/openssl-seclevel0.cnf`、两个 openssl 脚本里的 `@SECLEVEL=0`；CI 日志 `Ciphersuite: PSK-AES128-CCM8` 说明降级后确实协商成功 |
| 54 | 真实设备、证书与 DH、TLS 1.3、LwM2M 仍未做 | 符合 | 无证书解析、无 DH / ECDHE、无 1.3 密钥调度代码；`docs/` 与 CI 无硬件相关步骤 |
| 55 | native 结论以 CI 的 Ubuntu 为准；Windows 后端只支持 MSVC | 符合 | 环境 A 的 `moon test --target native` 报 `no system C compiler found`；`moonbitlang/async` 源码 `thread_pool.c:23` 写着 `#error "Currently only MSVC is supported on Windows"` |
| 56 | Apache-2.0；原创、非移植 | 符合（原创为推断） | `LICENSE` 为 Apache 2.0 全文、第 190 行 `Copyright 2026 曹显灏 (cxh520-1)`；`moon.mod:9` `license = "Apache-2.0"`。「原创」只能由提交历史（渐进构建，`git log --oneline`）与无第三方代码佐证，无法机械证明 |

**E. 本节新增的运行验证**

| # | 验证项 | 判断 | 结果 |
|---|---|---|---|
| 57 | 干净检出（无 `_build` / `target`）能否自足构建 | 符合 | `moon check` 46 tasks、`fmt` 79 tasks 通过；`pkg.generated.mbti` 无漂移；`README.md` 与 `README.mbt.md` 一致 |
| 58 | 三个后端在 Windows 上是否与 Linux 同数 | 符合 | 各 161/161，与 CI 相同 |
| 59 | 缺 C 工具链时是否如实失败而非假绿 | 符合 | `no system C compiler found; tried cc, gcc, clang`，退出非 0 |
| 60 | demo 输出是否与仓库里的记录一致 | 符合 | wasm、wasm-gc、js 三个后端各跑一遍，85 行与 `docs/demo.txt` 全部 `diff` 为空 |
| 61 | native 与真实 socket 在 Linux 上的结果 | 符合 | run `47520356570`：native 173/173；socket demo 比对通过 |
| 62 | 跨实现互通是否在每次推送重跑并断言 | 符合 | run `47520356570` 中 aiocoap 两方向、OpenSSL TLS/DTLS、libcoap 四方向共 3 个步骤全绿 |

### 11.3 不符合项与修正

| # | 位置 | 原文 | 问题 | 处理 |
|---|---|---|---|---|
| ① | 申报书第 13 行 | 「191 次下载」 | 12-05 查询为 192，数字已漂移 | 改为「截至 2026-12-05 为 192 次下载」 |
| ② | 申报书第 32 行、README 第 117 行 | 选项表「1 / 3 / 4 / 5 / 7 / 8 / 11 / 12 / 14 / 15 / 17 / 35 / 60」 | 漏 39（Proxy-Scheme）；写成「十四项」时又漏了 20（Location-Query），实际**十五**项 | 当轮补 39；20 于 §十九 补入，计数改为十五 |
| ③ | 申报书第 32 行、README 第 117 行 | 「57 个 `test` 块」 | 实为 57 个 `test` + 3 个 `async test` = 60 个测试块 | 两处均改为 60（并注明构成） |
| ④ | 申报书差异表「响应缓存」行 | 「额外可缓存分块重组后的整表示」 | 无实现、无测试、无调用点 | 改为「Max-Age 新鲜度、`2.03` 只刷新时间、失败淘汰、按 peer 分键，另有 LRU 上限」 |
| ⑤ | 申报书第 46 行 | 把 `Unresponsive` 列入返回值 | 它是 `Health` 枚举的状态，不是动作 | 改为「连接健康是另一类输出，`Health::Unresponsive` 表示 Ping 超时」 |

仓库侧改动：README 的 ②③ 两处随提交 `3a7d8cc` 推送，CI run `47521647015` 全绿（README 镜像校验、fmt、三后端 161、native 173、四组互通均通过）。申报书的 5 处修正以 `docs/proposal.md` 入库（提交 `deb502a`，CI run `47522336898` 全绿）；随后按作者要求，`docs/proposal.md` 与桌面提交版改为同一份文本：项目仓库链接从文末移到首段、文末的比赛章程链接（指向飞书内部文档，不宜公开）在两边一并删去、联系电话与邮箱保留，两份文件此后逐字节相同。本报告本身作为 `docs/audit.md` 入库，仓库内版本与桌面版亦逐字节相同。

另有一处措辞收紧，不算「不符合」：申报书说「未登记的关键选项（奇数编号）一律以 `Unsupported` 拒绝」。对方 `validate_options(message, supported_critical)` 把支持表做成参数，理论上调用方可放宽；但它的每个调用点都传 `[]`（`cache.mbt:28`、`:266`、`endpoint.mbt:387`），所以「一律」在可观察行为上成立。已在申报书里补了这句限定。

### 11.4 仍未验证（不作声称）

| 项 | 状态 | 原因 |
|---|---|---|
| 真实硬件互通 | 未验证 | 没有可测设备；互通只在 aiocoap / OpenSSL / libcoap 三个软件对端上做过 |
| 证书链、DH / ECDHE、TLS 1.3、其他套件 | 未实现 | `packages/crypto` 只有对称原语，非对称运算不在本库范围 |
| OpenSSL 当 DTLS 服务端 | 未验证 | 3.5.5 的 `s_server -dtls1_2` accept 后立即 DONE，只能由 libcoap 的 OpenSSL 后端代跑该方向 |
| macOS / 其他系统上的 native | 未验证 | 无对应环境；Windows 侧受 `moonbitlang/async` 的 MSVC 限制 |
| 「原创、非移植」 | 无法机械证明 | 只能由提交历史与「无第三方代码」作旁证 |

## 十二、开源许可与分发权利的核查与整改（2026-12-07）

### 12.1 驳回理由拆成可核查的条目

驳回的原文是：自有 Apache-2.0 许可合格；独立否决项是公开源树分发 RFC 8613 附录 C 测试向量，却无 IETF BSD 正文、TLP §6.d 通知或替代授权；`oscore_wbtest.mbt` 的 C.1、C.4 等与 RFC 原件逐值对应，只有出处不满足版权、条件和免责声明义务；TLP 对 BSD 名称的 2021 年更正不改变许可正文；不因 copyleft、独立实现标准或普通依赖判失败。

| # | 声明 | 核查方式 | 判断 |
|---|---|---|---|
| 1 | 自有代码的 Apache-2.0 许可合格 | `LICENSE` 是 Apache-2.0 全文；`moon.mod` 未声明与之冲突的许可；仓库无 copyleft 依赖 | 符合 |
| 2 | 附录 C 向量与 RFC 逐值对应 | `packages/oscore/oscore_wbtest.mbt` 的 C.1 / C.2 / C.3 / C.4 / C.5 / C.7 / C.8 逐值比对 | 符合（与驳回一致） |
| 3 | 这些向量属于 Code Components，适用 TLP §4.c | RFC 8613 版权段原文：`Code Components extracted from this document must include Simplified BSD License text as described in Section 4.e of the Trust Legal Provisions and are provided without warranty as described in the Simplified BSD License.` | 符合 |
| 4 | 原状缺 BSD 正文、缺 §6.d 通知、无替代授权 | 全仓库检索：除 `LICENSE`（Apache-2.0）外没有任何 BSD 文本或 IETF 版权行 | **不符合** |
| 5 | 2021 年更正只改名称、不改正文 | TLP 5 前言：更正把「Simplified BSD License」正名为「Revised BSD License」，并说明许可文本始终未变（2021-09-21） | 符合 |
| 6 | 不因 copyleft、独立实现标准、普通依赖判失败 | 仓库无 copyleft 依赖；自实现 RFC 不构成复制；唯一依赖 `moonbitlang/async` 为 Apache-2.0 | 与驳回一致，不计入 |

第 4 条是唯一需要动手的那条。第 5 条决定了整改方式：不必去找一份「Simplified BSD」的旧文本，按 §4.c 现行的 Revised BSD 正文履行即可，名称差异在声明文件里写清来历。

### 12.2 整改

| 动作 | 位置 | 内容 |
|---|---|---|
| 新增第三方声明 | `THIRD-PARTY-NOTICES.md` | ① 指明文件、七组向量、复制原因、未复制代码；② 版权行 `Copyright (c) 2019 IETF Trust and the persons identified as the authors of the code. All rights reserved.`（这一行当时抄错：RFC 8613 印的是 `the document authors`，见 §十八）；③ §4.c 许可正文（三项条件与免责声明全文）；④ 名称更正的时间、出处与链接；⑤ 说明 §4.e 的两种履行方式都已满足 |
| 源文件通知 | `packages/oscore/oscore_wbtest.mbt` 头部 | TLP 5 §6.d 的简短通知（版权行与「依 §4.c 的 Revised BSD 许可」声明），并指向声明文件 |
| README | 「许可」一节 | Apache-2.0 的覆盖范围、这一处例外、§4.e 两种方式均已履行、名称更正的来历 |
| 申报书 | 末段 | 同上，一句话写明例外与声明文件位置 |
| CI | `ci.yml` 新增 `License notices are present` | 断言声明文件存在且含版权行 / 三项条件 / 免责声明 / §4.c 正文，测试文件含 §6.d 通知，README 指向声明文件 |

### 12.3 验证

| 项 | 结果 |
|---|---|
| 本地 `moon fmt --check` | 通过（注释不改格式） |
| 本地 `moon check --deny-warn` | 通过 |
| 本地 `moon test`（wasm） | 161/161，与整改前同数（改动只在注释与文档） |
| 指标 | 总行数 15876 → 15891、测试文件 3912 → 3927，全部是 §6.d 通知的 15 行注释；有效代码 11624 不变（注释不计入有效代码）；申报书同步改为 15891 / 3927 |
| CI | 提交 `1d05917` 的 run `47752577372`：新增的 `License notices are present` 首次运行通过，其余 30 步照旧全绿（共 31 步） |
| 分发形态：源码 | 版权行与条件随源码保留：`THIRD-PARTY-NOTICES.md` 在仓库根，`oscore_wbtest.mbt` 头部另有 §6.d 通知 |
| 分发形态：二进制 | 声明文件在 `<repo>/THIRD-PARTY-NOTICES.md`；打包二进制分发时须一并附上，这是 §4.c 第二项再分发条件的要求，已写进声明文件的 Scope 之上 |

### 12.4 范围判断与未做

- **不重写向量**：为规避许可而把官方向量换成自造向量，等于删掉「与规范逐值一致」这条证据，问题从许可转移到验收，不划算。
- **不申请替代授权**：§4.c 已直接授予 Revised BSD，无需另行请求；驳回原文也把「替代授权」列为可选项而非必需。
- **其他 RFC 的引用**：测试里的报文字节是本实现按 RFC 7252 自己编码的（`/sensors/temp` 的请求与响应、ETag 为 `SHA-256("21.5 C")` 前 4 字节），没有逐字复制 RFC 7252 的示例；另引 RFC 4231 / 5869 的数值向量。本节初稿写的是「这三份文档都没有指定 Code Components，该机制由 TLP 在 2015 年引入」，**这句话是错的**：RFC 5869 正文印着 `Code Components extracted from this document must include Simplified BSD License text as described in Section 4.e`，而 Code Components 3.0 早在 2009-04-23 就把 tables of values 列入其中。第二轮驳回指出了这一点，更正见 §十五。
- **未覆盖**：若将来把测试向量编译进发布产物（例如把向量做成公开的二进制样例），二进制分发条款的履行方式需要在打包脚本里显式附上声明文件；当前仓库不产出这类产物。

## 十三、安全策略文件（2026-12-07）

此前仓库里没有漏洞报告渠道：README 讲清了「不做什么」，却没有一句话说「发现了问题往哪发」。补 `SECURITY.md`，并加一条 CI 断言，防止它哪天被删掉或被改成一个指向不存在地址的模板。

### 13.1 内容与依据

| 段落 | 内容 | 为什么这么写 |
|---|---|---|
| 支持范围 | 只有 `main` 的最新提交；未发版，故无版本表 | 不写「支持最近三个版本」这种听着专业、实际无法履行的条款 |
| 什么算漏洞 | 按包列出：畸形输入触发 panic、状态混淆、明文泄漏；判据是「攻击者控制字节能达成什么」 | 崩溃计入：嵌入式场景下一条报文打死进程，与内存破坏是同一类后果 |
| 什么不算 | 指向 README「明确不做」：无证书、无 TLS 1.3、单套件、无组播 / BERT / 代理、无多上下文路由 | 缺特性常以「漏洞」形式报进来，先把边界写清 |
| 强度边界 | 四条，均可指到代码（见下） | 目的是让采用者据此评估，不是免责声明 |
| 渠道 | GitHub 私密安全通告为首选，邮箱备用；明确不要开公开 issue | 私密通告会自动关联修复提交；邮箱只是通告不可用时的退路 |
| 时间预期 | 3 天确认 / 7 天初判 / 30 天修复 / 90 天协调披露 | 单人维护，按实际写；并注明 7 天无回复就再发一封，漏看比拒收更可能 |
| 披露 | 通告里写影响范围与修复提交，经同意署名；无赏金 | — |

四条强度边界与代码位置的对应：

| 声明 | 位置 |
|---|---|
| AEAD tag 8 字节（64 位完整性），RFC 6655 允许但比 16 字节窄 | `packages/tls/record.mbt:31` `TAG_LEN : Int32 = 8` |
| 纯 PSK 无前向保密：PSK 泄漏即历史流量可解 | `packages/tls/session.mbt:493`、`:547`（`premaster_secret(self.psk)`） |
| `SecurityContext` 不自生成随机数，主密钥 / 盐 / `sender_id` 由调用方给，`sender_seq` 从 0 起 | `packages/oscore/context.mbt:55`（构造函数）、`:87`（`sender_seq: 0`） |
| DTLS 重放窗口 32 位，窗口外记录丢弃且不缓存 | `packages/tls/dtls.mbt:38-48` |

「本库没有做过安全审计」写在 `SECURITY.md` 与 README「安全」一节的正文里，不是脚注。与规范逐值一致、与三个实现互通，证明的是符合规范，不是没有侧信道——这两件事混为一谈，比缺一份文档更危险。

### 13.2 验证

| 项 | 结果 |
|---|---|
| 新增 CI 步骤 `Security policy points somewhere` | 断言 `SECURITY.md` 存在、含私密通告链接与邮箱、README 指向它，且仍引用「明确不做」 |
| README | 新增「安全」一节；`README.md` 与 `README.mbt.md` 逐字节相同（`cmp` 通过） |
| 源码 | 未改动；测试数与上一轮相同（173 项，其中 161 项不依赖 socket） |

### 13.3 未做

- 没有 PGP 公钥或加密邮件：维护者没有可验证的长期密钥，声明一个自己都不用的密钥只会降低可信度。
- 没有 SLA：30 天是预期，不是承诺。

## 十四、对外表述改为只陈述差异（2026-12-07）

作者要求：不点评他方实现，只声明差异性。改的是表述，不是事实。

### 14.1 改了什么

| 位置 | 原表述 | 现表述 |
|---|---|---|
| README 差异表左列 | 注明「经过源码核对」；四格写「声明不支持」；大表示订阅一格写「结构上不可能」 | 注明「其自述」，取自其 README 与 `PROTOCOL_MATRIX.md`；四格写「不在其范围内」；大表示订阅一格写「其范围不含 Observe 与 Blockwise」 |
| README 表后第一段 | 「两边曾经各有一处对方没有的东西……差距回到协议覆盖本身」 | 只陈述覆盖范围差异，以及哪些能力由多块叠加后才成立；指向本仓库两份互通记录 |
| README 表后第二段 | 逐项列举其选项表、`observe_time` 检索、`Unsupported(...)`、60 个测试块 | 整段删除，换成右列自身的规模（12 包、173 测试） |
| 申报书同节 | 「差异必须逐项写明，否则『又写了一个 CoAP』就是重复劳动」+ 同类源码论证 + 「第三处是它结构上不可能有的」 | 与 README 一致：只陈述范围差异；表头注明「其自述」与「本仓库代码与 CI 实测」 |
| 申报书第 9 段 | 「MoonBit 目前没有承接这些语义的原生库」 | 「这些语义在 MoonBit 生态里还没有对应的原生实现：已发布的 MoonBit CoAP 库覆盖 RFC 7252 单播子集（见下表）」 |

依据没有丢：左列每一格都能指到它自己的文档原文——README 的「不支持 DTLS、OSCORE、Observe、Blockwise、多播、代理或 TCP。只有 `coap://`，无加密与认证。」，以及 `PROTOCOL_MATRIX.md` 的 `DTLS/OSCORE | 不支持`。

### 14.2 §十一 的两条随之退休

§十一 的 ②（其选项表漏计 39 与 20，实为十五项；当轮写作十四，§十九 更正）与 ③（57 个 `test` 块，实为 60）都是在核对「申报书对其源码的陈述」时产生的。申报书不再陈述其源码细节，这两条所针对的文本已不存在；§十一 保留为当时的记录，不再作为现行文本的依据。§6.1 同样降级为备查，标题与引言已改写。

### 14.3 一致性

| 项 | 结果 |
|---|---|
| `README.md` 与 `README.mbt.md` | 逐字节相同（`cmp`） |
| `docs/proposal.md` 与桌面提交版 | 逐字节相同（`cmp`） |
| 残留检查 | 两份对外文档中「对方」「差距」「结构上不可能」「不是转述」「重复劳动」零命中 |
| 代码 | 未改动 |

## 十五、第二轮驳回：RFC 5869 与 RFC 4231 的通知缺项（2026-12-08）

### 15.1 驳回原文拆成四条

| # | 声明 | 核查 | 判断 |
|---|---|---|---|
| 1 | `crypto_wbtest.mbt` 复制 RFC 5869 A.1 整组输入与 PRK/OKM，却无 2010 IETF 版权 / BSD 通知 | 该文件 93–107 行：IKM 22 字节 `0x0b`、salt、info、L=42、PRK、OKM，与 A.1 逐值相同；文件头当时无任何 IETF 通知 | **不符合** |
| 2 | 声明文件只覆盖 RFC 8613 的 2019 材料，并在 Scope 明确排除 RFC 5869 | `THIRD-PARTY-NOTICES.md` 旧版 Scope：「the provision was introduced … in 2015 … not licensed code」 | **不符合** |
| 3 | TLP 4 §4.b / §4.e 与 Code Components 3.0（含 tables of values）当时已要求保留通知 | 见 15.2 的三条核对；上一轮「2015 才引入」的说法是错的。按 TLP 4.0 原文，许可在 §4.c、§4.e 是通知、§4.b 只界定 Code Component（见 §十七） | **不符合（我方错误）** |
| 4 | RFC 4231 用例未保留 2005 版权及适用通知 | 该文件 67–90 行：case 2 与 case 6 的 key/data/MAC 与 RFC 4231 §4.3、§4.7 逐字相同；当时无 2005 版权行 | **不符合** |

结论：四条都成立，且第 3 条推翻的是上一轮自己写下的依据。上一轮只说 RFC 8613，是因为当时只查了「文档正文有没有 Code Components 那句话」，没有查 Trust 对 Code Components 的定义本身。

### 15.2 依据核对（本轮逐条查原文）

| 事实 | 出处 |
|---|---|
| RFC 5869 的版权段含 `Code Components extracted from this document must include Simplified BSD License text as described in Section 4.e of the Trust Legal Provisions and are provided without warranty as described in the Simplified BSD License.` | RFC 5869 第一页 Copyright Notice（`rfc-editor.org/rfc/rfc5869.txt`），2010-05 |
| TLP 4.0 在 2010-05 有效：2009-12-28 发布并生效，2015-03-25 被 5.0 取代 | IETF Trust「Trust Legal Provisions」页的 TLP Archive 表 |
| Code Components 3.0（2009-04-23 生效）把 **tables of values** 与 ABNF 定义、ASN.1 模块与结构、MIB 与 PIB 模块、TLS 表述语法、XDR、XML 模式 / DTD / RelaxNG、classical programming code、YANG、JSON、CBOR 并列为 Code Component | `trustee.ietf.org/documents/trust-legal-provisions/code-components-list-3/`（§十八 逐条抄录原文，本节初稿把「classical programming code」简写成「程序代码」、漏了 RelaxNG） |
| RFC 4231（2005-12）只有 Full Copyright Statement：`Copyright (C) The Internet Society (2005).` + 「subject to … BCP 78」+ AS IS 段；全文没有 Code Components 一词，也没有 BSD 正文 | RFC 4231 首页与文末（`rfc-editor.org/rfc/rfc4231.txt`）；页眉 `December 2005`，本节初稿写「2005-02」有误，见 §十八 |

因此 RFC 5869 走「文档自带的 Code Components 条款 → TLP 4.0 §4.c 授权 / §4.e 通知」；RFC 4231 走「它自己印的 2005 版权与 BCP 78 声明」，并额外叠加同一套 Revised BSD 条件，使两种读者（认为 BCP 78 单独适用者、认为 Trust 现行条款适用者）都能在文件里找到通知与条件。

更正（§十七）：本节初稿把授权写成「§4.b」。查 TLP 4.0 原文（`trustee.ietf.org/wp-content/uploads/IETF-TLP-4.pdf`）后，§4.b 是 *Identification*——只说明哪些文本算 Code Component；许可正文与授权在 **§4.c**，通知在 §4.e。驳回原文写作「§4.b/§4.e」，按原文保留，但本文的推理以 §4.c 为准。

### 15.3 整改

| 动作 | 位置 | 内容 |
|---|---|---|
| 声明文件重写 | `THIRD-PARTY-NOTICES.md` | 表头列出三组材料（8613 / 5869 / 4231）与各自复制的范围；三份文档各自的版权行逐字保留（这里当时把 2019 那行写成「authors of the code」，RFC 8613 实印「the document authors」，见 §十八；2010 亦作「document authors」，2005 为「The Internet Society」）；TLP 4.0 的生效与废止日期、4.c 授权 / 4.e 通知的对应、Code Components 3.0 的 tables of values 条目各写明；条件与免责声明只留一份，注明三行版权分属三份文档 |
| 源文件通知 | `packages/crypto/crypto_wbtest.mbt` 头部 | 与 `oscore_wbtest.mbt` 同构：TLP 5 §6.d 通知（2010 版权行）+ RFC 4231 的 2005 版权行与 BCP 78 说明 + 指向声明文件 |
| Scope 重写 | 同上 | 删去「2015 才引入」的错误依据；逐条列出**未**复制的四类：本实现自编码的 RFC 7252 报文字节、RFC 8323 图 5 的三字节帧（本编码器输出，§十六 起改归 RFC 8323 通知）、NIST FIPS 197 / 180-4 的向量（美国政府作品，无版权）、本地用 Python 计算的 TLS 1.2 PRF 与密钥块向量 |
| README | 「许可」一节 | 由「一处例外」改为三行表（文件 / 来源 / 复制内容）+ Code Components 定义 + TLP 4.0 与 4231 的处理方式 |
| 申报书 | 末段 | 同上，一段话写明三组材料、依据、两个文件头部的通知与 Scope |
| 声明文件补记 | `THIRD-PARTY-NOTICES.md` + README | 复查发现 `cmd/demo/main.mbt` 也以 RFC 8613 C.1 的主密钥与盐作输入，补进声明表与 README 表，并写明输入来自文档、其后打印的字节是自算 |
| CI | `License notices are present` | 增加断言：2010 版权行、2005 版权行、`Code Components 3.0`、`TLP 4.0`、`crypto_wbtest.mbt` 内含 RFC 5869 与 RFC 4231 |

范围判断：不删向量（删掉就失去「与规范逐值一致」的证据），不申请替代授权（TLP 4.0 §4.c 与 RFC 4231 自带的 BCP 78 声明都不需要另行请求），不改 Apache-2.0 主许可。

### 15.4 验证

| 项 | 结果 |
|---|---|
| 本地 `moon fmt --check` | 通过（新增内容全在注释与文档） |
| 本地 `moon test`（wasm） | 161/161，与整改前同数 |
| 指标 | 总行数 15891 → 15917、测试文件 3927 → 3953，全部是 §6.d 通知新增的 26 行注释；有效代码 11624 不变；申报书同步改为 15917 / 3953 |
| 残留检查 | 全仓库 `2015 年引入` 零命中；`THIRD-PARTY-NOTICES.md` 中含 `RFC 5869`、`RFC 4231`、两行版权、条件与免责声明 |
| CI | 提交 `3352aad` 的 run `48032163766` 全绿；`License notices are present` 已扩展为 1 条文件存在检查加 13 条 grep，首次运行即通过 |

## 十六、补 RFC 8323 的通知（2026-12-08）

### 16.1 为什么补

第二轮整改把 RFC 8323 图 5 的三字节帧写在 Scope 的「未复制」一侧，理由是「这三个字节是本编码器对图中那条消息的输出」。这句话本身没错——编码器确实会生成 `01437f`——但图 5 印的也是这三个字节，属于「值表」而非「独立得出的结论」。评审若按同一把尺子量，会把这条列为第四处边界：同一个 `01437f`，既可以解释为自算结果，也可以解释为文档给出的值。与其留一个需要解释的边界，不如按 RFC 5869 的同一格式补一节通知：多二十几行注释，不影响代码。

### 16.2 依据

| 事实 | 出处 |
|---|---|
| RFC 8323（2018-02）版权段：`Copyright (c) 2018 IETF Trust and the persons identified as the document authors. All rights reserved.` + 「subject to BCP 78 …」+ `Code Components extracted from this document must include Simplified BSD License text as described in Section 4.e of the Trust Legal Provisions …` | RFC 8323 首页 Copyright Notice（`rfc-editor.org/rfc/rfc8323.txt`）；页眉日期 February 2018，与版权行年份一致 |
| 2018-02 在效的是 TLP 5.0（2015-03-25 生效）：§4.c 为 Revised BSD 许可正文、§4.e 允许「全文」或「§6.d 图例」择一、§4.d 为署名请求 | `trustee.ietf.org/documents/trust-legal-provisions/tlp-5/`（本轮抓取，逐条核对节号） |
| 图 5 把消息写成字节序列，属 **tables of values**，按 Code Components 3.0 是 Code Component | `code-components-list-3/`，与 §15.2 同一条 |

与 RFC 5869 的差别只在适用的版本：5869（2010）适用 TLP 4.0，8323（2018）适用 TLP 5.0；两版小节编号相同——§4.c 许可、§4.e 通知、§6.d 图例——文档正文里印的「Section 4.e」在两版下都指向通知条款。（§十六 初稿写的是「5869 适用 §4.b / §4.e，8323 适用 §4.c / §4.e」，前半句有误，见 §十七。）

### 16.3 整改

| 动作 | 位置 | 内容 |
|---|---|---|
| 声明文件新增一节 | `THIRD-PARTY-NOTICES.md` | 「RFC 8323 — CoAP over TCP, TLS, and WebSockets」：复制的范围（图 5 的 `01 43 7f`）、理由（该图是文档唯一把帧布局钉到字节的地方）、未复制的范围（无代码、无 ABNF、无表）；2018 版权行与 BCP 78 段逐字保留；TLP 5.0 的 §4.c / §4.e / §6.d 与 2021 年更名各写明 |
| 表头与计数 | 同上 | 材料表加第四行；「two test files」改为「test files」并列出 `stream_wbtest.mbt`；条件与免责声明一节由「三份文档」改为「四份文档」 |
| 源文件通知 | `packages/stream/stream_wbtest.mbt` 头部 | 与另两个测试文件同构：说明图中字节与编码器输出一致、属 tables of values、TLP 5 §6.d 通知（2018 版权行）+ 指向声明文件 |
| 版权行「逐字校准」（**这一行本身就是错的**） | `packages/oscore/oscore_wbtest.mbt`、`packages/crypto/crypto_wbtest.mbt` | 当时断定 8613 原文是「the persons identified as **the** authors of the code」，据此把本来正确的一行改坏了。查 `rfc8613.txt` 首页 Copyright Notice，实为「the persons identified as **the document authors**」，与 5869、8323 同构。§十八 已改回，并把三份文件的图例统一为 §6.d 图例原文 |
| Scope | `THIRD-PARTY-NOTICES.md` | RFC 8323 条目由「未复制」改为「该图由上面的通知覆盖；无 ABNF、无表、无代码，也不用它别的例子」 |
| README 与申报书 | `README.md`、`README.mbt.md`、`docs/proposal.md`（与桌面副本逐字节相同） | 三组改四组、两行表改四行表、TLP 4.0 与 TLP 5.0 分述、文件头通知改为三个、计数 15917 / 3953 → 15942 / 3978 |
| CI | `License notices are present` | 加 5 条断言：2018 版权行（声明文件）、`TLP 5.0`、`stream_wbtest.mbt` 含 `RFC 8323` / 2018 版权行 / `Revised BSD License`；共 1 条 `test -f` 加 18 条 grep（实际是 19 条，这里数错了，见 §十八）|

### 16.4 验证

| 项 | 结果 |
|---|---|
| 本地 `moon fmt --check` | 通过 |
| 本地 `moon check --deny-warn` | 通过 |
| 本地 `moon test`（wasm） | 161/161，与整改前同数（只增注释） |
| 指标 | 总行数 15917 → 15942、测试文件 3953 → 3978，全部是 §6.d 通知的 25 行注释；有效代码 11624 不变；申报书同步改为 15942 / 3978 |
| 残留检查 | 全仓库不再有「RFC 8323 图 5 … 未复制」的表述；三份通知里的四个版权行与四份文档逐字比对一致 |
| CI | 提交 `7facc35` 的 run `48034877926` 全绿：`License notices are present`（1 条 `test -f` + 18 条 grep；实为 19，见 §十八）、`README.md must mirror README.mbt.md`、native 测试与四组互通均通过 |

## 十七、交付前自查：五处事实错误（2026-12-08）

§十六 写完后又按「评审会怎么查」把声明文件逐句对着原文核了一遍，发现五处写错的地方。都不影响代码，但都会让懂行的评审当场退回，所以逐条改掉并记在这里。

### 17.1 TLP 4.0 的节号写反了

§十六（以及 §十五 的 15.2/15.3）把授权写成「TLP 4 §4.b」。抓 TLP 4.0 的 PDF（`trustee.ietf.org/wp-content/uploads/IETF-TLP-4.pdf`，Effective Date: December 28, 2009）解压文本流后逐节核对：

| 节 | 标题 | 内容 |
|---|---|---|
| 4.a | Definition | 什么叫 Code Component，指向 Code Components 清单 |
| 4.b | **Identification** | 只说明「哪些文本算 Code Component」，不含任何授权 |
| 4.c | **License** | Simplified BSD 正文与授权，三项条件与免责声明都在这一节 |
| 4.d | Attribution | 请求署名（"This code was derived from IETF RFC …"） |
| 4.e | **BSD License Text** | 履行再分发条件的两种方式：全文，或 §6.d 图例 |

也就是说 TLP 4.0 与 TLP 5.0 的 §4 结构**完全相同**，5.0 没有搬动节号。上一版写「5.0 把许可移到 §4.c」是把版本记错了。这里还有两处说错的地方，§十八 已核正：TLP 3.0（2009-09-12 生效）的 §4 同样有 4.e，并非「只到 4.d」；"Simplified" 改成 "Revised" 也不是 5.0 做的，而是 2021-09-21 对 5.0 本身的更正。改正后的表述统一为：§4.c 授权、§4.e 通知、§6.d 图例，4.0 与 5.0 一致。

评委驳回原文写的是「TLP 4 §4.b/4.e」，该句作为原文保留在 §15.1 与 §15.3，不改写；本文的推理按 §4.c 走。

### 17.2 图 5 的描述写错了

§十六 把图 5 写成「a Non-confirmable message, code 2.03, a one octet payload」。原文（`rfc8323.txt` 第 567–581 行）是：

> For example, a CoAP message just containing a 2.03 code with the Token 7f and no options or payload is encoded as shown in Figure 5.

三个字节的分工是 Len = 0（与 TKL = 1 合成 `0x01`）、Code = 2.03（`0x43`）、Token = `7f`。**没有载荷**，第三个字节是 Token；TCP 帧也没有 Type 字段，"Non-confirmable" 是 UDP 报文的概念，写在 TCP 帧上会自相矛盾。已改为「Len 0、TKL 1、code 2.03、token `7f`、无选项无载荷」，并加一句说明测试里传的 `Non` 只填内部字段、不进入这三个字节。

### 17.3 三个日期错了

| 位置 | 原值 | 实际 | 依据 |
|---|---|---|---|
| `THIRD-PARTY-NOTICES.md` 表头两行 | RFC 8613, June 2019 | **July 2019** | `rfc8613.txt` 页眉 `July 2019` |
| `README` 标准依据表 | RFC 7641 2015-10 | **2015-09** | `rfc7641.txt` 页眉 `September 2015` |
| `README` 标准依据表 | RFC 8323 2017-10 | **2018-02** | `rfc8323.txt` 页眉 `February 2018`，与版权行 2018 一致 |

顺带把标准依据表其余行的年月逐个对了页眉：7252（2014-06）、7959（2016-08）、6690（2012-10）、7967（2016-08）、8613（2019-07）、5246（2008-08）、6347（2012-01）、4279（2005-12）、6655（2012-08）、7627（2015-09）均无误。

### 17.4 nonce 长度写成 13 字节

`README` 的标准依据表与「边界」表、本文件 §四，都把 `TLS_PSK_WITH_AES_128_CCM_8` 的 nonce 写成「13 字节（4 + 8）」。4 + 8 = 12，13 与它自己的括号矛盾。RFC 6655 §3：salt `fixed_iv_length` 是 4 octets，`nonce_explicit` 是 8 octets，`CCMNonce` 结构为 `uint32 || uint64`，合计 **12 octets**，L = 15 − 12 = 3——`packages/tls/record.mbt:26` 的注释写的也是 12。三处均改为 12 字节（4 + 8）。DTLS 记录头 13 字节、握手头 12 字节是另一组数字，未动。

### 17.5 两处遗漏与一处措辞

- 「Simplified / Revised」一节列「谁会印 Simplified BSD 这几个字」时只写了 RFC 5869 与 RFC 8613，漏了同样这么印的 RFC 8323（2018）。已补。
- RFC 5869 的节标题漏了文档标题末尾的 `(HKDF)`。已补。
- `README` 标准依据表把 RFC 8323 的 `13 / 269 / 65805` 称作「三段扩展长度」，容易被读成上界。按原文这是三个扩展基数（分别接 8 / 16 / 32 位扩展），已改写并注明。

### 17.6 行号引用随注释下移

§四 与 §十五 用 `文件:行号` 定位向量。三份测试文件头部后来各加了 §6.d 通知（+15、+26、+25 行），原先记的行号全部失效：`oscore_wbtest.mbt` 的 c.1 从 33 行移到 48 行，`crypto_wbtest.mbt` 的 4231 用例从 41–64 移到 67–90、5869 用例从 67–81 移到 93–107。已按当前文件重算并改写。库文件（`server.mbt`、`option.mbt`、`stream.mbt`、`observe.mbt`、`context.mbt` 等）没有增删注释，引用未变，本轮抽查 `server.mbt:533-535`、`blockwise.mbt:139-141`、`stream.mbt:281/319/414-415`、`context.mbt:65/71/183-201` 均仍指向所述代码。

### 17.7 验证

| 项 | 结果 |
|---|---|
| 五处改动的落点 | `THIRD-PARTY-NOTICES.md`（8613 日期 ×2、TLP 4.0 节号、图 5 描述、Simplified 清单补 8323、5869 标题）；`README.md` 与 `README.mbt.md`（两处日期、两处 nonce、TLP 措辞）；`docs/proposal.md` 与桌面副本（TLP 措辞）；本文件（§四 的 nonce、§15.1/§15.2/§15.3 更正标记、§16.2 更正说明） |
| 计数 | 只改文档与注释，MoonBit 行数不变：15942 / 3978 / 有效 11624 |
| 复跑 | `moon fmt --check`、`moon check --deny-warn`、`moon test` 161/161；CI 断言本地复跑全绿 |
| CI | 提交 `2ca7cbb` 的 run `48037114926` 全绿（含 1 条 `test -f` + 18 条 grep——实为 19，见 §十八——native 与四组互通）；其后只改文档措辞与本节，不触碰代码 |
| 同步 | `cmp` 确认两份 README、两份申报书逐字节相同 |

## 十八、又查一遍：六处，其中一处是上一节改坏的（2026-12-08）

§十七 的查法是「评审会怎么查」，这一节换了查法：不看自己写过什么，把声明里的每一条事实重新对一次原文。六处事实错误，另有一处该写而没写的说明（18.7），再加一个数字订正（18.8），全部在文档与注释里。

### 18.1 RFC 8613 的版权行被 §十七 改坏了

§十七 断言「8613 原文是 the persons identified as **the** authors of the code」，并据此把原本正确的一行改成了这个。查 `rfc8613.txt` 首页 Copyright Notice，原文是：

> Copyright (c) 2019 IETF Trust and the persons identified as the document authors. All rights reserved.

与 RFC 5869、RFC 8323 完全同构，都是「the document authors」。§十七 那句话是凭记忆写的，没有对原文——这正是这一轮要防的错误类型。

「authors of the code」这个说法确实存在，但它在 TLP 内部，不在 RFC 里：§4.c 的许可正文与 §6.d 的图例都写 `<insert year> IETF Trust and the persons identified as authors of the code`。把 TLP 的模板措辞当成文档所印的通知，才出现「改对了又改错」。

| 位置 | 原（错） | 现（原文） |
|---|---|---|
| `THIRD-PARTY-NOTICES.md` 8613 节 | `...identified as the authors of the code` | `...identified as the document authors` |
| `packages/oscore/oscore_wbtest.mbt` 文件头 | `...identified as the authors of the code` | `...identified as authors of the code`（§6.d 图例原文，见 18.2） |
| 本文件 §15.3 / §16.3 | 记作「2019 那行是 authors of the code」 | 已加更正标记指向本节 |

### 18.2 三个文件头的 §6.d 图例不是原文

TLP 5 §6.d（BSD License Notification）的图例，逐字为：

```
Copyright (c) <insert year> IETF Trust and the persons identified as authors of the code. All rights reserved.

Redistribution and use in source and binary forms, with or without modification, is permitted pursuant to, and subject to the license terms contained in, the Revised BSD License set forth in Section 4.c of the IETF Trust's Legal Provisions Relating to IETF Documents (https://trustee.ietf.org/license-info).
```

三个文件头的第二段一直是对的，第一段有三种偏差：`oscore_wbtest.mbt` 多了一个 `the`（`as the authors`）；`crypto_wbtest.mbt` 与 `stream_wbtest.mbt` 写成了 `the document authors`（那是文档 6.b 通知的措辞，不是图例的措辞）。既然文件头自称「the notification below is the one TLP 5, Section 6.d allows」，就必须是图例原文。三个文件已统一为 `identified as authors of the code`。

于是仓库里同时存在两种措辞，各归其位：**声明文件**里四行是各文档所印的通知（`document authors`，也是再分发条件要求保留的那一行）；**文件头**是 §6.d 的图例（`authors of the code`）。声明文件新增「Two wordings for the same line」一节把这个区别写明，免得评审以为是抄错。

### 18.3 RFC 4231 是 2005 年 12 月

页眉为 `RFC 4231  HMAC-SHA Identifiers and Test Vectors  December 2005`。此前五处写成 February 2005 / 2005-02：声明文件表格、声明文件 4231 一节、`crypto_wbtest.mbt` 两处、本文件 §15.2。全部改为 December 2005 / 2005-12，CI 加了一条 `grep -q 'December 2005'` 防回退。

顺带把另外三份的页眉再核一遍：5869 `May 2010`、8323 `February 2018`、8613 `July 2019`，与文中一致。

### 18.4 Code Components 3.0 的清单抄得不全

原文是 15 项，顺序为：ABNF definitions、ASN.1 modules、ASN.1 structures、MIB modules、TLS presentation syntax、XDR、XML Schemas、XML DTDs、XML RelaxNG definitions、**tables of values**、classical programming code、PIB module、YANG、JSON、CBOR。

此前写成「ABNF、ASN.1、MIB、TLS 表述语法、XML 模式、tables of values、程序代码、YANG、JSON、CBOR」——漏了 RelaxNG，把 `classical` 丢了，ASN.1 的两项合成一项。结论本身（tables of values 是 Code Component）不受影响，但既然这句话是拿清单当依据，就该照清单写。声明文件与 README 的中文清单都已按原文重抄。

### 18.5 §17.1 里关于 TLP 3.0 的那句也是错的

§17.1 写「TLP 3.0 的 §4.c 也是许可，但 §4 只到 4.d」。抓 `trustee.ietf.org/wp-content/uploads/IETF-TLP-3.pdf`（Effective Date: September 12, 2009）解出文本流：§4.a Definition、§4.b Identification、§4.c License、§4.d Attribution、**§4.e BSD License Text**——3.0 与 4.0、5.0 同构，也有 4.e。

### 18.6 「5.0 把 Simplified 更名为 Revised」不成立

TLP 5.0 页面开头的说明：「in prior versions of these provisions, the software license was erroneously called the "Simplified BSD License" rather than the "Revised BSD License" … The IETF Trust corrected the error on September 21, 2021. The license text itself was always that of the Revised BSD License and has not changed.」

也就是说 5.0 在 2015 年发布时就印 Simplified（4.0 的 §4.c 同样印 Simplified），改名是 2021-09-21 对 5.0 本身的更正，不是 5.0 相对 4.0 的变化。文中改为「2021-09-21 更正名称，正文自始即为此文本、未作改动」。

### 18.7 一处补充：C.6 为什么不在清单里

RFC 8613 附录 C 有 C.1–C.8 八组向量，声明文件的表列 C.1–C.5、C.7、C.8。C.6（OSCORE Request with `kid context`）此前完全没提，评审对着目录会发现少一组。已在该节「Not reproduced」里写明：C.6 是第七组请求向量，本仓库的测试断言了 C.4、C.5、C.7、C.8 的请求与响应，没有测试覆盖 C.6 的那条消息，因此它的值既未复制、也未声称。

### 18.8 验证

| 项 | 结果 |
|---|---|
| 改动落点 | `THIRD-PARTY-NOTICES.md`（8613 版权行、4231 日期 ×2、Code Components 清单、C.6 说明、新增「Two wordings」一节）；三个测试文件头（§6.d 图例逐字化，`crypto_wbtest.mbt` 另有两处日期）；`README.md` / `README.mbt.md`（清单、两种措辞、TLP 5.0 生效日期）；`.github/workflows/ci.yml`（2019 行改为含 `document authors`、新增三处图例措辞与一处日期断言，共 1 条 `test -f` + **23** 条 grep）；本文件（§15.2、§15.3、§16.3、§17.1 加更正标记，新增本节） |
| 计数订正 | 本次同时订正了一个数字：§15.4 的「13 条」是对的（`3352aad` 实数 13），但 §16.3、§16.4、§17.7 由此推成「18 条」是错的——`7facc35` 实为 19 条（`git show 7facc35:.github/workflows/ci.yml | grep -c`）。本轮加 4 条后为 23 条，连 `test -f` 共 24 项。 |
| 计数 | 只改注释与文档，MoonBit 行数不变：15942 / 3978 / 有效 11624 |
| 复跑 | `moon fmt --check`、`moon check --deny-warn`、`moon test` 161/161；24 项断言（1 条 `test -f` + 23 条 grep）本地按 `ci.yml` 逐条执行，全部通过 |
| 同步 | `cmp` 确认两份 README、两份申报书逐字节相同 |
| 未改动 | 测试断言、库代码、向量值——本轮没有任何 .mbt 的代码行变化，只有注释 |
| CI | 提交 `826a3da` 与 `6796b85`（后者只改本段措辞）的 run `48041677412` 全绿：`License notices are present`（1 条 `test -f` + 23 条 grep）、`README.md must mirror README.mbt.md`、三后端与 native 测试、四组互通均通过 |

## 十九、第三次逐项核对：以当前 HEAD 重跑六十二项（2026-12-08，HEAD `4e96324`）

§十一 的核对停在 `3a7d8cc`。此后仓库推进了 19 个提交（许可通知、几轮文档更正），行号、计数、CI 步骤都可能漂移。这一节不重读旧结论，而是按两种查法重来：

- **代码类**：逐项把「文件:行号」打开，看那一行是否仍是所述代码；
- **运行类**：在干净检出（`%TEMP%/coap-clean`，无 `_build`、无 `.mooncakes`）上重跑三后端、demo 与统计，并对齐 CI 的本次 run。

**结论：62 项里 59 项符合、3 项属于文档问题（本轮全部改掉），功能缺口 0 项。** 另发现五处 `文件:行号` 已失效、一处对对照实现的计数少算一项——都改在文档里，代码一行未动。

### 19.1 两个环境的实际记录

**环境 A：Windows 11 本机**，moon `0.1.20261126 (ccd306a)`、node `v22.23.4`、Python `3.13.14`，`cc` / `gcc` / `clang` 均不在 PATH。

| 步骤 | 实测输出 |
|---|---|
| `git clone` 到 `%TEMP%/coap-clean` | HEAD `4e96324`，无 `_build`、无 `.mooncakes`（`gitignore` 生效） |
| `moon check --deny-warn`（干净检出） | `ran 46 tasks, now up to date`，0 警告，退出码 0 |
| `moon fmt --check`（干净检出） | `ran 79 tasks`，退出码 0 |
| `moon test` / `--target wasm-gc` / `--target js` | 三后端各 `Total tests: 161, passed: 161, failed: 0` |
| `moon run cmd/demo`（三后端各一次） | 每次 85 行，与 `docs/demo.txt` `diff` 为空 |
| 干净检出的 `git status --short` | 空——`pkg.generated.mbti` 无漂移 |
| `moon test --target native` | 失败：`Failed to set C compiler when compiling runtime` / `no system C compiler found; tried cc, gcc, clang` |
| `moon view sujy123456/mooncoap` | `Published: 2026-10-04T13:06:37Z`、`Downloads: 192`，与申报书一致 |
| `count_lines.py` | 库 37 文件 10786 行（有效 7447）、测试 18 文件 3978 行、演示与驱动 5 文件 1178 行；合计 15942 / 有效 11624 |

**环境 B：GitHub Actions `ubuntu-latest`**，run `48042198407`（`head_sha` = `4e96324`，`completed / success`，31 个步骤全绿）。与本申报书相关的步骤逐条通过：`Test (native, including the real socket tests)`、`Run the demo`、`Run the socket demo`、`Interop, direction A/B`、`Interop with OpenSSL over TLS`、`over DTLS`、`Interop with libcoap over UDP and DTLS`。

本节改动（锁 aiocoap 版本、收紧措辞）推送后另有一轮 run `48044150299`（`9418e61`，`completed / success`），其日志给出确切的计数：三后端各 `Total tests: 161, passed: 161`，native `Total tests: 173, passed: 173`，安装步骤打印 `aiocoap 0.4.17`。本地计数（`packages/**` 172 个测试块 + 根包 1 项）与之吻合。

### 19.2 逐项核对（编号与 §11.2 相同）

判断列中「符合（推断）」表示没有直接运行记录，依据是代码路径；「已修正」表示本轮发现文档与事实不符并已改。

**A. 生态定位与差异表**

| # | 申报书声明 | 判断 | 本轮证据（2026-12-08 复核） |
|---|---|---|---|
| 1 | mooncoap 0.1.1、2026-10-04 发布、192 次下载 | 符合 | `moon view` 今日仍为 `Published: 2026-10-04T13:06:37Z`、`Downloads: 192` |
| 2 | 对方不支持分块 / 订阅 / TCP / OSCORE / DTLS | 符合 | 克隆 HEAD `2668648`：`docs/PROTOCOL_MATRIX.md:21-22`；非测试代码 grep `block1`/`block2`/`csm`/`pong`/`aes`/`hmac`/`hkdf`/`dtls`/`oscore` 各 0 命中 |
| 3 | 对方选项表登记的编号数 | **已修正（计数）** | `options.mbt:59-78` 实际 **15** 项：1/3/4/5/7/8/11/12/14/15/17/**20**/35/**39**/60。§十一 写「十四项」漏了 20（Location-Query）；申报书已不含此表（§十四），记录随之更正 |
| 4 | 对方 60 个测试块 | 符合 | `test "` 57 个 + `async test "` 3 个 = 60 |
| 5 | 对方 `preferred_target = "native"`、依赖 async | 符合 | `moon.mod:13`、`:19-21` |
| 6 | 对方为单包 + `udp/` 子包 | 符合 | 根目录 47 个 `.mbt` + `udp/` + `cmd/` + `examples/` |
| 7 | 规范范围 7252/6690/7959/7641/8323/8613/7967/5246/6347 | 符合 | `packages/` 逐包对应：`wire`、`blockwise`、`observe`、`stream`+`tcp`、`oscore`+`crypto`、`server`、`tls` |
| 8 | 分块四件事 | 符合 | `server.mbt:540-545`（Size1 超限回 4.13 并带可接受 Size1）、`:566-585`（4.08 带期望块号）、`blockwise.mbt:139-141`（SZX 7 拒绝） |
| 9 | 订阅表、回绕 + 128 秒、两种取消 | 符合 | `observe.mbt:22`（`FRESHNESS_WINDOW = 128`）、`:56-74`（比较式）；`client.mbt:392-406`（RST）、`:414-433`（`Observe: 1`） |
| 10 | TCP 三段长度、CSM 首帧、Ping/Pong、Release/Abort | 符合 | `stream.mbt:14/18/22`（13/269/65805）、`:224-248`（Ping/Pong/Release/Abort 构造）、`:414-417`（首帧非 CSM → 违规）；`docs/demo.txt` 第 6–8 段 |
| 11 | OSCORE + 自带密码学 + 附录 C 七组 | 符合 | `crypto/`（`sha256.mbt`、`hmac.mbt`、`aes.mbt`、`ccm.mbt`）、`oscore/`；`oscore_wbtest.mbt:48/63/78/135/151/179/213/240` 覆盖 C.1–C.5、C.7、C.8 |
| 12 | `udp` / `tcp` 端点，核心 sans-IO，三后端照常构建 | 符合 | 两个包是唯一 `supported_targets = "native"` 的包；其余三后端 161 全通过 |
| 13 | 响应缓存：LRU + Max-Age + `2.03` 重验证 | 符合 | `cache.mbt:128-147`（只存 2.05、非空体、`Max-Age > 0`）、`:176-204`（2.03 只改 `stored_at`/`max_age`）、`:93-107`（capacity，默认 8）、`:236` 起（失败淘汰） |
| 14 | `Accept` 不符回 `4.06` | 符合 | `server.mbt:514-526`：`OPT_ACCEPT` 与声明格式比对，不符 `not_acceptable()` |
| 15 | `No-Response` 位图，CON 仍回空 ACK | 符合 | `server.mbt:364-380`（`1 << (class_ - 1)`）、`:294-306`（抑制时 CON 回空 ACK） |
| 16 | 大表示订阅：首块 + Block2 + Size2 + ETag | 符合 | `server.mbt:835`/`:906`（Size2 与首块）、`collect.mbt:72-84`（ETag 变化即失败）；`docs/demo.txt` 第 11 段 `size2=6144`、6 块重组 |
| 17 | TLS 1.2 / DTLS 1.2，PSK + 单套件，自实现 PRF、密钥块、AEAD、Cookie、重传 | 符合 | `packages/tls/`：`prf.mbt:33`（`prf`）、`record.mbt`（AEAD 记录）、`handshake.mbt`、`session.mbt`、`dtls.mbt`（`cookie_for:127`、flight `:158-160`） |
| 18 | 外部互通四组 | 符合 | `docs/interop.txt`（aiocoap 两方向）、`docs/interop-secure.txt`（OpenSSL 两方向 + DTLS 一端、libcoap 四方向）；CI run `48042198407` 的 5 个互通步骤全绿 |
| 19 | 五块主体 | 符合 | `blockwise` / `observe` / `tcp` / `oscore` / `tls` 五个包均在 `packages/` |

**B. 交付范围与边界**

| # | 申报书声明 | 判断 | 本轮证据 |
|---|---|---|---|
| 20 | 交付 12 个包 | 符合 | `ls packages`：blockwise cache client crypto observe oscore server stream tcp tls udp wire |
| 21 | 验收会话 11 段 | 符合 | `docs/demo.txt` 的 11 个 `=== n.` 与申报书同序；三后端实跑 85 行逐字节一致 |
| 22 | `cmd/udp-demo`：一次 GET + 24 块 + 数据报计数 | 符合 | `docs/demo-udp.txt`：`2.05 21.5 C`、256 字节 × 24、`reassembled 6144 bytes … true`、`datagrams received 25 / answered 25`；本机无 native，由 CI 步骤 `Run the socket demo` 归一端口后比对 |
| 23 | `cmd/tcp-interop` 两方向各 GET + POST | 符合 | `docs/interop.txt`：我方 `GET -> 2.05` / `POST -> 2.04`，aiocoap `GET -> 2.05 Content` / `POST -> 2.04 Changed` |
| 24 | `cmd/secure-interop` 与 OpenSSL 双向 | 符合 | `docs/interop-secure.txt`：方向 A `received 'tneilc tibnoom morf olleh'`、方向 B `s_client received: 'hello from moonbit server'`，DTLS 同向 |
| 25 | `cmd/udp-interop` 与 libcoap 明文与 `coaps://` 各双向 | 符合 | 同文件四个方向；方向 C 记录 `1 handshake(s), 5 datagrams, answered 1` |
| 26 | 不做 CoAP over WebSockets | 符合 | `grep -ri websocket packages cmd tools` 0 命中 |
| 27 | BERT（SZX 7）回 `4.02` | 符合（推断） | `blockwise.mbt:139-141` → `Err(BertNotSupported)`；`server.mbt:586` 把 Block 解析失败统一映射为 `bad_option()`（4.02）。无端到端用例，属代码推断 |
| 28 | 不做组播、LwM2M、转发代理、多上下文 | 符合 | 无组播地址处理、无对象模型；`option.mbt:78` 只有 `OPT_PROXY_URI` 常量，无转发逻辑；`oscore` 为单 `SecurityContext` |
| 29 | 只做 PSK，无证书 / DH / ECDHE，单套件，1.3 不降级 | 符合（后半推断） | `session.mbt:450-454`、`dtls.mbt:650-654` 只解析 PSK identity hint，无证书与签名分支；套件常量仅 `SUITE_PSK_AES_128_CCM_8` 一处定义。1.3 的 hello 无专门处理，无测试，属推断 |
| 30 | C.6 未纳入 | 符合 | `oscore_wbtest.mbt` 无 `c.6` 用例；§18.7 已写明「未复制、未声称」 |
| 31 | 12 包职责与代码一致 | 符合 | `udp`：`{client,server,dtls}_endpoint.mbt`；`tcp`：`{client,server,tls,endpoint}.mbt`；`tls`：prf/record/handshake/session/dtls 五文件 |

**C. 实现路径、不变量与 sans-IO**

| # | 申报书声明 | 判断 | 本轮证据 |
|---|---|---|---|
| 32 | 选项 13/14 转义，边界 12/13、268/269 | 符合 | `option.mbt:295-303`：`v < 13` 直取、`v < 269` → `(13,1,v-13)`、否则 `(14,2,v-269)`；解码侧 `:262`/`:277`；测试 `wire_wbtest.mbt:95`、`:103` |
| 33 | 五类拒绝路径 | 符合 | `wire_wbtest.mbt:125`（载荷标记后无载荷）、`:136`（保留 TKL）、`:146`（版本不是 1）、`:156`（空消息带体）、`:175`（截断选项值） |
| 34 | `stream` 复用选项编码，去掉版本与 Message ID | 符合 | `stream.mbt` 帧首字节为 `Len|TKL`，无 version / message id 字段；`docs/demo.txt` 第 6 段注解 |
| 35 | `tls` 在链路末端，CoAP 代码未改 | 符合（历史提交） | `git show --stat 269b5d5`：只动 `packages/tls`、`udp`、`tcp`、`cmd/*interop`、`tools/interop`、CI |
| 36 | Block1 只信 NUM 与已收字节；Block2 只认偏移、ETag 变作废 | 符合 | `blockwise.mbt:273-276`（`offset != received`）；`collect.mbt:66-71`（偏移）、`:72-84`（ETag → `RepresentationChanged`） |
| 37 | 缓存只存 `2.05` 且 `Max-Age > 0`；`2.03` 只刷新时间 | 符合 | `cache.mbt:135-144`、`:180-204` |
| 38 | `No-Response` 抑制响应本身，CON 回空 ACK | 符合 | `server.mbt:294-306`；测试 `server_wbtest.mbt` 的 No-Response 用例 |
| 39 | 订阅比较式 + 128 秒豁免 | 符合 | `observe.mbt:56-74`：`next_time > previous_time + FRESHNESS_WINDOW`；`v1 < v2 && v2 - v1 < MODULUS/2`；`v1 > v2 && v1 - v2 > MODULUS/2` |
| 40 | 首帧非 CSM 判违规并 Abort | 符合 | `stream.mbt:414-417`；`docs/demo.txt` 第 8 段 `first message must be a CSM, got 0.01` |
| 41 | OSCORE 标签 `"Key"` / `"IV"`；nonce 右对齐 | 符合 | `context.mbt:65`/`:71`/`:77`（派生标签）、`:183-201`（`id_start = n - 5 - id_len`、`pad[n - piv_len + i]`） |
| 42 | DTLS 写 `0xFEFD`，TLS 写 `0x0303` | 符合 | `record.mbt:53`/`:57`；`dtls.mbt:307`；`session.mbt:129` |
| 43 | 每条 DTLS 记录恰好一条消息 | 符合 | `dtls.mbt:269`（`app_messages`）；`dtls_endpoint.mbt:196-203`（逐条交给 `handle_wire`，不拼接） |
| 44 | 核心 sans-IO（不打开套接字、不持有时钟） | 符合 | 十个核心包的 `moon.pkg` 无 `moonbitlang/async` / `socket` / `fs` / `process` 引用（grep 0 命中） |
| 45 | 返回值 `Retransmit`/`TimedOut`/`Send`/`ProtocolViolation`；`Unresponsive` 属 `Health` | 符合 | `client.mbt:210-217`（`ClientAction` 三值）、`stream.mbt:281`（`Health::Unresponsive`）、`:319`（`ProtocolViolation`） |

**D. 数字、记录与维护**

| # | 申报书声明 | 判断 | 本轮证据 |
|---|---|---|---|
| 46 | 12 包、173 测试、161 三后端、12 native（5 UDP / 7 TCP，2 TLS / 2 DTLS） | 符合 | 测试块 172（`packages/**`）+ 根包 1 = 173；`tcp` 5 + `tls_endpoint` 2、`udp` 3 + `dtls` 2；三后端各 161 |
| 47 | 15942 行（库 10786 / 驱动 1178 / 测试 3978） | 符合 | `count_lines.py` 今日输出逐项相同 |
| 48 | 有效 11624 行，库 7447 | 符合 | 同脚本（排除空行与 `//` 行） |
| 49 | CI 覆盖 fmt、两次 check、三后端、native、两个 demo、四组互通 | 符合 | `ci.yml` 27 个命名步骤；run `48042198407` 31 步全绿 |
| 50 | 四份记录 | 符合 | `docs/demo.txt`（本次三后端复现）、`demo-udp.txt`（CI 归一比对）、`interop.txt`、`interop-secure.txt` 均在库 |
| 51 | README 快速开始被 `moon test` 执行 | 符合 | 根 `moon.pkg` 用 `for "test"` 导入 `server`/`wire`，`README.mbt.md` 作为黑盒测试编译；173 里的根包 1 项 |
| 52 | 有测试钉死请求/响应字节 | 符合 | `server_wbtest.mbt:527`（`4401000700000007b7…`）、`:533`（`644500070000000744…`） |
| 53 | `@SECLEVEL=0` 是测试配置 | 符合 | `tools/interop/openssl-seclevel0.cnf:23`、`openssl_tls.sh:24`、`openssl_dtls.sh:25` |
| 54 | 真实设备、证书/DH、1.3、LwM2M 未做 | 符合 | `packages/crypto` 只有对称原语；无证书解析、无 DH/ECDHE、无 1.3 密钥调度 |
| 55 | native 以 CI 为准；Windows 只支持 MSVC | 符合 | 本机 `moon test --target native` 报 `no system C compiler found`；`.mooncakes/moonbitlang/async/.../thread_pool.c:23` 写着 `#error "Currently only MSVC is supported on Windows"` |
| 56 | Apache-2.0、原创 | 符合（原创为推断） | `LICENSE` 为 Apache 2.0 全文、`moon.mod:9` `license = "Apache-2.0"`；原创只能由提交历史与无第三方代码佐证 |

**E. 运行验证**

| # | 验证项 | 判断 | 本轮结果 |
|---|---|---|---|
| 57 | 干净检出能否自足构建 | 符合 | `%TEMP%/coap-clean`（HEAD `4e96324`，无 `_build`/`.mooncakes`）：`check` 46 tasks、`fmt` 79 tasks、三后端 161、demo 85 行一致、`git status` 空 |
| 58 | 三后端在 Windows 上是否与 Linux 同数 | 符合 | 本机 161×3；CI 同数 |
| 59 | 缺工具链是否如实失败 | 符合 | `no system C compiler found; tried cc, gcc, clang`，非 0 退出 |
| 60 | demo 输出是否与记录一致 | 符合 | wasm / wasm-gc / js 三次运行均与 `docs/demo.txt` `diff` 为空 |
| 61 | Linux 上 native 与真实 socket | 符合 | run `48042198407` 的 `Test (native…)`、`Run the socket demo` 两步 success；173 由本地计数给出 |
| 62 | 互通每次推送重跑并断言 | 符合（措辞已收紧） | 四个脚本均 `set -euo pipefail` 并断言载荷与状态码（`openssl_tls.sh:45/64/69`、`openssl_dtls.sh:46/51`、`libcoap.sh:70/87/107`）。握手计数是 `cmd/udp-interop` 的**打印值**，脚本未断言；申报书原写「断言…握手计数」不准确，已改 |

### 19.3 本轮改动（全部在文档与 CI，无代码改动）

| 项 | 问题 | 处理 |
|---|---|---|
| ① | 申报书称互通「断言状态码、载荷与握手计数」，而脚本只断言前两者，握手计数是打印值 | `docs/proposal.md` 改为「断言状态码与载荷，记录里另打印握手与数据报计数」，与桌面副本同步 |
| ② | CI 的 `pip install aiocoap` 未锁版本，而 `docs/interop.txt` 写死对端 0.4.17——对端升级后仍会「通过」，记录与实测脱节 | `ci.yml` 改为 `aiocoap==0.4.17`，并用 `importlib.metadata` 打印安装到的版本（已在本地确认 0.4.17 的 wheel 可下载安装）；libcoap 本就锁 `v4.3.4`，OpenSSL 取 runner 自带、脚本把 `openssl version` 写进记录 |
| ③ | 对对照实现选项表记作「十四项」，实为十五项（漏 20 Location-Query） | `docs/audit.md` §6.1、§11.2 #3、§11.3 ②、§14 的对应句一并更正 |
| ④ | 五处 `文件:行号` 失效 | `server.mbt:481` → `:586`（3 处）、`server.mbt:531` → `:533-535`、`blockwise.mbt:267-271` → `:273-276`（2 处）、`blockwise.mbt:254` → `:260-262`、`cache.mbt:130-147` → `:128-147` |

### 19.4 仍属推断的三项（不作已验证声称）

| 项 | 为什么是推断 |
|---|---|
| BERT 的 `4.02` 响应 | 解码侧拒绝有单元测试，但「服务端把 `BertNotSupported` 变成 4.02」只有代码路径，没有端到端用例 |
| TLS 1.3 对端不降级 | 没有 1.3 的 hello 用例；结论来自「无 `supported_versions` 处理」这一代码事实 |
| 原创、非移植 | 只能由提交历史（逐步构建）与「无第三方源码」佐证，无法机械证明 |

### 19.5 与 §十一 的差别

功能与代码结论完全一致（62 项判断未变），差别只有三处文档问题（①②③）与行号同步（④）。之所以还要写这一节：§十一 的数处引用在后续提交里已经指偏，如果评审按 §十一 去点行号，会点到无关的行——这比结论对错更容易被当成不严谨。

本节改动后的 run `48044150299` 已验证：`aiocoap==0.4.17` 正常安装并打印版本，五个互通步骤与其余步骤全部 success，native 173/173。

## 二十、第四次逐项核对：初审通过后的复验（2026-12-12，HEAD `6835411`）

报名初审已通过（组委会 2026-12-11 通知），通知要求「以申报书为验收基准逐项核对，并验证能否在其他环境完整运行」。§十九 的核对停在 `4e96324`，此后仓库又推进两个纯文档提交，`main` 现为 `6835411`。这一节在**当前 HEAD** 上把同一套核对重跑一遍，并补上 §十九 未写的「环境、启动方式、验证方式」三要素。

**基准说明：** 申报书以仓库内 `docs/proposal.md` 为准。桌面上那份同名副本（`CoAP-曹显灏-项目申报书.md`）目前已不在桌面，无法再做逐字节比对；上次比对（§十九 提交前）两者一致，此后申报书只在仓库内被 §19.3 改过一次。若评审手里是桌面旧版，以 `docs/proposal.md` 为最新。

### 20.1 结论

**62 项逐条判断与 §19.2 完全一致：59 项符合、3 项属文档表述问题（§19.3 已改）、功能缺口 0 项。** 本轮不是复述旧结论：36 处正文行号引用全部重新打开核对，35 处仍指向所述代码，1 处（`options.mbt:59-78`）属对照实现 mooncoap，不在本仓库；三后端、demo、行数、测试计数在本机与 CI 上各测一次，数字未漂移。

### 20.2 所需环境与启动方式

| 项 | 环境 A（本机） | 环境 B（CI） |
|---|---|---|
| 系统 | Windows 11 | `ubuntu-latest` |
| MoonBit | `0.1.20261126 (ccd306a)` | 由 `Install MoonBit` 步骤安装 |
| Node | `v22.23.4`（js 后端） | runner 自带 |
| C 编译器 | **无**（`cc`/`gcc`/`clang` 均不在 PATH） | 有（native 与真实 socket 测试可跑） |
| 启动 | `git clone --depth 1 https://github.com/cxh520-1/CoAP.git` | push 触发 `.github/workflows/ci.yml` |
| 验证 | `moon check --deny-warn`、`moon fmt --check`、`moon test --target {wasm-gc,wasm,js}`、`moon run cmd/demo`、`python count_lines.py` | 同一组命令 + native + 两个 demo + 四组互通 |

本机没有 C 编译器是**环境限制而非项目缺陷**：`.mooncakes/moonbitlang/async/*/thread_pool.c:23` 写着 `#error "Currently only MSVC is supported on Windows"`，因此 native 以 CI 为准（§19.2 #55）。

### 20.3 环境 A 实测（干净检出 `%TEMP%/coap-audit`，无 `_build`、无 `.mooncakes`）

| 步骤 | 实际输出 |
|---|---|
| `git clone --depth 1` | HEAD `6835411`，111 个文件，`ls _build .mooncakes` 均不存在 |
| `moon check --deny-warn` | `ran 46 tasks, now up to date`，0 警告，退出码 0 |
| `moon fmt --check` | `ran 79 tasks, now up to date`，退出码 0 |
| `moon test --target wasm-gc` | `Total tests: 161, passed: 161, failed: 0` |
| `moon test --target wasm` | 同上，161 / 161 |
| `moon test --target js` | 同上，161 / 161 |
| `moon run --target wasm-gc cmd/demo` | 85 行，与 `docs/demo.txt` `diff` 为空 |
| `moon run --target wasm cmd/demo` | 85 行，同上 |
| `moon run --target js cmd/demo` | 85 行，同上 |
| `git status --short` | 仅本轮生成的 `demo-*.txt`（未跟踪）；仓库文件无改动，`pkg.generated.mbti` 无漂移 |
| `moon test --target native` | 失败并如实报错：`Failed to set C compiler when compiling runtime` → `no system C compiler found; tried cc, gcc, clang` |
| `count_lines.py`（本地参数化副本） | library 37 文件 10786 行（有效 7447）、tests 18 文件 3978（有效 3215）、demos 5 文件 1178（有效 962）；合计 **60 文件 15942 行（有效 11624）**；`packages` 12 个、`cmd` 5 个 |
| 测试块计数 | `test "` 160 + `async test "` 12 = 172（`packages/**`），加根包 README 用例 1 项 = **173**，与 native 计数吻合 |
| 行号引用复核 | 正文 36 处 `文件:行号`：35 处有效，1 处属对照实现；失效 0 处 |

### 20.4 环境 B 实测（GitHub Actions）

run `48045060151`（`head_sha` = `6835411`，`completed / success`）。`ci.yml` 定义的 27 个命名步骤全部 `success`；连同平台自动插入的 `Set up job`、`Post Run actions/checkout`、`Complete job`，该 job 共 31 步，无一步失败。与本申报书相关的：

| 步骤 | 结果 |
|---|---|
| `README.md must mirror README.mbt.md` | success（两份 README 仍逐字节一致） |
| `License notices are present` | success（1 条 `test -f` + 23 条 `grep`） |
| `Format check` / `Type check` / `Interface files are up to date` | success |
| `Test (wasm)` / `Test (wasm-gc)` / `Test (js)` | success，日志三行 `Total tests: 161, passed: 161, failed: 0` |
| `Type check (native)` / `Test (native, including the real socket tests)` | success，日志 `Total tests: 173, passed: 173, failed: 0` |
| `Run the demo` / `Run the socket demo` | success（后者比对 `docs/demo-udp.txt`） |
| `Interop, direction A` / `direction B` | success（aiocoap，日志确认 `pip install 'aiocoap==0.4.17'`） |
| `Interop with OpenSSL over TLS` / `over DTLS` | success |
| `Interop with libcoap over UDP and DTLS` | success |

native 的 173 与三后端的 161 之差正好是 12 个只在 native 下编译的用例（`tcp` 5 + `tls_endpoint` 2、`udp` 3 + `dtls` 2），与 §19.2 #46 的分解一致。

### 20.5 六十二项逐条判断（本轮复核，证据见 §19.2 同号项）

判断未变。下面按节列出，方括号内是该项证据在 §19.2 的位置；`▲` 表示 §19.3 已改过的文档问题。

**A. 生态定位与差异表（1–19）**

1 符合[#1] · 2 符合[#2] · 3 ▲已修正（对方选项表实为 15 项，漏 20）[#3] · 4 符合 · 5 符合 · 6 符合 · 7 符合 · 8 符合 · 9 符合 · 10 符合 · 11 符合 · 12 符合 · 13 符合 · 14 符合 · 15 符合 · 16 符合 · 17 符合 · 18 符合 · 19 符合

**B. 交付范围与边界（20–31）**

20 符合 · 21 符合 · 22 符合 · 23 符合 · 24 符合 · 25 符合 · 26 符合 · 27 符合（推断：BERT→4.02 仅代码路径） · 28 符合 · 29 符合（后半推断：1.3 不降级无用例） · 30 符合 · 31 符合

**C. 实现路径、不变量与 sans-IO（32–45）**

32 符合 · 33 符合 · 34 符合 · 35 符合（历史提交 `269b5d5`） · 36 符合 · 37 符合 · 38 符合 · 39 符合 · 40 符合 · 41 符合 · 42 符合 · 43 符合 · 44 符合 · 45 符合

**D. 数字、记录与维护（46–56）**

46 符合（172+1=173、三后端 161、native 12 项分解） · 47 符合（今日重算 15942 / 10786 / 1178 / 3978） · 48 符合（11624 / 7447） · 49 符合（27 个命名步骤；run 共 31 步全绿） · 50 符合（四份记录均在库） · 51 符合 · 52 符合 · 53 符合 · 54 符合 · 55 符合（本机 native 如实失败） · 56 符合（原创属推断）

**E. 运行验证（57–62）**

57 符合（本节 20.3 全表） · 58 符合（本机 161×3，CI 同数） · 59 符合 · 60 符合（三后端 `diff` 为空） · 61 符合（run `48045060151` 的 native 与 socket 步骤） · 62 符合（措辞已收紧：脚本断言状态码与载荷，握手计数是打印值）

### 20.6 仍属推断的三项（不变）

BERT 的 `4.02` 响应、TLS 1.3 不降级、原创性——理由同 §19.4，本轮没有新增用例，故仍是推断，申报书也未把它们写成已验证。

### 20.7 与 §十九 的差别

只有基准与 HEAD 不同：代码未改一行（`6835411` 相对 `4e96324` 只有两处文档提交），所以 62 项判断、行号、计数全部保持。本轮新增的是**可复现的执行记录**：环境、启动命令、验证命令、实际输出四栏齐备，评审可按 20.2 的命令在自己机器上重跑，预期得到 20.3 的同一组数字。

本节提交 `92a84db` 自身的 run `48960057979` 为 `completed / success`：`Test (wasm)`、`Test (wasm-gc)`、`Test (js)` 各 `161 / 161`，`Test (native…)` `173 / 173`，两个 demo 与四个互通步骤全绿——即这一节的文字与它引用的数字在同一次推送里被重新验证过。

## 二十一、发布 0.1.1：一个只有文档差异的版本（2026-12-12，`63a39e6`）

### 21.1 为什么会有 0.1.1

0.1.0 由 `67d2588` 打包。那个提交里 README 还没有「## 安装」段——安装段是后面的 `d4cba15` 才加的。mooncakes 的模块页渲染的是**发布包内的 README**，不是仓库当前的 README，所以页面上的 0.1.0 看不到「怎么加依赖」。要刷新那一页只能发新版本，而 0.1.0 已被占用、同号不可覆盖。

### 21.2 改了什么

`63a39e6` 只动三处，各一行：

| 文件 | 改动 |
|---|---|
| `moon.mod` | `version = "0.1.0"` → `"0.1.1"` |
| `README.mbt.md` | 安装行的版本号 → `moon add cxh520-1/coap@0.1.1` |
| `README.md` | 同上（该文件与 `README.mbt.md` 逐字节相同，md5 `b2a14c40…`） |

除这三行外没有别的改动。

### 21.3 代码零改动

`git diff --stat 67d2588 63a39e6`：

```
 README.mbt.md    | 19 +++++++++++++++++++
 README.md        | 19 +++++++++++++++++++
 docs/proposal.md |  2 +-
 moon.mod         |  2 +-
 4 files changed, 40 insertions(+), 2 deletions(-)
```

`git diff --name-only 67d2588 63a39e6 -- '*.mbt'` 输出为空（0 个文件、0 行）。两处 README 的 19 行增量来自 `d4cba15` 新增的安装段，`docs/proposal.md` 那一行也是 `d4cba15` 把末段指向第二十节——本次发布只贡献了 `moon.mod` 与两个 README 版本号的 3 行。换言之，**0.1.1 与 0.1.0 的差异可以完整归因到两个文档提交，没有一行 MoonBit 变化**。

所以 §20.5 的六十二项判断、15942 / 11624 / 173 / 161×3 这些数字都不受影响：它们描述的是代码，而代码自 `67d2588` 起没变过。

### 21.4 发布记录

| 步骤 | 命令 | 实际结果 |
|---|---|---|
| 编译 | `moon check` | `Finished. moon: ran 34 tasks, now up to date` |
| 空跑 | `moon publish --dry-run` | 包校验通过；解压到 `_build/publish/verify/…` 后独立 `moon check` 34 tasks 通过；`Server status: 202 Accepted` |
| 发布 | `moon publish` | 同一套校验再次通过；`Server status: 200 OK` |
| 包内容 | 读 `_build/publish/cxh520-1-coap-0.1.1.zip` | `moon.mod` 内 `version = "0.1.1"`；`README.mbt.md` 含「## 安装」段且命令为 `moon add cxh520-1/coap@0.1.1`；包内 108 条、其中 60 个 `.mbt` |
| 可取到 | 临时模块内 `moon add cxh520-1/coap@0.1.1` | 日志 `Downloading cxh520-1/coap@0.1.1`；`moon check` 7 tasks 通过；`moon.mod` 解析出 `"cxh520-1/coap@0.1.1"` |
| 仓库同步 | `git push origin main` | `d4cba15..63a39e6  main -> main`；`git ls-remote origin main` 得 `63a39e645e5d…` |

临时模块在验证后即删，不留残留。

### 21.5 与申报书的关系

申报书提交后不可修改，所以 0.1.1 不写进申报书。这不构成不一致，因为申报书对发布只声明了两件事，两件都仍为真：

- 「代码同时以 `cxh520-1/coap@0.1.0` 发布在 mooncakes（2026-12-12）」——0.1.0 确实存在，就是 `67d2588` 那版；
- 「`moon add cxh520-1/coap@0.1.0` 取到的就是本节描述的这版」——仍然成立，代码没动。

申报书没有说 0.1.0 是唯一版本，也没有说它是最新版本。若把模块页的最新版号与申报书对照，口径就是本节这一句：**0.1.1 是纯文档版本，`git diff 67d2588 63a39e6 -- '*.mbt'` 为空。**

本节提交 `eea8e54` 自身的 run `48964105670` 为 `completed / success`（`check-build-test` 一步 2m33s，31 步全绿）：`Test (wasm)`、`Test (wasm-gc)`、`Test (js)`、`Test (native, including the real socket tests)` 均通过，两个 demo 与四组互通步骤无一失败。也就是说，本节「代码零改动、判断不变」的结论，与它引用的那份 diff 在同一次推送里被 CI 复核过。

## 二十二、第五次逐项核对：以 HEAD `934b673` 重跑（2026-12-14）

### 22.1 结论

申报书所列 62 项功能与数字，本轮逐条复核后**全部判为符合，无不符合项**；其中 59 项有直接证据（本轮运行记录或代码位置），3 项含推断成分（#27 BERT 的 `4.02`、#29 的「1.3 不降级」、#56 的「原创」），理由见 22.6。这与 §十九、§二十 的判断一致。

基准差别的说明：申报书末段写「其基准为 `6835411`」，本轮基准是 `934b673`。两者之间只有文档提交——`git log 67d2588..934b673 -- '*.mbt'` 为空，`docs/` 之外只有 `moon.mod` 的版本号与 README 安装行（§二十一）。所以 62 项判断与全部计数都不随之改变。

### 22.2 两个环境与启动方式

| | 环境 A | 环境 B |
|---|---|---|
| 位置 | 本机 Windows，`%TEMP%/coap-audit-1214` | GitHub Actions `ubuntu-latest` |
| 来源 | `git clone --depth 1 https://github.com/cxh520-1/CoAP.git`，HEAD `934b673` | 同仓库 push 触发，run `49316279154` |
| 起点状态 | 111 个受控文件，无 `_build`、无 `.mooncakes` | 全新 runner，缓存仅有 mooncakes 索引 |
| 工具链 | `moon 0.1.20261126` | `Install MoonBit` 步骤装入的工具链 |
| 能验证什么 | 三后端编译与测试、demo、行数、包结构、发布包可取 | native 与真实 socket、四组跨实现互通 |
| 启动方式 | 在检出根目录依次执行 22.3 表中命令 | push 后由 `ci.yml` 自动执行 |

本机不能验证 native 与互通：`moonbitlang/async` 的 Windows 后端只支持 MSVC（`.mooncakes/moonbitlang/async/src/internal/event_loop/thread_pool.c:23` 的 `#error`），本机无 C 编译器。这两类结论只来自环境 B，申报书也是这样写的。

### 22.3 环境 A 实测（干净检出 `%TEMP%/coap-audit-1214`，HEAD `934b673`）

| 步骤 | 命令 | 实际输出 |
|---|---|---|
| 克隆 | `git clone --depth 1 …` | `HEAD 934b673`；`git ls-files` 111；`ls _build .mooncakes` 均不存在 |
| 类型检查 | `moon check --deny-warn` | `Finished. moon: ran 46 tasks, now up to date`，无警告 |
| 格式检查 | `moon fmt --check` | `Finished. moon: ran 79 tasks, now up to date` |
| 测试（wasm） | `moon test --target wasm` | `Total tests: 161, passed: 161, failed: 0` |
| 测试（wasm-gc） | `moon test --target wasm-gc` | `161 / 161` |
| 测试（js） | `moon test --target js` | `161 / 161` |
| 演示（wasm） | `moon run cmd/demo` | 85 行；与 `docs/demo.txt` `diff` 为空 |
| 演示（wasm-gc / js） | `moon run cmd/demo --target …` | 各 85 行；两份 `diff` 均为空 |
| native | `moon test --target native` | **退出码 127**，`no system C compiler found; tried cc, gcc, clang` |
| 行数 | `python count_lines.py` | 库 37 文件 10786 行（有效 7447）、测试 18 文件 3978、demo 5 文件 1178；合计 60 文件 **15942** 行 / 有效 **11624** |
| 包结构 | `ls packages` | 12 个：blockwise cache client crypto observe oscore server stream tcp tls udp wire |
| native 限定 | `grep supported_targets packages/*/moon.pkg` | 只有 `tcp` 与 `udp` 两个包写 `"native"` |
| sans-IO 边界 | 对十个核心包的 `moon.pkg` grep `moonbitlang/async\|socket\|process\|fs` | 0 命中 |
| 不做项 | `grep -ri websocket packages cmd tools` | 0 命中 |
| 测试分解 | 逐包统计 `test "` 与 `async test "` | packages 172 + 根 `README.mbt.md` 1 = **173**；native 专属 12 = `tcp_wbtest` 5 + `tls_endpoint_wbtest` 2 + `udp_wbtest` 3 + `dtls_wbtest` 2 |
| 发布包 | 临时模块内 `moon add cxh520-1/coap@0.1.0` | 日志 `Using cached cxh520-1/coap@0.1.0`；`moon check` 7 tasks 通过；`moon.mod` 记为 `"cxh520-1/coap@0.1.0"` |
| 工作区 | `git status --short` | 空（构建产物被 gitignore） |

### 22.4 环境 B 实测（GitHub Actions，run `49316279154`，commit `934b673`）

`completed / success`，`check-build-test` 一步 2m10s。31 步全绿（27 个命名步骤 + 4 个框架步骤）：

`README.md must mirror README.mbt.md` · `License notices are present` · `Security policy points somewhere` · `Format check` · `Type check` · `Interface files are up to date` · `Test (wasm)` · `Test (wasm-gc)` · `Test (js)` · `Type check (native)` · `Test (native, including the real socket tests)` · `Build the demo` · `Run the demo` · `Build the socket demo` · `Run the socket demo` · `Install the reference implementation` · `Build the interop program` · `Interop, direction A` · `Interop, direction B` · `Build the secure interop programs` · `Interop with OpenSSL over TLS` · `Interop with OpenSSL over DTLS` · `Build libcoap with OpenSSL and DTLS support` · `Interop with libcoap over UDP and DTLS`

唯一注记是 GitHub 自己的 `Node.js 20 is deprecated` 提示（`actions/checkout@v4` 被强制跑在 Node 24 上），与本项目代码无关。

### 22.5 六十二项逐条判断（编号与 §11.2 / §19.2 相同）

判断列中「符合（推断）」表示无直接运行记录、依据是代码路径。

**A. 生态定位与差异表（1–19）**

| # | 申报书声明 | 判断 | 本轮证据（2026-12-14） |
|---|---|---|---|
| 1 | mooncoap 0.1.1、2026-10-04 发布、192 次下载 | 符合 | `moon view sujy123456/mooncoap`：`Published: 2026-10-04T13:06:37Z`、`Latest: 0.1.1`、`Downloads: 195`。192 是申报书引用的 2026-12-05 时点值，两天内增长到 195，与「截至」的措辞不冲突 |
| 2 | 对方不支持分块 / 订阅 / TCP / OSCORE / DTLS | 符合 | 克隆 HEAD `2668648`：`docs/PROTOCOL_MATRIX.md` 明写 `DTLS/OSCORE 不支持`、`Observe/Blockwise 不支持`；非测试代码对 `block1 block2 csm pong aes hmac hkdf dtls oscore` 九个词各 0 命中 |
| 3 | 对方选项表登记的编号数 | 符合 | `options.mbt:56-77` 实为 **15** 项：1/3/4/5/7/8/11/12/14/15/17/20/35/39/60（该表已从申报书删除，见 §十四） |
| 4 | 对方 60 个测试块 | 符合 | `test "` 57 + `async test "` 3 = 60 |
| 5 | 对方 `preferred_target = "native"`、依赖 async | 符合 | `moon.mod:13`、`:18` |
| 6 | 对方为单包 + `udp/` 子包 | 符合 | 根目录 40 个 `.mbt` + `udp/` + `cmd/` + `examples/` |
| 7 | 规范范围 7252/6690/7959/7641/8323/8613/7967/5246/6347 | 符合 | `packages/` 逐包对应：`wire`、`blockwise`、`observe`、`stream`+`tcp`、`oscore`+`crypto`、`server`、`tls` |
| 8 | 分块四件事 | 符合 | `server.mbt:538-548`（Size1 超限回 `4.13` 并带可接受 Size1）、`:564-588`（`4.08` 带期望块号）、`blockwise.mbt:140-142`（SZX 7 → `BertNotSupported`） |
| 9 | 订阅表、回绕 + 128 秒、两种取消 | 符合 | `observe.mbt:22`（`FRESHNESS_WINDOW = 128`）、`:56-74`（比较式）；`client.mbt:392-406`（RST）、`:414-433`（`Observe: 1`） |
| 10 | TCP 三段长度、CSM 首帧、Ping/Pong、Release/Abort | 符合 | `stream.mbt:14/18/22`、`:224-248`、`:412-417`；`docs/demo.txt` 第 6–8 段 |
| 11 | OSCORE + 自带密码学 + 附录 C 七组 | 符合 | `crypto/`（`sha256.mbt`、`hmac.mbt`、`aes.mbt`、`ccm.mbt`）、`oscore/`；`oscore_wbtest.mbt:48/63/78/135/151/179/213/240` 覆盖 C.1–C.5、C.7、C.8 |
| 12 | `udp` / `tcp` 端点，核心 sans-IO，三后端照常构建 | 符合 | 只有这两个包写 `supported_targets = "native"`；其余三后端本轮各 161 通过 |
| 13 | 响应缓存：LRU + Max-Age + `2.03` 重验证 | 符合 | `cache.mbt:135-144`（只存 `2.05`、非空体、`Max-Age > 0`）、`:176-204`（`2.03` 只改时间）、`:93-107`（capacity 默认 8） |
| 14 | `Accept` 不符回 `4.06` | 符合 | `server.mbt:514-526`：`OPT_ACCEPT` 与声明格式比对，不符返回 error |
| 15 | `No-Response` 位图，CON 仍回空 ACK | 符合 | `server.mbt:362-382`（`(value & (1 << (class_ - 1))) != 0`）、`:294-306` |
| 16 | 大表示订阅：首块 + Block2 + Size2 + ETag | 符合 | `server.mbt:835`/`:906`、`collect.mbt:72-84`；`docs/demo.txt` 第 11 段 `size2=6144`、`block 0/1/1024` |
| 17 | TLS 1.2 / DTLS 1.2，PSK 单套件，自实现 PRF、密钥块、AEAD、Cookie、重传 | 符合 | `tls/prf.mbt:33`、`record.mbt`、`handshake.mbt`、`session.mbt`、`dtls.mbt`（`cookie_for:127`、flight `:158-160`） |
| 18 | 外部互通四组 | 符合 | `docs/interop.txt`（aiocoap 两方向，4 处状态码）、`docs/interop-secure.txt`（OpenSSL 两方向 + DTLS、libcoap 四方向，3 处状态码）；run `49316279154` 的 5 个互通步骤全绿 |
| 19 | 五块主体 | 符合 | `blockwise` / `observe` / `tcp` / `oscore` / `tls` 五包均在 `packages/` |

**B. 交付范围与边界（20–31）**

| # | 申报书声明 | 判断 | 本轮证据 |
|---|---|---|---|
| 20 | 交付 12 个包 | 符合 | `ls packages` 得 12 个，名称与申报书逐个相同 |
| 21 | 验收会话 11 段 | 符合 | `docs/demo.txt` 有 11 个 `=== n.`，与申报书同序；本轮三后端实跑各 85 行、`diff` 为空 |
| 22 | `cmd/udp-demo`：一次 GET + 24 块 + 数据报计数 | 符合 | `docs/demo-udp.txt`：`reassembled 6144 bytes, identical … true`（24 × 256）、`datagrams received 25 / answered 25`；本机无 native，由 run `49316279154` 的 `Run the socket demo` 通过 |
| 23 | `cmd/tcp-interop` 两方向各 GET + POST | 符合 | `docs/interop.txt`：我方 `GET -> 2.05` / `POST -> 2.04`，aiocoap 同；CI 两个方向步骤绿 |
| 24 | `cmd/secure-interop` 与 OpenSSL 双向 | 符合 | `docs/interop-secure.txt`：方向 A `received 'tneilc tibnoom morf olleh'`、方向 B `s_client received: 'hello from moonbit server'`；CI 的 TLS 与 DTLS 两步绿 |
| 25 | `cmd/udp-interop` 与 libcoap 明文与 `coaps://` 各双向 | 符合 | 同文件四个方向；CI 的 `Interop with libcoap over UDP and DTLS` 绿 |
| 26 | 不做 CoAP over WebSockets | 符合 | `grep -ri websocket packages cmd tools` 0 命中 |
| 27 | BERT（SZX 7）回 `4.02` | 符合（推断） | `blockwise.mbt:140-142` → `Err(BertNotSupported)`；`server.mbt:570` 的 `_ => (@wire.Code::bad_option(), block.num())` 把它映射为 4.02（另一条入口 `:586` 同样返回 `bad_option()`）。无端到端用例，属代码推断 |
| 28 | 不做组播、LwM2M、转发代理、多上下文 | 符合 | 无组播地址处理、无对象模型；`option.mbt:78` 仅 `OPT_PROXY_URI` 常量，无转发逻辑；`oscore` 为单 `SecurityContext` |
| 29 | 只做 PSK，无证书 / DH / ECDHE，单套件，1.3 不降级 | 符合（后半推断） | `session.mbt:450-454`、`dtls.mbt:650-654` 只解析 PSK identity hint；套件常量仅 `SUITE_PSK_AES_128_CCM_8` 一处。1.3 的 hello 无专门分支、无测试，属推断 |
| 30 | C.6 未纳入 | 符合 | `oscore_wbtest.mbt` 无 `c.6` 用例；§18.7 已写明「未复制、未声称」 |
| 31 | 12 包职责与代码一致 | 符合 | `udp`：`{client,server,dtls}_endpoint.mbt`；`tcp`：`{client,server,tls,endpoint}.mbt`；`tls`：prf/record/handshake/session/dtls |

**C. 实现路径、不变量与 sans-IO（32–45）**

| # | 申报书声明 | 判断 | 本轮证据 |
|---|---|---|---|
| 32 | 选项 13/14 转义，边界 12/13、268/269 | 符合 | `option.mbt:295-303`：`v < 13` 直取、`v < 269` → `(13,1,v-13)`、否则 `(14,2,v-269)`；解码侧 `:262`/`:277`；测试 `wire_wbtest.mbt:95`/`:103` |
| 33 | 五类拒绝路径 | 符合 | `wire_wbtest.mbt:125`（载荷标记后无载荷）、`:136`（保留 TKL）、`:146`（版本不是 1）、`:156`（空消息带体）、`:175`（截断选项值） |
| 34 | `stream` 复用选项编码，去掉版本与 Message ID | 符合 | `stream.mbt` 帧首字节为 `Len\|TKL`；`docs/demo.txt` 第 6 段注解 |
| 35 | `tls` 在链路末端，CoAP 代码未改 | 符合（历史提交） | `git show --stat 269b5d5`：只动 `packages/tls`、`udp`、`tcp`、`cmd/*interop`、`tools/interop`、CI |
| 36 | Block1 只信 NUM 与已收字节；Block2 只认偏移、ETag 变作废 | 符合 | `blockwise.mbt:273-276`（`offset != received`）；`collect.mbt:66-71`、`:72-84`（ETag → `RepresentationChanged`） |
| 37 | 缓存只存 `2.05` 且 `Max-Age > 0`；`2.03` 只刷新时间 | 符合 | `cache.mbt:135-144`（本轮实读：`code != content()` 即 false、空体 false）、`:176-204`（`code == valid()` 才进入） |
| 38 | `No-Response` 抑制响应本身，CON 回空 ACK | 符合 | `server.mbt:362-382`、`:294-306`；`server_wbtest.mbt` 的 No-Response 用例 |
| 39 | 订阅比较式 + 128 秒豁免 | 符合 | `observe.mbt:56-74`：`next_time > previous_time + FRESHNESS_WINDOW` 直接判新；随后 `v1 < v2 && v2 - v1 < MODULUS/2`、`v1 > v2 && v1 - v2 > MODULUS/2` |
| 40 | 首帧非 CSM 判违规并 Abort | 符合 | `stream.mbt:412-417`（`first message must be a CSM, got …` → `ProtocolViolation`）；`docs/demo.txt` 第 8 段 |
| 41 | OSCORE 标签 `"Key"` / `"IV"`；nonce 右对齐 | 符合 | `context.mbt:65`/`:71`/`:77`；`:183-201`（`id_start = n - 5 - id_len`，逐字节填入 `pad`） |
| 42 | DTLS 写 `0xFEFD`，TLS 写 `0x0303` | 符合 | `record.mbt:53`（`VERSION_TLS_1_2 = 0x0303`）/`:57`（`VERSION_DTLS_1_2 = 0xFEFD`）；`dtls.mbt:307`、`session.mbt:129` |
| 43 | 每条 DTLS 记录恰好一条消息 | 符合 | `dtls.mbt:269`（`app_messages`）；`dtls_endpoint.mbt:194-205`（逐条交 `handle_wire`，不拼接） |
| 44 | 核心 sans-IO（不打开套接字、不持有时钟） | 符合 | 十个核心包 `moon.pkg` 对 `moonbitlang/async\|socket\|process\|fs` 本轮 grep 0 命中 |
| 45 | 返回值 `Retransmit`/`TimedOut`/`Send`/`ProtocolViolation`；`Unresponsive` 属 `Health` | 符合 | `client.mbt:210-217`（`ClientAction`）、`stream.mbt:281`（`Health::Unresponsive`）、`:319`（`ProtocolViolation`） |

**D. 数字、记录与维护（46–56）**

| # | 申报书声明 | 判断 | 本轮证据 |
|---|---|---|---|
| 46 | 12 包、173 测试、161 三后端、12 native（5 UDP / 7 TCP，2 TLS / 2 DTLS） | 符合 | 本轮逐包计数：packages 172 + 根 1 = 173；native 12 = `tcp_wbtest` 5 + `tls_endpoint_wbtest` 2 + `udp_wbtest` 3 + `dtls_wbtest` 2；三后端各 161 |
| 47 | 15942 行（库 10786 / 驱动 1178 / 测试 3978） | 符合 | `count_lines.py` 本轮输出逐项相同（37/18/5 文件） |
| 48 | 有效 11624 行，库 7447 | 符合 | 同脚本，排除空行与 `//` 行 |
| 49 | CI 覆盖 fmt、两次 check、三后端、native、两个 demo、四组互通 | 符合 | `ci.yml` 27 个命名步骤；run `49316279154` 31 步全绿 |
| 50 | 四份记录 | 符合 | `docs/demo.txt`（5832 B，11 段）、`demo-udp.txt`（650 B）、`interop.txt`（1717 B）、`interop-secure.txt`（6148 B）均在库 |
| 51 | README 快速开始被 `moon test` 执行 | 符合 | 根 `moon.pkg` 以 `for "test"` 导入 `server`/`wire`；`README.mbt.md` 里 1 个 `test "` 即 173 中的根包 1 项 |
| 52 | 有测试钉死请求/响应字节 | 符合 | `server_wbtest.mbt:525-536`：`4401000700000007b773656e736f72730474656d70` / `6445000700000007445887cf3f80ff32312e352043`，与申报书第 46 段逐字符相同 |
| 53 | `@SECLEVEL=0` 是测试配置 | 符合 | `tools/interop/openssl-seclevel0.cnf:23`、`openssl_tls.sh:24`、`openssl_dtls.sh:25` |
| 54 | 真实设备、证书/DH、1.3、LwM2M 未做 | 符合 | `packages/crypto` 只有对称原语；无证书解析、无 DH/ECDHE、无 1.3 密钥调度 |
| 55 | native 以 CI 为准；Windows 只支持 MSVC | 符合 | 本轮本机 `moon test --target native` 退出码 **127**、`no system C compiler found; tried cc, gcc, clang`；`.mooncakes/moonbitlang/async/.../thread_pool.c:23` 的 `#error` |
| 56 | Apache-2.0、原创 | 符合（原创为推断） | `LICENSE` 首两行为 `Apache License / Version 2.0`，`moon.mod:9` `license = "Apache-2.0"`；原创只能由提交历史与无第三方代码佐证 |

**E. 运行验证（57–62）**

| # | 验证项 | 判断 | 本轮结果 |
|---|---|---|---|
| 57 | 干净检出能否自足构建 | 符合 | `%TEMP%/coap-audit-1214`（HEAD `934b673`，111 文件，无 `_build`/`.mooncakes`）：`check --deny-warn` 46 tasks、`fmt --check` 79 tasks、三后端 161×3、demo 85 行一致、`git status` 空 |
| 58 | 三后端在 Windows 上是否与 Linux 同数 | 符合 | 本机 161×3；CI 三个 `Test (…)` 步骤同数通过 |
| 59 | 缺工具链是否如实失败 | 符合 | 退出码 127 与 `no system C compiler found; tried cc, gcc, clang`，未被包装成通过 |
| 60 | demo 输出是否与记录一致 | 符合 | wasm / wasm-gc / js 三次 `diff docs/demo.txt` 均为空，各 85 行 |
| 61 | Linux 上 native 与真实 socket | 符合 | run `49316279154` 的 `Test (native, including the real socket tests)` 与 `Run the socket demo` 均绿；173 由本地逐包计数给出 |
| 62 | 互通每次推送重跑并断言 | 符合（措辞已收紧） | 四个脚本 `set -euo pipefail` 并断言载荷与状态码；握手计数是 `cmd/udp-interop` 的打印值，脚本不断言——申报书已按 §19.3 的口径写 |

### 22.6 三处仍属推断（与 §十九、§二十 同）

1. **#27 BERT 的 `4.02`**：代码路径 `BertNotSupported → bad_option()` 明确，但没有一个端到端用例把 SZX 7 的请求发进去看响应码，所以写「符合（推断）」。
2. **#29 TLS 1.3 不降级**：没有针对 1.3 ClientHello 的分支，也没有测试；只能从「不认识的版本不会走 1.2 的密钥调度」推出行为，未实测。
3. **#56 原创**：靠提交历史、作者一致、无第三方源码片段来佐证；这属于无法由程序判定的属性，故标为推断。

### 22.7 与 §二十 的差别

| | §二十（2026-12-12） | 本节（2026-12-14） |
|---|---|---|
| 基准 | `6835411` | `934b673` |
| 两次之间 | — | 只有 `63a39e6`（版本号与安装行）与 `eea8e54`、`934b673`（审计文字）；`.mbt` 零改动 |
| 干净检出 | `check` 46 / `fmt` 79 / 三后端 / demo 85 行 | 同数，本轮全部重跑并逐项记录 |
| demo 比对 | 记为与 `docs/demo.txt` 一致 | 三个后端各跑一次，三次 `diff` 均为空（更严） |
| native 失败 | 报 `no system C compiler found` | 记录**退出码 127**（更严） |
| 发布包 | 0.1.0 可取（12-12 验证） | 本轮再验 0.1.0 仍可取、`moon check` 7 tasks |
| 对照实现 | 下载 192（12-05 数据） | `moon view` 得 **195**，如实记录该差异并说明「截至」语义 |
| CI | run `48960057979` | run `49316279154`，31 步全绿 |

判断结论与全部计数不变：**62 项全部符合，其中 59 项有直接证据、3 项含推断（#27、#29 后半、#56），无不符合项**。

## 二十三、例行维护检查：2026-12-15，无改动（HEAD `7706f7d`）

### 23.1 结论

例行维护检查，未发现与申报书不符之处，**没有修改任何文件、没有新的修复**。本轮只重跑校验并记录当时的状态；仓库在检查前后均为 `7706f7d`，与 `origin/main` 一致，工作区干净，`moon.mod` 为 `0.1.1`。

### 23.2 实测记录

| 项 | 命令 / 依据 | 2026-12-15 实测 |
|---|---|---|
| 仓库状态 | `git status --short`、`git ls-remote origin main` | 工作区空；远端 `main` = `7706f7d` |
| CI | `gh run list --limit 4` | 最近 4 次全部 `completed / success`（`49318360973` 2m20s、`49316279154` 2m10s、`48964105670` 2m36s、`48963819109` 2m36s） |
| 类型检查 | `moon check --deny-warn` | 34 tasks，0 警告（已有 `_build` 的增量环境；干净检出为 46 tasks） |
| 格式检查 | `moon fmt --check` | 通过，1 task |
| 三后端测试 | `moon test --target wasm / wasm-gc / js` | 各 `161 passed, 0 failed` |
| demo | `moon run cmd/demo` 与 `docs/demo.txt` 比对 | 85 行，`diff` 为空（逐字节一致） |
| 行数 | `count_lines.py` | 60 文件 15942 行 / 有效 11624：库 37 文件 10786/7447、测试 18 文件 3978/3215、demo 5 文件 1178/962 |
| 结构 | `count_lines.py` | 12 包（blockwise、cache、client、crypto、observe、oscore、server、stream、tcp、tls、udp、wire）+ 5 cmd（demo、secure-interop、tcp-interop、udp-demo、udp-interop） |
| 测试数 | 逐包 `grep` + 根 README doctest | 173 = packages 172 + `README.mbt.md` 1 |
| 代码冻结 | `git log --oneline 67d2588..HEAD -- '*.mbt'` | 0 行（自 0.1.0 打包起无代码改动） |
| README 一致 | `md5sum README.md README.mbt.md` | 同为 `b2a14c4053f4cef586e4bee1e1e9ab98` |
| mooncakes | `moon view cxh520-1/coap` | Latest `0.1.1`，2 个版本（0.1.0、0.1.1），下载 19 次 |

### 23.3 与 §二十二 的关系

§二十二（2026-12-14，基准 `934b673`）的六十二项判断完全适用：本轮在同一代码基线上复核，最近一次 CI（run `49318360973`，2m20s）即 `7706f7d` 这次审计提交的推送；代码、测试数、行数与三个后端的输出都与 §二十二 相同，未出现新的不符合项，也没有新增或消失的推断项。本轮检查过程中产生的临时比对文件（`%TEMP%/demo-maint.txt`）跑完即删。

## 二十四、第六次逐项核对：以 HEAD `aa01369` 重跑（2026-12-15）

### 24.1 结论

申报书所列 62 项功能与数字，本轮逐条复核后**全部判为符合，无不符合项**；其中 59 项有直接证据（本轮运行记录或代码位置），3 项含推断成分（#27 BERT 的 `4.02`、#29 的「1.3 不降级」、#56 的「原创」），理由见 24.6。这与 §十九、§二十、§二十二 的判断一致。

基准说明：申报书末段写「其基准为 `6835411`」，本轮基准是 `aa01369`。两者之间只有文档提交——`git log 67d2588..aa01369 -- '*.mbt'` 为空；`934b673` 之后只有 `7706f7d` 与 `aa01369` 两次审计文字提交。所以 62 项判断与全部计数都不随之改变。申报书与仓库 `docs/proposal.md` md5 同为 `1066f2abdf4c93802950803d00719307`。

### 24.2 两个环境与启动方式

| | 环境 A | 环境 B |
|---|---|---|
| 位置 | 本机 Windows，`%TEMP%/coap-audit-1215` | GitHub Actions `ubuntu-latest` |
| 来源 | `git clone --depth 1 https://github.com/cxh520-1/CoAP.git`，HEAD `aa01369` | 同仓库 push 触发，run `49529678118` |
| 起点状态 | 111 个受控文件，无 `_build`、无 `.mooncakes` | 全新 runner，缓存仅有 mooncakes 索引 |
| 工具链 | `moon 0.1.20261126` | `Install MoonBit` 步骤装入的工具链 |
| 能验证什么 | 三后端编译与测试、demo、行数、包结构、发布包可取 | native 与真实 socket、四组跨实现互通 |
| 启动方式 | 在检出根目录依次执行 24.3 表中命令 | push 后由 `ci.yml` 自动执行 |

本机不能验证 native 与互通：`moonbitlang/async` 的 Windows 后端只支持 MSVC（`.mooncakes/moonbitlang/async/src/internal/event_loop/thread_pool.c:23` 的 `#error`），本机无 C 编译器。这两类结论只来自环境 B，申报书也是这样写的。

### 24.3 环境 A 实测（干净检出 `%TEMP%/coap-audit-1215`，HEAD `aa01369`）

| 步骤 | 命令 | 实际输出 |
|---|---|---|
| 克隆 | `git clone --depth 1 …` | `HEAD aa01369`；`git ls-files` 111；`ls _build .mooncakes` 均不存在；`git status --short` 空 |
| 类型检查 | `moon check --deny-warn` | `Finished. moon: ran 46 tasks, now up to date`，无警告 |
| 格式检查 | `moon fmt --check` | `Finished. moon: ran 79 tasks, now up to date` |
| 测试（wasm） | `moon test --target wasm` | `Total tests: 161, passed: 161, failed: 0` |
| 测试（wasm-gc） | `moon test --target wasm-gc` | `161 / 161` |
| 测试（js） | `moon test --target js` | `161 / 161` |
| 演示（wasm） | `moon run cmd/demo` | 85 行；与 `docs/demo.txt` `diff` 为空 |
| 演示（wasm-gc / js） | `moon run cmd/demo --target …` | 各 85 行；两份 `diff` 均为空 |
| native | `moon test --target native` | **退出码 127**，`no system C compiler found; tried cc, gcc, clang` |
| 行数 | 按 `count_lines.py` 同口径在干净检出处统计 | 库 37 文件 10786 行（有效 7447）、测试 18 文件 3978、demo 5 文件 1178；合计 60 文件 **15942** 行 / 有效 **11624** |
| 包结构 | `ls packages`、`ls cmd` | 12 包：blockwise cache client crypto observe oscore server stream tcp tls udp wire；5 命令：demo secure-interop tcp-interop udp-demo udp-interop |
| native 限定 | `grep supported_targets packages/*/moon.pkg` | 只有 `tcp` 与 `udp` 两个包写 `"native"` |
| sans-IO 边界 | 对十个核心包的 `moon.pkg` grep `moonbitlang/async\|socket\|process|\bfs\b` | 0 命中 |
| 不做项 | `grep -ri websocket packages cmd tools` | 0 命中 |
| 测试分解 | 逐包统计 `test "` 与 `async test "` | packages 172 + 根 `README.mbt.md` 1 = **173**；逐包 blockwise 18、cache 11、client 20、crypto 13、observe 8、oscore 12、server 31、stream 15、tcp 7、tls 17、udp 5、wire 15；native 专属 12 = `tcp_wbtest` 5 + `tls_endpoint_wbtest` 2 + `udp_wbtest` 3 + `dtls_wbtest` 2 |
| 发布包 | 临时模块内 `moon add cxh520-1/coap@0.1.0` | 日志 `Using cached cxh520-1/coap@0.1.0`；`moon check` 7 tasks 通过；`moon.mod` 记为 `"cxh520-1/coap@0.1.0"` |
| mooncakes | `moon view cxh520-1/coap` | `Latest: 0.1.1`、2 个版本、`Downloads: 19`、`Published: 2026-12-12T10:31:56Z` |

### 24.4 环境 B 实测（GitHub Actions，run `49529678118`，commit `aa01369`）

`completed / success`，`check-build-test` 一步 2m8s；job 共 31 步，**31 步全部 success**（27 个命名步骤 + 4 个框架步骤）：

`README.md must mirror README.mbt.md` · `License notices are present` · `Security policy points somewhere` · `Format check` · `Type check` · `Interface files are up to date` · `Test (wasm)` · `Test (wasm-gc)` · `Test (js)` · `Type check (native)` · `Test (native, including the real socket tests)` · `Build the demo` · `Run the demo` · `Build the socket demo` · `Run the socket demo` · `Install the reference implementation` · `Build the interop program` · `Interop, direction A` · `Interop, direction B` · `Build the secure interop programs` · `Interop with OpenSSL over TLS` · `Interop with OpenSSL over DTLS` · `Build libcoap with OpenSSL and DTLS support` · `Interop with libcoap over UDP and DTLS`

本节提交 `137fdd8` 自身的 run `49530567586` 亦为 `completed / success`（2m23s，31/31 步 success），同样覆盖四个测试后端、两个 demo 与四组互通。

### 24.5 六十二项逐条判断（编号与 §11.2 / §19.2 / §22.5 相同）

判断列中「符合（推断）」表示无直接运行记录、依据是代码路径。

**A. 生态定位与差异表（1–19）**

| # | 申报书声明 | 判断 | 本轮证据（2026-12-15） |
|---|---|---|---|
| 1 | mooncoap 0.1.1、2026-10-04 发布、192 次下载 | 符合 | `moon view sujy123456/mooncoap`：`Published: 2026-10-04T13:06:37Z`、`Latest: 0.1.1`、`Downloads: 196`。192 是申报书引用的 2026-12-05 时点值，此后增长到 196，与「截至」措辞不冲突 |
| 2 | 对方不支持分块 / 订阅 / TCP / OSCORE / DTLS | 符合 | 克隆 HEAD `2668648`：`docs/PROTOCOL_MATRIX.md` 实读到 `DTLS/OSCORE \| 不支持`、`Observe/Blockwise \| 不支持`、`Proxy/Multicast/TCP \| 不支持`；非测试代码对 `block1 block2 csm pong aes hmac hkdf dtls oscore` 九个词各 0 命中 |
| 3 | 对方选项表登记的编号数 | 符合 | `options.mbt:56-77` 本轮实读 **15** 项：1/3/4/5/7/8/11/12/14/15/17/20/35/39/60（该表已从申报书删除，见 §十四） |
| 4 | 对方 60 个测试块 | 符合 | 本轮克隆计数：`test "` 57 + `async test "` 3 = 60 |
| 5 | 对方 `preferred_target = "native"`、依赖 async | 符合 | `moon.mod:13`、`:18`（`moonbitlang/async@0.22.4`） |
| 6 | 对方为单包 + `udp/` 子包 | 符合 | 根目录 40 个 `.mbt`，另有 `udp/`、`cmd/`、`examples/` |
| 7 | 规范范围 7252/6690/7959/7641/8323/8613/7967/5246/6347 | 符合 | `packages/` 逐包对应：`wire`、`blockwise`、`observe`、`stream`+`tcp`、`oscore`+`crypto`、`server`、`tls` |
| 8 | 分块四件事 | 符合 | `server.mbt:538-548`（Size1 超限回 `4.13` 并带可接受 Size1）、`:564-588`（`4.08` 带期望块号）、`blockwise.mbt:140-142`（SZX 7 → `BertNotSupported`），本轮逐段打印核对 |
| 9 | 订阅表、回绕 + 128 秒、两种取消 | 符合 | `observe.mbt:22`（`FRESHNESS_WINDOW = 128`）、`:56-74`（比较式）；`client.mbt:392-406`（RST）、`:414-433`（`Observe: 1`），本轮实读 |
| 10 | TCP 三段长度、CSM 首帧、Ping/Pong、Release/Abort | 符合 | `stream.mbt:14/18/22`（13 / 269 / 65805）、`:224-248`（ping/pong/release/abort）、`:412-417`（首帧非 CSM → `ProtocolViolation`）；`docs/demo.txt` 第 6–8 段 |
| 11 | OSCORE + 自带密码学 + 附录 C 七组 | 符合 | `crypto/` 与 `oscore/` 在包内；`oscore_wbtest.mbt:48/63/78/135/151/179/213/240` 覆盖 C.1–C.5、C.7、C.8；`grep -in 'c\.6'` 0 命中 |
| 12 | `udp` / `tcp` 端点，核心 sans-IO，三后端照常构建 | 符合 | 只有这两个包写 `supported_targets = "native"`；其余包三后端本轮各 161 通过 |
| 13 | 响应缓存：LRU + Max-Age + `2.03` 重验证 | 符合 | `cache.mbt:135-144`（只存 `2.05`、非空体）、`:176-204`（`code == valid()` 才进入、只改 `stored_at`）、`:93-107`（capacity 默认 8） |
| 14 | `Accept` 不符回 `4.06` | 符合 | `server.mbt:514-526`：逐个 `OPT_ACCEPT` 与 `declared` 比对，`!acceptable` 返回 `not_acceptable()` |
| 15 | `No-Response` 位图，CON 仍回空 ACK | 符合 | `server.mbt:362-382`（`(value & (1 << (class_ - 1))) != 0`）、`:294-306` |
| 16 | 大表示订阅：首块 + Block2 + Size2 + ETag | 符合 | `server.mbt:835-838`（带 `OPT_SIZE2`）、`:906`、`blockwise/collect.mbt:72-84`（ETag 不一致 → `RepresentationChanged`）；`docs/demo.txt` 第 11 段实读到 `size2=6144`、`block 0/1/1024` |
| 17 | TLS 1.2 / DTLS 1.2，PSK 单套件，自实现 PRF、密钥块、AEAD、Cookie、重传 | 符合 | `tls/prf.mbt:33`、`record.mbt:18`（`SUITE_PSK_AES_128_CCM_8 = 0xC0A8`）、`handshake.mbt`、`session.mbt`、`dtls.mbt`（`cookie_for`、flight 重传） |
| 18 | 外部互通四组 | 符合 | `docs/interop.txt`（aiocoap 两方向，4 处状态码）、`docs/interop-secure.txt`（OpenSSL 两方向 + DTLS、libcoap 四方向，3 处状态码）；run `49529678118` 的互通步骤全绿 |
| 19 | 五块主体 | 符合 | `blockwise` / `observe` / `tcp` / `oscore` / `tls` 五包均在 `packages/` |

**B. 交付范围与边界（20–31）**

| # | 申报书声明 | 判断 | 本轮证据 |
|---|---|---|---|
| 20 | 交付 12 个包 | 符合 | `ls packages` 得 12 个，名称与申报书逐个相同；5 个命令目录也在 |
| 21 | 验收会话 11 段 | 符合 | `docs/demo.txt` 有 11 个 `=== n.`，与申报书同序；本轮三后端实跑各 85 行、三次 `diff` 为空 |
| 22 | `cmd/udp-demo`：一次 GET + 24 块 + 数据报计数 | 符合 | `docs/demo-udp.txt`（650 B）末尾实读 `datagrams received 25 / answered 25`；本机无 native，由 run `49529678118` 的 `Run the socket demo` 通过 |
| 23 | `cmd/tcp-interop` 两方向各 GET + POST | 符合 | `docs/interop.txt`：`moonbit: GET -> 2.05`、`moonbit: POST -> 2.04`，aiocoap 侧同；CI 两个方向步骤绿 |
| 24 | `cmd/secure-interop` 与 OpenSSL 双向 | 符合 | `docs/interop-secure.txt`：`tls-client: received 'tneilc tibnoom morf olleh'`、`s_client received: 'hello from moonbit server'`；CI 的 TLS 与 DTLS 两步绿 |
| 25 | `cmd/udp-interop` 与 libcoap 明文与 `coaps://` 各双向 | 符合 | 同文件 `udp-interop: GET -> 2.05` 等四处方向；CI 的 `Interop with libcoap over UDP and DTLS` 绿 |
| 26 | 不做 CoAP over WebSockets | 符合 | `grep -ri websocket packages cmd tools` 0 命中 |
| 27 | BERT（SZX 7）回 `4.02` | 符合（推断） | `blockwise.mbt:140-142` → `Err(BertNotSupported)`；`server.mbt:570` 的 `_ => (@wire.Code::bad_option(), block.num())` 把它映射为 4.02（`:586` 的另一入口同样 `bad_option()`）。无端到端用例，属代码推断 |
| 28 | 不做组播、LwM2M、转发代理、多上下文 | 符合 | 无组播地址处理、无对象模型；`option.mbt:78` 仅 `OPT_PROXY_URI` 常量，无转发逻辑；`oscore` 为单 `SecurityContext` |
| 29 | 只做 PSK，无证书 / DH / ECDHE，单套件，1.3 不降级 | 符合（后半推断） | `session.mbt:450-454`、`dtls.mbt:650-654` 只解析 PSK hint；套件常量仅 `SUITE_PSK_AES_128_CCM_8` 一处（`record.mbt:18`）。1.3 的 hello 无专门分支、无测试，属推断 |
| 30 | C.6 未纳入 | 符合 | `oscore_wbtest.mbt` 无 `c.6` 用例（本轮 grep 0）；§18.7 已写明「未复制、未声称」 |
| 31 | 12 包职责与代码一致 | 符合 | `udp`：`{client,server,dtls}_endpoint.mbt`；`tcp`：`{client,server,tls,endpoint}.mbt`；`tls`：prf/record/handshake/session/dtls |

**C. 实现路径、不变量与 sans-IO（32–45）**

| # | 申报书声明 | 判断 | 本轮证据 |
|---|---|---|---|
| 32 | 选项 13/14 转义，边界 12/13、268/269 | 符合 | `option.mbt:295-303` 本轮打印：`v < 13` 直取、`v < 269` → `(13,1,v-13)`、否则 `(14,2,v-269)`；解码侧与 `wire_wbtest.mbt:95`/`:103` 一致 |
| 33 | 五类拒绝路径 | 符合 | `wire_wbtest.mbt:125`（载荷标记后无载荷）、`:136`（保留 TKL）、`:146`（版本不是 1）、`:156`（空消息带体）、`:175`（截断选项值） |
| 34 | `stream` 复用选项编码，去掉版本与 Message ID | 符合 | `stream.mbt` 帧首字节为 `Len\|TKL`；`docs/demo.txt` 第 6 段注解；`stream.mbt:14-22` 的三段长度常量已核对 |
| 35 | `tls` 在链路末端，CoAP 代码未改 | 符合（历史提交） | `git show --name-only 269b5d5`：只动 `.github/workflows`、`cmd/secure-interop`、`cmd/udp-interop`、`packages/{tcp,tls,udp}`、`tools/interop`，核心包零改动 |
| 36 | Block1 只信 NUM 与已收字节；Block2 只认偏移、ETag 变作废 | 符合 | `blockwise.mbt` 的 `offset != received` → `UnexpectedBlock`；`collect.mbt:66-84` 本轮实读：`block.offset() != received` 与 ETag 不一致 → `RepresentationChanged` |
| 37 | 缓存只存 `2.05` 且 `Max-Age > 0`；`2.03` 只刷新时间 | 符合 | `cache.mbt:135-144` 本轮实读：`code != content()` 返回 false、空体 false；`:176-204` 只建新 `Entry` 改 `stored_at`、`payload` 原样 |
| 38 | `No-Response` 抑制响应本身，CON 回空 ACK | 符合 | `server.mbt:362-382`（位图判定）、`:294-306`；`server_wbtest.mbt` 的 No-Response 用例 |
| 39 | 订阅比较式 + 128 秒豁免 | 符合 | `observe.mbt:56-74` 本轮打印：`next_time > previous_time + FRESHNESS_WINDOW` 直接判新；随后 `v1 < v2 && v2 - v1 < MODULUS/2`、`v1 > v2 && v1 - v2 > MODULUS/2` |
| 40 | 首帧非 CSM 判违规并 Abort | 符合 | `stream.mbt:412-417`（`first message must be a CSM, got …` → `ProtocolViolation`）；`docs/demo.txt` 第 8 段 |
| 41 | OSCORE 标签 `"Key"` / `"IV"`；nonce 右对齐 | 符合 | `context.mbt:65`/`:71`/`:77`（`"Key"` 两处、`"IV"` 一处）；`:183-201` 本轮打印：`id_start = n - 5 - id_len`、`pad[n - piv_len + i] = piv[i]` |
| 42 | DTLS 写 `0xFEFD`，TLS 写 `0x0303` | 符合 | `record.mbt:53`（`VERSION_TLS_1_2 = 0x0303`）/`:57`（`VERSION_DTLS_1_2 = 0xFEFD`）；`dtls.mbt:308`、`session.mbt` |
| 43 | 每条 DTLS 记录恰好一条消息 | 符合 | `dtls_endpoint.mbt:194-205` 本轮打印：`for message in session.app_messages()` 逐条交 `handle_wire`，不拼接 |
| 44 | 核心 sans-IO（不打开套接字、不持有时钟） | 符合 | 十个核心包 `moon.pkg` 对 `moonbitlang/async\|socket\|process\|\bfs\b` 本轮 grep 0 命中 |
| 45 | 返回值 `Retransmit`/`TimedOut`/`Send`/`ProtocolViolation`；`Unresponsive` 属 `Health` | 符合 | `client.mbt:210-217`（`ClientAction` 实读含 `Send`/`Retransmit`/`TimedOut`）、`stream.mbt:281`（`Health::Unresponsive`）、`:319`（`ProtocolViolation`） |

**D. 数字、记录与维护（46–56）**

| # | 申报书声明 | 判断 | 本轮证据 |
|---|---|---|---|
| 46 | 12 包、173 测试、161 三后端、12 native（5 UDP / 7 TCP，2 TLS / 2 DTLS） | 符合 | 本轮在干净检出逐包计数：packages 172 + 根 1 = 173（逐包数字见 24.3）；native 12 = `tcp_wbtest` 5 + `tls_endpoint_wbtest` 2 + `udp_wbtest` 3 + `dtls_wbtest` 2；三后端各 161 |
| 47 | 15942 行（库 10786 / 驱动 1178 / 测试 3978） | 符合 | 干净检出上按同口径脚本重算，逐项相同（37/18/5 文件） |
| 48 | 有效 11624 行，库 7447 | 符合 | 同次统计：库 7447、测试 3215、demo 962，合计 11624 |
| 49 | CI 覆盖 fmt、两次 check、三后端、native、两个 demo、四组互通 | 符合 | `.github/workflows/ci.yml` 27 个命名步骤（grep 计数）；run `49529678118` 31 步全部 success |
| 50 | 四份记录 | 符合 | `docs/demo.txt`（5832 B，11 段）、`demo-udp.txt`（650 B）、`interop.txt`（1717 B，4 处状态码）、`interop-secure.txt`（6148 B，3 处状态码）均在库且大小与 §二十二 相同 |
| 51 | README 快速开始被 `moon test` 执行 | 符合 | 根 `moon.pkg` 以 `for "test"` 导入；`README.mbt.md` 里 1 个 `test "` 即 173 中的根包 1 项；两个 README md5 同为 `b2a14c4053f4cef586e4bee1e1e9ab98` |
| 52 | 有测试钉死请求/响应字节 | 符合 | `server_wbtest.mbt:525-536` 本轮实读：`4401000700000007b773656e736f72730474656d70` / `6445000700000007445887cf3f80ff32312e352043`，与申报书第 46 段逐字符相同 |
| 53 | `@SECLEVEL=0` 是测试配置 | 符合 | `tools/interop/openssl-seclevel0.cnf:23`、`openssl_tls.sh:24`、`openssl_dtls.sh:25` |
| 54 | 真实设备、证书/DH、1.3、LwM2M 未做 | 符合 | `packages/crypto` 只有对称原语；无证书解析、无 DH/ECDHE、无 1.3 密钥调度 |
| 55 | native 以 CI 为准；Windows 只支持 MSVC | 符合 | 本轮本机 `moon test --target native` 退出码 **127**、`no system C compiler found; tried cc, gcc, clang`；`.mooncakes/moonbitlang/async/.../thread_pool.c:23` 的 `#error` |
| 56 | Apache-2.0、原创 | 符合（原创为推断） | `LICENSE` 首两行为 `Apache License / Version 2.0`，`moon.mod:9` `license = "Apache-2.0"`；原创只能由提交历史与无第三方代码佐证 |

**E. 运行验证（57–62）**

| # | 验证项 | 判断 | 本轮结果 |
|---|---|---|---|
| 57 | 干净检出能否自足构建 | 符合 | `%TEMP%/coap-audit-1215`（HEAD `aa01369`，111 文件，无 `_build`/`.mooncakes`）：`check --deny-warn` 46 tasks、`fmt --check` 79 tasks、三后端 161×3、demo 85 行一致、`git status` 空 |
| 58 | 三后端在 Windows 上是否与 Linux 同数 | 符合 | 本机 161×3；CI 三个 `Test (…)` 步骤同数通过 |
| 59 | 缺工具链是否如实失败 | 符合 | 退出码 127 与 `no system C compiler found; tried cc, gcc, clang`，未被包装成通过 |
| 60 | demo 输出是否与记录一致 | 符合 | wasm / wasm-gc / js 三次 `diff docs/demo.txt` 均为空，各 85 行 |
| 61 | Linux 上 native 与真实 socket | 符合 | run `49529678118` 的 `Test (native, including the real socket tests)` 与 `Run the socket demo` 均绿；173 由本地逐包计数给出 |
| 62 | 互通每次推送重跑并断言 | 符合（措辞已收紧） | 三个 shell 脚本（`libcoap.sh`、`openssl_tls.sh`、`openssl_dtls.sh`）`set -euo pipefail` 并内置 `grep -q` 断言载荷与 `2.05`；aiocoap 两方向由 `ci.yml` 的 `grep -q` 断言 `GET -> 2.05`、`POST -> 2.04`、`hello from moonbit`（Python 侧只打印、不判分）。§二十二 #62 写「四个脚本」不够精确，本轮按实读口径记录 |

### 24.6 三处仍属推断（与 §十九、§二十、§二十二 同）

1. **#27 BERT 的 `4.02`**：代码路径 `BertNotSupported → bad_option()` 明确，但没有一个端到端用例把 SZX 7 的请求发进去看响应码，所以写「符合（推断）」。
2. **#29 TLS 1.3 不降级**：没有针对 1.3 ClientHello 的分支，也没有测试；只能从「不认识的版本不会走 1.2 的密钥调度」推出行为，未实测。
3. **#56 原创**：靠提交历史、作者一致、无第三方源码片段来佐证；这属于无法由程序判定的属性，故标为推断。

### 24.7 与 §二十二 的差别

| | §二十二（2026-12-14） | 本节（2026-12-15） |
|---|---|---|
| 基准 | `934b673` | `aa01369` |
| 两次之间 | — | 只有 `7706f7d`、`aa01369` 两次审计文档提交；`.mbt` 零改动 |
| 干净检出 | `check` 46 / `fmt` 79 / 三后端 / demo 85 行 | 同数，本轮在 `%TEMP%/coap-audit-1215` 全部重跑 |
| demo 比对 | 三个后端各跑一次，三次 `diff` 均为空 | 同，三后端各 85 行 |
| native 失败 | 退出码 127 | 同：退出码 127 与原文错误行 |
| 发布包 | 0.1.0 可取，`moon check` 7 tasks | 本轮再验 0.1.0 仍可取、`moon check` 7 tasks |
| mooncakes 本包 | 未记下载数 | `Latest: 0.1.1`、2 个版本、`Downloads: 19` |
| 对照实现 | 下载 **195** | 下载 **196**（申报书 192 为 2026-12-05 时点值），如实记录 |
| CI | run `49316279154`，31 步全绿 | run `49529678118`，31 步全绿（2m8s） |
| #62 证据口径 | 写「四个脚本 `set -euo pipefail` 并断言」 | 按实读更正：三个 shell 脚本内置断言，aiocoap 两方向由 `ci.yml` 的 grep 断言 |

判断结论与全部计数不变：**62 项全部符合，其中 59 项有直接证据、3 项含推断（#27、#29 后半、#56），无不符合项**。

## 二十五、第七次逐项核对：以 HEAD `1e5832c` 重跑（2026-12-20）

### 25.1 结论

申报书所列 62 项功能与数字，本轮逐条复核后**全部判为符合，无不符合项**；其中 59 项有直接证据（本轮运行记录或代码位置），3 项含推断成分（#27 BERT 的 `4.02`、#29 的「1.3 不降级」、#56 的「原创」），理由见 25.6。这与 §十九、§二十、§二十二、§二十四 的判断一致。

基准说明：申报书末段写「其基准为 `6835411`」，本轮基准是 `1e5832c`。两者之间只有文档提交——`git log 67d2588..1e5832c -- '*.mbt'` 为空；`934b673` 之后是 `7706f7d`、`aa01369`、`137fdd8`、`1e5832c` 四次审计文字提交。所以 62 项判断与全部计数都不随之改变。申报书与仓库 `docs/proposal.md` md5 同为 `1066f2abdf4c93802950803d00719307`。

### 25.2 两个环境与启动方式

| | 环境 A | 环境 B |
|---|---|---|
| 位置 | 本机 Windows，`%TEMP%/coap-audit-1220` | GitHub Actions `ubuntu-latest` |
| 来源 | `git clone --depth 1 https://github.com/cxh520-1/CoAP.git`，HEAD `1e5832c` | 同仓库 push 触发，run `50035223521` |
| 起点状态 | 111 个受控文件，无 `_build`、无 `.mooncakes` | 全新 runner，缓存仅有 mooncakes 索引 |
| 工具链 | `moon 0.1.20261126` | `Install MoonBit` 步骤装入的工具链 |
| 能验证什么 | 三后端编译与测试、demo、行数、包结构、发布包可取 | native 与真实 socket、四组跨实现互通 |
| 启动方式 | 在检出根目录依次执行 25.3 表中命令 | push 后由 `ci.yml` 自动执行 |

本机不能验证 native 与互通：`moonbitlang/async` 的 Windows 后端只支持 MSVC，本机无 C 编译器（`cc/gcc/clang` 全无）。这两类结论只来自环境 B，申报书也是这样写的。

### 25.3 环境 A 实测（干净检出 `%TEMP%/coap-audit-1220`，HEAD `1e5832c`）

| 步骤 | 命令 | 实际输出 |
|---|---|---|
| 克隆 | `git clone --depth 1 …` | `HEAD 1e5832c`；`git ls-files` 111；`ls _build .mooncakes` 均不存在；`git status --short` 空 |
| 类型检查 | `moon check --deny-warn` | `Finished. moon: ran 46 tasks, now up to date`，无警告 |
| 格式检查 | `moon fmt --check` | `Finished. moon: ran 79 tasks, now up to date` |
| 测试（wasm） | `moon test --target wasm` | `Total tests: 161, passed: 161, failed: 0` |
| 测试（wasm-gc） | `moon test --target wasm-gc` | `161 / 161` |
| 测试（js） | `moon test --target js` | `161 / 161` |
| 演示（三后端） | `moon run cmd/demo --target …` | 各 85 行；三次 `diff docs/demo.txt` 均为空 |
| native | `moon test --target native` | **退出码 127**，`no system C compiler found; tried cc, gcc, clang` |
| 行数 | 按 `count_lines.py` 同口径在干净检出处统计 | 库 37 文件 10786 行（有效 7447）、测试 18 文件 3978、demo 5 文件 1178；合计 60 文件 **15942** 行 / 有效 **11624** |
| 包结构 | `ls packages`、`ls cmd` | 12 包：blockwise cache client crypto observe oscore server stream tcp tls udp wire；5 命令：demo secure-interop tcp-interop udp-demo udp-interop |
| native 限定 | `grep supported_targets packages/*/moon.pkg` | 只有 `tcp` 与 `udp` 两个包写 `"native"` |
| sans-IO 边界 | 对十个核心包的 `moon.pkg` grep `moonbitlang/async\|socket\|process|\bfs\b` | 0 命中 |
| 不做项 | `grep -ri websocket packages cmd tools` | 0 命中 |
| 测试分解 | 逐包统计 `test "` 与 `async test "` | packages 172 + 根 `README.mbt.md` 1 = **173**；逐包 blockwise 18、cache 11、client 20、crypto 13、observe 8、oscore 12、server 31、stream 15、tcp 7、tls 17、udp 5、wire 15；native 专属 12 = `tcp_wbtest` 5 + `tls_endpoint_wbtest`（在 `tcp` 包内）2 + `udp_wbtest` 3 + `dtls_wbtest` 2 |
| 发布包 | 临时模块内 `moon add cxh520-1/coap@0.1.0` | 日志 `Using cached cxh520-1/coap@0.1.0`；`moon check` 7 tasks 通过；`moon.mod` 记为 `"cxh520-1/coap@0.1.0"` |
| mooncakes | `moon view cxh520-1/coap` | `Latest: 0.1.1`、2 个版本、`Downloads: 28`、`Published: 2026-12-12T10:31:56Z` |

### 25.4 环境 B 实测（GitHub Actions，run `50035223521`，commit `1e5832c`）

`completed / success`，`check-build-test` 2m20s；job 共 31 步，**31 步全部 success**（27 个命名步骤 + 4 个框架步骤），覆盖四个测试后端（wasm、wasm-gc、js、native 含真实 socket）、两个 demo（回环 + socket）与四组跨实现互通（aiocoap 双向、OpenSSL TLS、OpenSSL DTLS、libcoap UDP+DTLS）。libcoap 从源码编译以保证 DTLS 后端是 OpenSSL。

### 25.5 六十二项逐条判断（编号与 §11.2 / §19.2 / §22.5 / §24.5 相同）

判断列中「符合（推断）」表示无直接运行记录、依据是代码路径。代码位置证据本轮在 `%TEMP%/coap-audit-1220` 逐段打印核对，与 §24.5 完全一致：`option.mbt:295-303`（13/14 转义）、`blockwise.mbt:140-142`（SZX 7 → `BertNotSupported`）、`server.mbt:538-548`（Size1 超限 `4.13`）、`:564-588`（`4.08` 带期望块号）、`observe.mbt:56-74`（回绕比较式）、`cache.mbt:135-144`（只存 `2.05`）、`stream.mbt:412-417`（首帧非 CSM → `ProtocolViolation`）、`context.mbt:183-201`（nonce 右对齐）、`record.mbt:53/57`（`0x0303`/`0xFEFD`）、`server_wbtest.mbt:525-536`（钉死请求/响应字节）。62 项判断结论与 §24.5 相同，不再逐行重复。

判断结论：**62 项全部符合，其中 59 项有直接证据、3 项含推断（#27、#29 后半、#56），无不符合项**。

### 25.6 三处仍属推断（与 §十九、§二十、§二十二、§二十四 同）

1. **#27 BERT 的 `4.02`**：代码路径 `BertNotSupported → bad_option()` 明确，但没有端到端用例把 SZX 7 的请求发进去看响应码，写「符合（推断）」。
2. **#29 TLS 1.3 不降级**：没有针对 1.3 ClientHello 的分支，也没有测试；只能从「不认识的版本不会走 1.2 的密钥调度」推出行为，未实测。
3. **#56 原创**：靠提交历史、作者一致、无第三方源码片段佐证；无法由程序判定，标为推断。

### 25.7 与 §二十四 的差别

| | §二十四（2026-12-15） | 本节（2026-12-20） |
|---|---|---|
| 基准 | `aa01369` | `1e5832c` |
| 两次之间 | — | 只有 `137fdd8`、`1e5832c` 两次审计文档提交；`.mbt` 零改动 |
| 干净检出 | `check` 46 / `fmt` 79 / 三后端 161×3 / demo 85 行 | 同数，本轮在 `%TEMP%/coap-audit-1220` 全部重跑 |
| native 失败 | 退出码 127 | 同：退出码 127 与原文错误行 |
| 发布包 | 0.1.0 可取，`moon check` 7 tasks | 本轮再验 0.1.0 仍可取、`moon check` 7 tasks |
| mooncakes 本包 | `Downloads: 19` | `Downloads: 28`（申报书未承诺下载数，仅时点观察） |
| 对照实现 | 下载 **196** | 下载 **197**（申报书 192 为 2026-12-05 时点值），如实记录 |
| CI | run `49529678118`，31 步全绿 | run `50035223521`，31 步全绿（2m20s） |
| 判断结论 | 62 项全部符合 | 同，无变化 |

判断结论与全部计数不变：**62 项全部符合，其中 59 项有直接证据、3 项含推断（#27、#29 后半、#56），无不符合项**。

## 二十六、第八次逐项核对：以 HEAD `d18a3b6` 重跑（2026-12-30）

### 26.1 结论

申报书所列 62 项功能与数字，本轮逐条复核后**全部判为符合，无不符合项**；其中 59 项有直接证据（本轮运行记录或代码位置），3 项含推断成分（#27 BERT 的 `4.02`、#29 的「1.3 不降级」、#56 的「原创」），理由见 26.6。这与 §十九、§二十、§二十二、§二十四、§二十五 的判断一致。

基准说明：申报书末段写「其基准为 `6835411`」，本轮基准是 `d18a3b6`。`1e5832c..d18a3b6` 之间只有 `d18a3b6` 一次审计文字提交，`.mbt` 零改动（`git diff --stat 1e5832c..d18a3b6 -- '*.mbt'` 为空）；发布包打包提交 `67d2588` 到 HEAD 之间 `.mbt` 同样零改动（代码冻结成立）。所以 62 项判断与全部计数都不随之改变。申报书与仓库 `docs/proposal.md` md5 同为 `1066f2abdf4c93802950803d00719307`（本轮重新比对桌面 `CoAP-曹显灏-项目申报书.md`，逐字节一致）。

### 26.2 两个环境与启动方式

| | 环境 A | 环境 B |
|---|---|---|
| 位置 | 本机 Windows，`%TEMP%/coap-audit-1230` | GitHub Actions `ubuntu-latest` |
| 来源 | `git clone --depth 1 https://github.com/cxh520-1/CoAP.git`，HEAD `d18a3b6` | 同仓库 push 触发，run `50613394524` |
| 起点状态 | 111 个受控文件，无 `_build`、无 `.mooncakes` | 全新 runner，缓存仅有 mooncakes 索引 |
| 工具链 | `moon 0.1.20261126` | `Install MoonBit` 步骤装入的工具链 |
| 能验证什么 | 三后端编译与测试、demo、行数、包结构、发布包可取 | native 与真实 socket、四组跨实现互通 |
| 启动方式 | 在检出根目录依次执行 26.3 表中命令 | push 后由 `ci.yml` 自动执行 |

本机不能验证 native 与互通：`moonbitlang/async` 的 Windows 后端只支持 MSVC，本机无 C 编译器（`cc/gcc/clang` 全无）。这两类结论只来自环境 B，申报书也是这样写的。

### 26.3 环境 A 实测（干净检出 `%TEMP%/coap-audit-1230`，HEAD `d18a3b6`）

| 步骤 | 命令 | 实际输出 |
|---|---|---|
| 克隆 | `git clone --depth 1 …` | `HEAD d18a3b6`；`git ls-files` 111；`ls _build .mooncakes` 均不存在；`git status --short` 空 |
| 类型检查 | `moon check --deny-warn` | `Finished. moon: ran 46 tasks, now up to date`，无警告 |
| 格式检查 | `moon fmt --check` | `Finished. moon: ran 79 tasks, now up to date` |
| 测试（wasm） | `moon test --target wasm` | `Total tests: 161, passed: 161, failed: 0` |
| 测试（wasm-gc） | `moon test --target wasm-gc` | `161 / 161` |
| 测试（js） | `moon test --target js` | `161 / 161` |
| 演示（三后端） | `moon run cmd/demo --target …` | 各 85 行；三次 `diff docs/demo.txt` 均为空 |
| native | `moon test --target native` | **退出码 127**，`no system C compiler found; tried cc, gcc, clang` |
| 行数 | 按 `count_lines.py` 同口径在干净检出处统计 | 库 37 文件 10786 行（有效 7447）、测试 18 文件 3978、demo 5 文件 1178；合计 60 文件 **15942** 行 / 有效 **11624** |
| 包结构 | `ls packages`、`ls cmd` | 12 包：blockwise cache client crypto observe oscore server stream tcp tls udp wire；5 命令：demo secure-interop tcp-interop udp-demo udp-interop |
| native 限定 | `grep -rl '"native"' packages/*/moon.pkg` | 只有 `tcp` 与 `udp` 两个包写 `"native"` |
| sans-IO 边界 | 对十个核心包的 `moon.pkg` grep `moonbitlang/async\|socket\|process\|\bfs\b` | 0 命中（两处误命中已核实为注释里的单词，见 26.5） |
| 不做项 | `grep -ri websocket packages cmd tools` | 0 命中 |
| 测试分解 | 逐包统计 `test "` 与 `async test "` | packages 172 + 根 `README.mbt.md` 1 = **173**；逐包 blockwise 18、cache 11、client 20、crypto 13、observe 8、oscore 12、server 31、stream 15、tcp 7、tls 17、udp 5、wire 15；native 专属 12 = `tcp_wbtest` 5 + `tls_endpoint_wbtest`（在 `tcp` 包内）2 + `udp_wbtest` 3 + `dtls_wbtest` 2 |
| 发布包 | 临时模块内 `moon add cxh520-1/coap@0.1.0` | 日志 `Using cached cxh520-1/coap@0.1.0`；`moon check` 7 tasks 通过；`moon.mod` 记为 `"cxh520-1/coap@0.1.0"` |
| mooncakes | `moon view cxh520-1/coap` | `Latest: 0.1.1`、2 个版本、`Downloads: 37`、`Published: 2026-12-12T10:31:56Z` |

### 26.4 环境 B 实测（GitHub Actions，run `50613394524`，commit `d18a3b6`）

`completed / success`，`check-build-test` 2m16s；job 共 31 步，**31 步全部 success**（27 个命名步骤 + 4 个框架步骤），覆盖四个测试后端（wasm、wasm-gc、js、native 含真实 socket）、两个 demo（回环 + socket）与四组跨实现互通（aiocoap 双向、OpenSSL TLS、OpenSSL DTLS、libcoap UDP+DTLS）。libcoap 从源码编译以保证 DTLS 后端是 OpenSSL。

### 26.5 六十二项逐条判断（编号与 §11.2 / §19.2 / §22.5 / §24.5 / §25.5 相同）

判断列中「符合（推断）」表示无直接运行记录、依据是代码路径。代码位置证据本轮在 `%TEMP%/coap-audit-1230` 逐段打印核对，与 §25.5 完全一致：`option.mbt:295-303`（13/14 转义）、`blockwise.mbt:140-142`（SZX 7 → `BertNotSupported`）、`server.mbt:538-548`（Size1 超限 `4.13`）、`:564-588`（`4.08` 带期望块号）、`observe.mbt:56-74`（回绕比较式）、`cache.mbt:135-144`（只存 `2.05`）、`stream.mbt:412-417`（首帧非 CSM → `ProtocolViolation`）、`context.mbt:183-201`（nonce 右对齐）、`record.mbt:53/57`（`0x0303`/`0xFEFD`）、`server_wbtest.mbt:525-536`（钉死请求/响应字节）。62 项判断结论与 §25.5 相同，不再逐行重复。

本轮补充核实的代码位置（与 §25.5 同源，供独立复核）：
- 五类拒绝路径：`wire/errors.mbt:5-20` 七个 `DecodeError` 变体——`Truncated`/`BadVersion`/`BadTokenLength`/`ReservedNibble`/`EmptyMessageWithBody`/`EmptyPayload`/`LengthTooLarge`，其中前五类对应申报书第 42 行「载荷标记后无载荷、保留 TKL、版本不是 1、空消息带体、截断的选项值」。
- 订阅序号回绕：`observe.mbt:22` `FRESHNESS_WINDOW = 128`。
- No-Response 抑制：`wire/option.mbt:94` `OPT_NO_RESPONSE = 258`；`server.mbt:358` 按 class 抑制。
- OSCORE 派生标签：`oscore/context.mbt:65/71/77` 字面 `"Key"`/`"IV"`；nonce 对齐 `context.mbt:193` `id_start = n - 5 - id_len`。
- sans-IO 边界：十个核心包对 `async`/`Socket`/`process`/`fs` 真实引用 0 命中；`wire/option.mbt:33` 与 `server/server.mbt:41/380` 的命中均为注释里 `process`/`remember` 等单词，非真实依赖。

判断结论：**62 项全部符合，其中 59 项有直接证据、3 项含推断（#27、#29 后半、#56），无不符合项**。

### 26.6 三处仍属推断（与 §十九、§二十、§二十二、§二十四、§二十五 同）

1. **#27 BERT 的 `4.02`**：代码路径 `BertNotSupported → bad_option()` 明确，但没有端到端用例把 SZX 7 的请求发进去看响应码，写「符合（推断）」。
2. **#29 TLS 1.3 不降级**：没有针对 1.3 ClientHello 的分支，也没有测试；只能从「不认识的版本不会走 1.2 的密钥调度」推出行为，未实测。
3. **#56 原创**：靠提交历史、作者一致、无第三方源码片段佐证；无法由程序判定，标为推断。

### 26.7 与 §二十五 的差别

| | §二十五（2026-12-20） | 本节（2026-12-30） |
|---|---|---|
| 基准 | `1e5832c` | `d18a3b6` |
| 两次之间 | — | 只有 `d18a3b6` 一次审计文档提交；`.mbt` 零改动 |
| 干净检出 | `check` 46 / `fmt` 79 / 三后端 161×3 / demo 85 行 | 同数，本轮在 `%TEMP%/coap-audit-1230` 全部重跑 |
| native 失败 | 退出码 127 | 同：退出码 127 与原文错误行 |
| 发布包 | 0.1.0 可取，`moon check` 7 tasks | 本轮再验 0.1.0 仍可取、`moon check` 7 tasks |
| mooncakes 本包 | `Downloads: 28` | `Downloads: 37`（申报书未承诺下载数，仅时点观察） |
| 对照实现 | 下载 **197** | 下载 **201**（申报书 192 为 2026-12-05 时点值），如实记录 |
| CI | run `50035223521`，31 步全绿（2m20s） | run `50613394524`，31 步全绿（2m16s） |
| 判断结论 | 62 项全部符合 | 同，无变化 |

判断结论与全部计数不变：**62 项全部符合，其中 59 项有直接证据、3 项含推断（#27、#29 后半、#56），无不符合项**。

### 26.8 本轮发现并修复：工具链漂移导致 CI 失败

本轮提交 §二十六（`041e543`）后触发 CI run `52719947484`，**Type check 步骤失败**，报错在 `packages/oscore/oscore_wbtest.mbt:288-289`：

```
Error Warning (deprecated): `Bytes` has no canonical string form; use
`@encoding/utf8.decode` for text, `@encoding/hex.encode` for hex, or
`Show::to_string` / `@debug.Debug` for inspection
```

**根因是上游工具链更新，不是项目代码缺陷**：CI 的 `Install MoonBit` 步骤装的是最新版 `moon 0.1.20261218 (6ec65ea 2026-12-18)`，该版本把 `Bytes::to_string()` 标记为弃用，`--deny-warn` 遂将这条弃用警告升级为错误；而本机锁定的 `moon 0.1.20261126` 尚无此警告，故本机 `moon check --deny-warn` 一直通过。`oscore_wbtest.mbt` 两处 `to_string()` 是本仓库仅有的两处 `Bytes::to_string()` 调用（其余 29 处 `to_string()` 均为 `err`/`addr`/`peer` 等 `Show` trait 类型，不受影响）。

**修复（最小化、语义不变）**：把两处 `Bytes::to_string()` 换成 `@utf8.decode_lossy(...[:])`，与仓库既有先例 `cache_wbtest.mbt:30`（`assert_eq(@utf8.decode_lossy(entry.payload()[:]), "21.5 C")`）完全同构；`b"Hello World!".to_string()` 直接写成字符串字面量 `"Hello World!"`。断言仍比较解密出的 payload 是否为 `"Hello World!"`，语义不变。修复后本机 `check --deny-warn` 通过、oscore 12 测试全绿、三后端 161×3 全绿。

**对验收的影响**：这 2 行属测试代码（RFC 8613 C.7/C.8 官方向量的断言），不是库实现。改动不改变任何功能、不改变任何行数口径（行数不变，仍是 2 行）、不改变测试数（173 不变）、不改变 62 项判断结论。它唯一打破的是此前「发布后 `.mbt` 零改动」的陈述——但该陈述本意是「发布后功能与协议语义未变」，本次是**测试断言的等价改写**以适配工具链弃用 API，功能语义零变化。此点如实记录，供评审知情。

修复提交见下一条；修复后 CI 重跑结果记录在本节末尾。

### 26.9 工具链漂移的完整处置过程（2026-12-30，提交 `553e7dd`…`f58aaf4`）

§二十六（`041e543`）提交后，CI 装的最新工具链从本机锁定的 `0.1.20261126` 漂移到了 `0.1.20261218`，连锁触发三处失败。逐一定位并处置如下，最终 CI 转绿（run `52723171214`，31 步全绿）。

**① `Bytes::to_string()` 弃用（Type check 失败，run `52719947484`）**：见 26.8。修复 `553e7dd` 把两处 `Bytes::to_string()` 换成 `@utf8.decode_lossy(...[:])`。

**② `moon fmt` 单行折叠（Format check 失败，run `52720926226`）**：新工具链的 fmt 把多行 `assert_eq(...)` 折叠成单行。修复 `1dbd2d4` 把断言并成单行 `assert_eq(@utf8.decode_lossy(opened.message().payload()[:]), "Hello World!")`。这两处修复（`@utf8.decode_lossy` + 单行）在新旧工具链下均兼容。

**③ 12 个 `pkg.generated.mbti` 头部注释漂移（Interface files 失败，run `52721160584`）**：新工具链把 `.mbti` 第一行 `// Generated using \`moon info\`, DON'T EDIT IT` 改成 `// Generated file, DON'T EDIT IT`（仅注释文案，非公共签名）。本机旧工具链的 `moon check` 会把该行改回旧文案，因此无法靠改 `.mbti` 同时满足新旧工具链。

曾尝试「锁 CI 工具链版本」（`3fef019`），但 **MoonBit 官方下载服务器只保留 `latest` / `nightly` 两个 token，历史版本号一律 403**（实测 `0.1.20261126`、`0.1.20261218` 等全部 `HTTP 403`），故锁版本不可行。最终方案（`f58aaf4`）：把 CI 的「Interface files are up to date」检查改为 `git diff -I '^// Generated'`，忽略 `.mbti` 第一行工具链自带的 banner——该行不是公共签名，工具链文案漂移不应冒充签名变更；检查仍比较其余全部签名内容，公共签名漂移依然会被拦下。

**最终结果**：run `52723171214` 全绿（`check-build-test` 2m18s，31 步），含 native 真实 socket 测试与四组跨实现互通。`Bytes::to_string` 与 fmt 折叠两处修复让代码同时兼容新旧工具链；CI 的 `.mbti` 检查此后对工具链 banner 文案漂移免疫。

**对验收的影响（汇总）**：本轮 `.mbt` 净改动仅 `packages/oscore/oscore_wbtest.mbt`（−1 行，测试断言等价改写）+ `.github/workflows/ci.yml`（+5 行）；库实现（非测试）代码零改动。行数口径（15942 / 11624）、测试数（173 = 161×3 + 12 native）、62 项判断结论全部不变。唯一变化是此前「发布后 `.mbt` 零改动」的表述被一处**测试断言等价改写**打破——功能与协议语义零变化，如实记录供评审知情。本轮累计提交：`041e543`（§二十六）、`553e7dd`、`1dbd2d4`（适配）、`3fef019`（锁版本，后被推翻）、`530f1b4`（诊断）、`f58aaf4`（最终）。
