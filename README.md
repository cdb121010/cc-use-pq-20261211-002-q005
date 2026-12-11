
# 标本成像台架物证

成像台试验组件处理一个合成图块。组件先记入准备区，在满足质量门槛时把图块编号和统计值发布到结果区。台架用于复核升级前后的一次实际执行，以及组件异常退出前是否已经改写结果区。所有输入都是人工构造的整数样本。

## 运行

使用 Linux、Node.js 24.22.2 和 npm 11.19.1。执行、构建及校验均使用 Node.js 内置功能。构件字节由仓库内的台架样本生成。

```sh
npm run build
npm test
npm run acceptance
```

`build` 对源码执行语法检查，解析并验证台架的八种 Wasm 构件。`test` 覆盖执行边界、调用点、结果判定、重放、存档与外发件。`acceptance` 走真实命令行，同时核对运行结果、证物大小和采集进程的峰值内存。工况选项可通过 `node tests/acceptance.mjs trap` 单独复演，`node tests/acceptance.mjs ext` 单独复演外发证物全流程，`npm run demo:ext` 生成并核对持久化的外发演示产物。产出只写调用方指定的本地存档，集成验收使用临时目录。

```sh
node src/cli.mjs catalog
node src/cli.mjs run --store ./build/witnesses --artifact reference --case fixtures/bright.json
node src/cli.mjs run --store ./build/witnesses --artifact early --case fixtures/bright.json --metrics
node src/cli.mjs list --store ./build/witnesses
```

`run` 打印完整证物编号，可用于下面的 `ID`。带 `--metrics` 时，一并返回墙钟耗时、该 Linux 进程峰值 RSS、采样次数和规范证物的字节数。计量不参与证物编号。

| 命令 | 用途 |
| --- | --- |
| `verify --store DIR ID` | 复算编号、原始字节身份与报告，输出校验后的摘要 |
| `inspect --store DIR ID` | 查看全部报告及函数表 |
| `inspect --store DIR ID --stage N` | 回查当次采样的函数、指令文件偏移、附近原字节和指令 |
| `inspect --store DIR ID --function N` | 按二进制内的函数编号查看观测和终止位置 |
| `inspect --store DIR ID --region ZONE` | 查看输入、草稿或发布区的运行前后快照及连续变化区间 |
| `compare --store DIR LEFT RIGHT` | 核对同工况两份执行的首次阶段或字节分歧、终点和发布区 |
| `replay --store DIR ID` | 在相同本地构件与运行时重做一次执行并比较原编号 |
| `list --store DIR --limit N --after ID` | 按证物编号翻页检查存档，单条损坏会显示其状态 |
| `sweep --store DIR --artifact NAME --case FILE --radius N` | 扫描给定上限周围的一组实际工况，存下每轮证物并标出跨越和缺证区间 |
| `credential-init --credential FILE --key FILE [--sender-id ID] [--components a,b] [--force]` | 生成送检方 Ed25519 签名私钥与事先登记的核验凭据（默认登记八种构件指纹） |
| `export --store DIR ID --out FILE --key KEY --credential CRED` | 从已封存证物生成 ≤16 KiB 的签名外发件，并登记外发编号到本地证物的映射 |
| `ext-verify --credential CRED FILE` | 对照方仅凭登记凭据离线验签外发件，复算阶段结论并核对构件登记 |
| `ext-compare --credential CRED LEFT RIGHT` | 用同一登记凭据对照两份外发件的来源、构件、阶段坐标与写出/异常顺序 |
| `ext-lookup --store DIR FILE [--credential CRED]` | 回到原实验室，由外发件查到对应的固定本地证物并复核哈希与验签 |

工况文件为 UTF-8 JSON，schema 为 1，`name` 是短标签，`pixels` 是 4–32 个 0 到 255 的合成字节，`limit` 在 1–8160，`slot` 在 1–65535。比较使用像素、限制及槽位，标签不影响工况等价性。组件使用单页线性内存，输入区始于 16，草稿区始于 128，发布区始于 256。草稿与发布区按小端 32 位字记录元素数、总量、槽号和发布标志。准备完成且总量不超过阈值时可发布。正常拒绝后发布区仍保持原样。

运行只接受仓库内的构件。每次创建独立 worker 和 Wasm 实例，观测到达上限时记录未完成，执行超时直接失败且不封存。程序使用受控回调捕获实际 Wasm 帧和指定内存。帧只有在与原字节的指令起点、调用目标及入口相符时才可为阶段归因。项目反汇编器支持台架所用的 Wasm 1.0 指令子集。 `verify` 可离线检查证物内部一致性， `replay` 还要求本地构件与运行时精确对应，SHA‑256 用于一致性和不可混淆的引用。

可证明的正常结果为 `published` 和 `declined`。其它运行可能在保持发布区清洁时发生 `trapped`，也可能在异常前已经留下字节而成为 `unsafe-publication`，或因阶段证据不足显示 `incomplete`。`afterPublication` 可用于查验实际残留，`published` 只有完成资格证明时才给出有效业务结果。

普通本地文件系统内，每条证物先完整写入暂存文件，再原子接入摘要路径。相同结果复用原文件，损坏对象需要人工核对。证物内携带该次实际模块字节和运行方法所需的输入。完整证物用于本地读取与验证。

## 外发证物（送检方 ↔ 合作实验室）

合作实验室只需要确认成像构件何时写了结果区、用的是哪个构件、有关阶段的先后以及写出后是否出现异常。每张图块的输入值、工位号和结果数值只能留在送检方，因此工具在完整本地证物之上增加一层**最小公开投影加送检方签名**的外发件；本地封存证物的格式与既有命令完全不变。

```sh
# 送检方生成 Ed25519 私钥与“事先登记的核验凭据”（公钥 + 送检方标识 + 登记构件指纹）
node src/cli.mjs credential-init --credential ./build/sender/credential.json \
  --key ./build/sender/sender-key.pem --sender-id imaging-lab-a
# credential.json 可事先交给对照方；sender-key.pem（0600）永不外发

# 从已封存证物生成外发件：白名单投影、签名、原子写出，并登记 外发编号 -> 本地证物编号
node src/cli.mjs export --store ./build/witnesses ID \
  --out ./build/out/alpha.ext.json \
  --key ./build/sender/sender-key.pem --credential ./build/sender/credential.json

# 对照方没有本地存档，仅凭登记凭据即可验收来源与内容（ext-verify 不接受 --store）
node src/cli.mjs ext-verify --credential ./collab/credential.json ./inbox/alpha.ext.json

# 拿两份外发件对照：验签两份、核对同一送检方/构件、阶段标记与逐帧坐标、写出-异常顺序
node src/cli.mjs ext-compare --credential ./collab/credential.json ./inbox/a.ext.json ./inbox/b.ext.json

# 回到原实验室：由外发件找回那份固定本地证物（核对文件哈希、登记映射并可选验签）
node src/cli.mjs ext-lookup --store ./build/witnesses ./out/alpha.ext.json \
  --credential ./build/sender/credential.json
```

`npm run demo:ext` 走真实命令行完整复演规定情形：两组实际执行使用同一构件、得到完全相同的阶段标记与帧坐标但结果字节不同（A 为 8 字节图块、槽位 11；B 为 5 字节图块、槽位 42），再用 `early + fixtures/bright.json` 复演一次写出后的 `unreachable` 陷阱并 `replay` 核对同一证物编号，另用 `overfull` 展示缺少终点时只能看到 16 个已证实前缀阶段。演示还包含对照方在无存档目录验签/对照、异凭据与篡改签名被拒、回库映射。全部产物落在 `build/external-demo/`（`/build/` 已忽略），其中 `packages/*.ext.json` 是可单独验收的外发件，`collab/credential.json` 是对照方持有的登记凭据副本，`reports/local-evidence.json` 是只留本地的含数值报告。`node tests/acceptance.mjs ext` 单独运行外发验收；`npm test` 含 `tests/export.test.mjs` 的投影、签名、登记、对照、登记台账与 CLI 覆盖。

外发件格式为 `specimen-external-evidence/1`，是一份带 Ed25519 签名的 UTF-8 JSON，**文件即公开载荷且不超过 16 KiB**（当前实际约 1.9–5.6 KiB）。它只包含：

- 送检方凭据编号/标识与签名值；
- 实际构件的 SHA-256 与台架标签——对照方凭据内登记的构件清单据此钉住“实际用了哪个构件”；原始 Wasm 字节仍只在本地证物中；
- 有序阶段时间线：阶段名（`entered`/`prepared`/`published`/`declined`）、所属区域、每帧的函数编号、文件偏移、指令名、调用目标与归因标记；
- 终点类型（`returned`/`trap`/`interrupted`）、陷阱原因与已归因帧坐标；正常返回码不外发，因为它在台架语义中等价于总量是否通过门槛；
- 结果区运行前后是否发生字节变化的布尔事实（变化区间与字节仍留在本地 `inspect --region`）；
- 由上述事实确定性推导并签名的 `finding` 结论；对照方验签时会按同一规则重新推导并比对，任何结论/时间线不一致都拒绝。

外发件**不含**像素、像素数、`limit`、`slot`、结果四个字、区域十六进制、输入指纹、构件字节、运行时版本或前后快照，也不含任何针对这些秘密的哈希或低熵可枚举摘要。外发编号是随机 128 位十六进制；外发件不携带本地证物编号，对应关系只写在送检方 `<store>/exports/ledger/<exportId>.json`（0600，原子接入）。

`finding.code` 只陈述外发件实际支持的判断：

| 代码 | 确认的事实 |
| --- | --- |
| `write-completed` | 已归因的结果区写出阶段出现，运行正常返回：写出完成且无写出后异常 |
| `write-before-anomaly` | 写出阶段与已归因陷阱终点的顺序责任充分：确认“写出后异常” |
| `anomaly-without-write` | 已归因陷阱出现，但时间线没有结果区写出阶段：异常时结果区未被该阶段写出 |
| `no-write-declined` | 以已归因的拒绝阶段结束，没有结果区写出 |
| `write-observed-endpoint-unproven` | 可见已归因写出，但终点缺失或终点帧无法归因：只能确认到写出为止 |
| `partial-prefix` | 终点缺失/不可归因：只看到经证实的前缀，不断言写出与异常的顺序 |

`ext-compare` 在两份验签通过后比较来源凭据、构件指纹、阶段标记序列与逐帧坐标，并固定输出 `resultValues.disclosed=false`、`equality=null`、`canConfirmResultEquality=false`。因此 A/B 两组虽然阶段轨迹完全一致，对照结论只是 `identical-disclosed-trajectory`——**阶段相同不能自动宣称结果数值一致，总量正常与否等业务判断始终留在本地完整证物**；本地可用 `run`/`inspect --region` 查看不同结果字节，用既有 `compare` 核对同工况重复执行，用 `replay` 精确复演。异凭据、篡改签名或业务字段、未登记构件、结论与时间线不符、载荷超 16 KiB 都会以 `ext-authenticity`/`component-not-registered`/`invalid-ext`/`ext-too-large` 拒绝。

`ext-lookup` 先按外发编号读本地登记行，核对外发文件 SHA-256 与登记一致，再用 `EvidenceStore.read` 复算那份固定证物的编号与全部内部一致性，输出本地摘要与证物路径；回到原实验室后即可继续使用 `verify`、`inspect`、`compare`、`replay`。

