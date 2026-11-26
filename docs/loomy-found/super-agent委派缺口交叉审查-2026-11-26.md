# super-agent 委派缺口交叉审查（独立分析册）

> **定位**：独立成册，不并入任何正本（架构/蓝图/卷宗二均不动）。缘起：用户直觉"把 super-agent 想简单了——中介输出可能全部/部分分配给子 AI，git 管理模式下会乱"，并质疑既有三层分析"是否只有这些"。本册做两件事：① 核实三层声明；② 把遗漏挖透——结论是**至少还有八件**，且其中一件足以推翻三层分析里最重要的一条修法建议。
> **基线**：架构 v5.4.16、蓝图 v0.22、代码工作树（471 绿）。所有断言附只读取证（文末清单）。
> **日期**：2026-11-26。

---

## 0. 结论先行

1. 三层声明（粒度锁死 / 委派无生命周期 / 关系不可名）**全部成立**，代码证据确凿；
2. 但遗漏至少八件，最重的三件：**装配主体视角缺失**（读取面的 `on_behalf_of` 对偶）、**worker 初始上下文无事件**（审计断链）、**合并 refs 的虚引用**（粒度问题在回流方向同构重演）；
3. 三层分析的首选修法 **`select`（ContentRef 加切片引用）应被拒绝**——它有一个没被算到的隐性成本：**破坏"单 hash 即全文验证"**。修法推荐重排：默认**生成式委派**，降级**段级多对象**，`select` 明确出局；
4. 有救，且零迁移窗口全开（P20 未接线、G6 未开跑）；但"部分分配"这个需求本身值得先被反问——**它可能是被协议拒绝的形态，而不是要被协议支持的形态**。

---

## 1. 三层声明的核实（全部成立）

| 声明 | 核实结果 | 证据 |
|---|---|---|
| 粒度锁死：ContentRef 整对象引用，无切片位 | 成立 | `protocol/refs.py`：ContentRef 字段恰 `{hash, kind, media_type}`，`extra="forbid"` 冻结，无 select/区间位 |
| 委派无生命周期：4010 发出与 4011 汇报之间无 amend/retract 槽位 | 成立 | `protocol/registry.py`：4010 handoff（deterministic）→ 4011 worker_report（generated），中间零词位；全 src `amend/retract/revise` 零命中 |
| 关系不可名：无 derived_from，引用关系只有"视图→内容"一条边 | 成立 | `refs.py` 无关系引用形；唯一对象形引用是 ApprovalRef（审批对）；ExternalRef 仍为待细化占位（"字段规格未钉死"注释在册） |

三层分析的证词可信。以下是有问题的部分。

---

## 2. 遗漏的至少八件

### A.【重】装配主体视角缺失——读取面的 `on_behalf_of` 对偶

`AssembleService` 装配只有**类型级**过滤（候选 = 全序排除 `AUDIT_EVENT_TYPES`），没有**主体级**投影。super-agent 下中介与 worker 共享同一条事件流：给 worker 装配时，哪些事件"属于它的上下文"**没有词汇**。

- P22（已登记）只管**写入面**：`decide(actor, on_behalf_of, ...)` 是"谁代谁写"；
- 读取面（装配面）的对偶完全空白：装配器不知道"这次装配是给谁看的"。
- 用户感知的"乱"，很大一部分会来自**worker 的上下文里混进不属于它的东西**（中介对 worker 的内部评估、别的 worker 的汇报、无关批次）。这不是引用粒度问题，是装配策略缺主体维度。

**修法方向**：`AssembleService.assemble(context, subject)` 加主体参数，策略表从"类型排除"升级为"类型排除 × 主体可见性"；v0 装配策略串随之换版本（`assemble_policy_version` 纪律现成）。**这是纯 L3 改动，不碰协议字段，成本远低于 select**——它应该排在 select 前面。

### B.【重】worker 初始上下文无事件——审计断链

worker 启动时装配了什么上下文，**没有任何事件记录**。全词表核对（registry.py 29 词条）：无 worker 装配/上下文事件槽位；`assemble_select`（0002）只描述"主装配"。

- 后果：worker 后来的一切输出，都依赖它启动时的上下文，但那个上下文**不可追溯**——"模型可见即已记录"的可复现性卖点在 super-agent 分支上第一个破口就在这里；
- 对比：中介侧装配有 `assemble_select` 落盘（P1 决策先于调用），worker 侧的对应物缺失，不对称。
- **修法方向**：新增确定型事件（如 4012 `worker_context_selected`，payload 五元同 assemble_select + 引用 handoff），与 P20 同片。

### C. 孤儿委派无警告态——D 系列缺口

词表有 2006 `warning_orphan_result`（孤儿工具 result），但**"4010 发出后无 4011 汇报"（worker 蒸发/handoff 后崩溃）没有对应警告态**，D 系列崩溃剧本也没有委派版（现有 D1–D7 无一条覆盖委派中途死亡）。一旦委派生命周期成为一等实体（第二层修法），这条警告态和 D8 剧本必须同片落。

### D. 配对状态机扩展成本被低估

"复用 call_id 配对机制"不是免费的：现状是二元配对（call/result），加 `handoff_amended/retracted` 后变**多元状态机**——retract 之后 result 到达算不算孤儿？amend 允许多次吗、有上限吗？`warning_orphan_result` 的检测语义、配对金样本证人、`event.py` 的 call_id 校验分支全部要重定义。这笔账必须进波及声明，否则切片做一半会发现证人群不够用。

### E. amend 的权限面 = P22 同一张权限表

谁能 amend 谁的 handoff？`on_behalf_of` 是"代写"，合同修订是"授权改"——两者是**同一张权限表的两个消费者**（与 AF-06 thinking owner 判定同构）。若不同片设计，会造出第二套 actor 判定，重蹈 starter 表 `worker-* → allow` 的空转覆辙。显式声明：amend/retract 的 PDP 判定与 P22 同片。

### F.【重】合并 refs 的虚引用——粒度问题在回流方向同构重演

三层分析只看了**委派方向**（中介→worker）的"部分分配"。**回流方向**（worker→中介）同构重演：G6 的"中介合并（生成型事件，refs 含各汇报）"——若中介只用了 worker 汇报的**一段**作为合并素材，refs 记录的仍是**整对象**：引用了没用到的部分，关系失真。select 若只解决委派方向，回流方向立即复发；若两个方向都上 select，波及面翻倍。这是把"切片式委派是反模式"（§3）的判断推到底的第二个理由。

### G. writer 分片/代写会话的多 writer 并发形态缺失

worker 不直接持 `events/` 写权（5.3 writer 绑定），事件由主进程**代写**。但主进程的会话模型是**单 writer** 的：`append_event_checked` 校验 `event.writer_id == 当前会话注册的 writer`（writer 绑定，v5.1.3）。super-agent 下主进程要**并发代写多个 worker 分片**（各自 seq 推进、prev_hash 链、HLC observe）——"当前会话的 writer"在多 worker 代写下是什么形态，架构没有答案。SessionContext（session.py）单 `writer_id` 字段是证据。**修法方向**：写入会话的多 writer 化（per-writer 写入上下文池）或显式"代写会话"形态，与 P20/P22 同片裁决。

### H. egress 审计无主体标注——网络面的 actor 缺失

EgressProxy 转发审计 `egress.jsonl` 逐行 `{ts, host, status, bytes, denied}`（v5.4.11）——**没有调用方主体**。worker 并发外呼时（哪怕经共享代理），审计无法回答"这次外呼是谁发起的"。写入面有 writer、判定面有 actor、**网络面没有**——第三处 actor 缺口，与 P22/E 同源，可并入同片（转发请求带主体标注，proxy 侧落进行）。

### I. 治理参数的多主体扩展

- `budget_tokens` 挂 4003/4005（v5.4.2）：super-agent 下中介预算怎么切分给 worker、worker 超支算谁的头，无词汇；
- deny 熔断 N=5 是**实例级**累计（LoopFused，重建即重置）：worker 的熔断独立计数还是共享？worker 重建算不算"重置熔断"（把熔断当重启游戏玩）？
- 工具轮上限 8、模型重试 1 次：per-worker 还是 per-chain？
- 这些都是数值策略，不是协议字段，但**不登记就会在 worker-request 切片里各拍各的**。归 P20 切片的策略清单，一次钉死。

---

## 3. 最重要的一节：切片式委派可能是反模式（select 应出局）

### 3.1 select 的隐性成本：破坏"单 hash 即全文验证"

三层分析给 select 算的账（波及 input_hash 字节、去重坐标、解引用、金样本重录）都是**工程量**账。还有一笔**语义**账没算：

> **A3 深校验的前提是"hash 验证即全文验证"**。select 引入后，片段的完整性 = hash + select spec + 对象全文**三方到场**才能验证——"解引用"从一次哈希比对分叉成"解析区间 + 再校验"，且片段级篡改检测能力**实质下降**（对象全文 hash 不变的前提下，select spec 本身无锚：改 select spec 指向同对象另一段，链校验无感）。

select spec 要防篡改就得进 prev_hash 覆盖面（进事件 payload → JCS → 链），能做，但"ContentRef = 一次验证一个对象"的最美性质没了。这是 ContentRef 钉死 64 位 hex 时（v5.4.5）没被触碰的性质，值得为它守住。

### 3.2 四条出路对比（三条分析只给了两条）

| 路线 | 形态 | 协议波及 | 完整性语义 | 成本 |
|---|---|---|---|---|
| (a) select | 引用侧加区间字段 | **大**：解引用分叉、金样本重录、去重坐标、**片段防篡改新问题** | 分叉（§3.1） | 省 token（不重复生成） |
| (b) 段级多对象 | 供给端机械切段（markdown 标题/空行），一对象一段 | **小**：ContentRef/解引用/A3 零改动；切段规则进版本串纪律（同 `assemble_policy_version`） | 不变（每对象独立完整） | 切段策略成为策略版本，需证人 |
| (c) 生成式委派 | 委派载荷 = 中介**专门生成**的新对象（一次生成型事件，input=中介上下文，output=任务书） | **零**：就是普通生成型事件 + 4010 引用它 | 不变 | 多一次生成调用（token 成本） |
| (d) 整对象引用 | worker 上下文直接引用中介完整输出 | 零 | 不变 | **上下文污染**（内部评估/无关内容泄给 worker） |

三层分析说 (b) "provider 不会配合"——不成立：机械切段不需要 provider 配合，按标题/空行切即可，确定性规则可证人化。(c) 没被当作选项提出——但它正是成熟 super-agent 产品的实际形态（subagent 任务书是专门构造的 prompt，不是父输出的字节切片）。

### 3.3 推荐裁决

> **默认 (c) 生成式委派为唯一合法形态**：委派载荷必须是独立生成的对象（input_hash 可追溯、合同有独立身份、amend 天然=新对象+修订事件）；
> **降级 (b) 段级多对象**：确需复用中介已有输出时，机械切段多对象化，切段策略进版本串；
> **(a) select 明确拒绝**：代价是协议最美的性质（单 hash 全文验证），收益只是省一次生成——不划算；
> **(d) 仅限装配主体视角（§2.A）落地后的显式策略选择**，不作为默认。

若此裁决成立，三层分析的最小可行集要重排：**select 出局，(b)/(c) + handoff_amended/retracted + §2 的 A/B/C 三件进入最小集**。

---

## 4. "还有救吗"——有，且窗口就开在现在

- P20 未接线、G6 未开跑：**当前是零迁移窗口**——词表/装配策略/权限表怎么改都还没锁用户数据；
- 八件遗漏里有五件（A/B/C/E/G）**同属一个切片**（worker-request/P20/P22 扩展批），同片设计的成本远低于分批补票；
- 判断框架：super-agent 的混乱不是地基问题，是**阶段 1 设计欠账集中到期**——事件溯源模型本身（append-only、per-writer 分片、hash 链）没有任何一条要推翻；要补的全是"多主体维度"（装配主体、审计主体、网络主体、权限代写）。

---

## 5. 与既有建议的差异与登记路径

| 项 | 既有建议 | 本册立场 |
|---|---|---|
| select | 首选修法 | **拒绝**（§3.1 语义成本 + §2.F 回流复发） |
| handoff_amended/retracted | 同意 | 同意，附 §2.C 警告态 + §2.D 状态机成本 + §2.E 权限面同片 |
| derived_from | 挂触发条件 | 同意挂起，触发条件改可操作版："G6 重放时 input_hash 解引用无法回答'素材来自哪次汇报'首现" |
| 装配主体视角 | 未提 | **进最小集**（§2.A，纯 L3，成本最低收益最高） |
| worker 初始上下文事件 | 未提 | **进最小集**（§2.B，补 4012 词位） |
| 生成式委派路线 | 未提 | **进最小集**（§3.3 裁决） |
| 关系词表封顶 | 同意 | 同意，封顶="委派/压缩两场景"，其余拒绝 |

**登记路径**（待拍板后执行，本册不进正本）：
1. 拍板 §3.3 路线裁决（生成式委派 vs select）——这是其他一切的前置；
2. 蓝图 §10 登记 P23（super-agent 委派缺口批：A/B/C/D/E/F/G/H/I 编号化，与 P20/P22 并列为 worker-request 切片开工前置）；
3. 架构侧动两处：7.6 证人表"配对金样本"行状态列补"多元状态机扩展待 P23"、10.2 推迟表加 select 拒绝裁决行；
4. 本册存档于 loomy-found 目录，与两卷宗并列，**不回写卷宗正文**（AF 卷宗 §5.5 双账本纪律）。

---

## 附：只读取证清单

| 断言 | 取证点 |
|---|---|
| ContentRef 无切片位 | `src/harness/protocol/refs.py`（`extra="forbid"`, 字段恰三枚） |
| 4010/4011 间无生命周期词位 | `src/harness/protocol/registry.py`（29 词条全表核对，amend/retract/revise 零命中） |
| 无 worker 装配事件槽位 | 同上（无 worker_context 类词条；0002 assemble_select 仅主装配） |
| 孤儿 result 有、孤儿 handoff 无 | registry 2006 在册；warning_engine 仅真值表查表函数 |
| 装配仅类型级过滤 | `src/harness/context/assemble_service.py`（候选 = `events_excluding_types(AUDIT_EVENT_TYPES)`，无主体参数） |
| 会话单 writer | `src/harness/session.py`（SessionContext 单 `writer_id` 字段）；writer 绑定 v5.1.3（checked 校验唯一 writer） |
| call_id 配对二元 | `protocol/event.py`（tool_call 自指 / tool_result·handoff 必有 / 其余必空，四分支） |
| egress 审计无主体 | 架构 v5.4.11 ①：行格式 `{ts, host, status, bytes, denied}` |
| 预算挂点/熔断/轮上限现值 | 架构 v5.4.2（budget_tokens 挂 4003/4005）、v5.4.12 ⑤⑥⑦（N=5 实例级、轮 8、重试 1） |

——独立分析册完。修正若被采纳将以 P23 编号进蓝图 §10；本册为取证存档，不并入正本，不静默改写任何既有卷宗。
