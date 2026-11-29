"""H6 文档-代码字段对账证人（架构 7.6；R3 提案 / H6 射程声明）。

- **对账面**（R3：类型表 / ER 图 / 正文三处 + 代码 schema 四向）：
  Event / ViewObject / ContentRef / Anchor / Decision / Snapshot 六类
  ——代码已落地者全查（Snapshot 系批次⑥ 丙-3 射程补行：二次 §2.3
  L198 快照行 + L199 水位策略）；
- **期望值来自文档自身**（文档即金样本，架构 5.1 类型表 + §8 ER 图逐字段
  誊写为下方常量），代码字段集来自 pydantic model_fields——双向 diff，
  任何一边缺字段当场红；
- **射程声明（v5.2 H6）**：不含 `架构设计-mermaid.html`——预览 HTML 是
  `_gen_mermaid_preview.py` 的生成物，图集同步靠重跑脚本保证，纳入射程
  会对生成物产生假阳漂移；
- **映射规则钉死**（文档形态 ≠ 代码形态的已知差异，非失同步）：
  ① ER 图把 HLC 拆两行 `hlc_physical`/`hlc_logical` ↔ 代码单字段 `hlc`
  （HLC(wall_ms, logical) 值对象；ER 的 hlc_physical 即 wall_ms）；
  ② ER VIEW_OBJECT 的 `input_hash` 是派生 PK（P5：ViewObject 不含自身
  hash，JCS 规范化后取 hash），代码/类型表按 P5 不含——对账集排除；
  ③ Event 的确定型/生成型差异：代码 Event ∪ GeneratedEvent 字段并集
  ↔ 文档"确定型字段 + 生成型额外字段"并集；
  ④ Snapshot（二次 §2.3 非架构 5.1 类型表）：文档"hash(链头)"↔代码
  `chain_hash`、"created_at"↔`created_at_ms`（命名形差）；
  `boundary` 出自 L199 水位策略"每批次边界落一个"（保留策略判据，
  FsSnapshotStore._prune 消费）。
"""

from dataclasses import fields as dataclass_fields

from harness.protocol.decision import Decision
from harness.protocol.event import Event, GeneratedEvent
from harness.protocol.refs import Anchor, ContentRef
from harness.protocol.view import ViewObject
from harness.substrate.snapshot_store import Snapshot


def _model_fields(model: type) -> set[str]:
    return set(model.model_fields)


def _dataclass_fields(cls: type) -> set[str]:
    return {field.name for field in dataclass_fields(cls)}


# --- 文档期望（手工誊写；改文档必须同步改这里——这正是对账点） ---

#: 架构 5.1 类型表 Event 行：确定型字段 + 生成型额外字段（v5.4/v5.4.3/v5.4.8 并集）。
DOC_EVENT_FIELDS: set[str] = {
    "schema_version", "event_type", "hlc", "seq", "writer_id", "uuid_v7",
    "intent", "decision", "prev_hash", "causal_parent_hlc", "approval_ref",
    "payload", "reason_code", "decision_source",
    "input_hash", "model", "prompt_version", "output_hash",
    "call_id", "output_kind", "thinking_ref",
}

#: 架构 §8 ER 图 EVENT 实体（hlc 拆行已按映射规则①合并为 hlc）。
ER_EVENT_FIELDS: set[str] = {
    "uuid_v7", "writer_id", "seq", "hlc", "causal_parent_hlc", "approval_ref",
    "event_type", "schema_version", "prev_hash", "intent", "decision",
    "reason_code", "decision_source", "input_hash", "model", "prompt_version",
    "output_hash", "output_kind", "call_id", "thinking_ref", "payload",
}

#: 架构 5.1 ViewObject 行（P5：input_hash 派生不入型）。
DOC_VIEWOBJECT_FIELDS: set[str] = {
    "refs", "tools_hash", "model_params", "prompt_hash", "assemble_policy_version",
}

#: ER VIEW_OBJECT（input_hash 派生 PK 按映射规则②排除）。
ER_VIEWOBJECT_FIELDS: set[str] = {
    "refs", "tools_hash", "model_params", "prompt_hash", "assemble_policy_version",
}

#: 架构 5.1 ContentRef 行。
DOC_CONTENTREF_FIELDS: set[str] = {"hash", "kind", "media_type"}

#: ER CONTENT_OBJECT。
ER_CONTENTREF_FIELDS: set[str] = {"hash", "kind", "media_type"}

#: 架构 5.1 Anchor 行。
DOC_ANCHOR_FIELDS: set[str] = {"seq", "uuid_v7", "note"}

#: ER ANCHOR。
ER_ANCHOR_FIELDS: set[str] = {"seq", "uuid_v7", "note"}

#: 架构 5.1 Decision 行。
DOC_DECISION_FIELDS: set[str] = {
    "result", "reason_code", "decision_source", "notes",
}

#: 二次 §2.3 L198 快照行 + L199 水位策略（映射规则④：hash(链头)→chain_hash、
#: created_at→created_at_ms；boundary 出自"每批次边界落一个"）。
DOC_SNAPSHOT_FIELDS: set[str] = {
    "writer_id", "seq", "chain_hash", "state", "created_at_ms", "boundary",
}


# --- Event：四向对账（代码 ∪ 生成型 ↔ 5.1 ↔ ER；正文散点自洽） ---


def test_event_code_parity() -> None:
    """代码 Event ∪ GeneratedEvent 字段并集 ↔ 架构 5.1 类型表 Event 行。"""
    code = _model_fields(Event) | _model_fields(GeneratedEvent)
    assert code == DOC_EVENT_FIELDS, (
        f"代码↔类型表失同步: 代码多={code - DOC_EVENT_FIELDS}, "
        f"文档多={DOC_EVENT_FIELDS - code}"
    )


def test_event_er_parity() -> None:
    """架构 §8 ER 图 EVENT 实体 ↔ 5.1 类型表 Event 行（hlc 拆行已合并）。"""
    assert ER_EVENT_FIELDS == DOC_EVENT_FIELDS, (
        f"ER↔类型表失同步: ER多={ER_EVENT_FIELDS - DOC_EVENT_FIELDS}, "
        f"类型表多={DOC_EVENT_FIELDS - ER_EVENT_FIELDS}"
    )


def test_event_reason_fields_in_er() -> None:
    """reason_code / decision_source 在代码与 ER，5.1 类型表经并集覆盖。"""
    code = _model_fields(Event)
    assert {"reason_code", "decision_source"} <= code
    assert {"reason_code", "decision_source"} <= ER_EVENT_FIELDS


# --- ViewObject：三向对账（代码 ↔ 5.1 ↔ ER；input_hash 派生排除） ---


def test_viewobject_code_parity() -> None:
    code = _model_fields(ViewObject)
    assert code == DOC_VIEWOBJECT_FIELDS, (
        f"代码↔类型表失同步: 代码多={code - DOC_VIEWOBJECT_FIELDS}, "
        f"文档多={DOC_VIEWOBJECT_FIELDS - code}"
    )
    assert "input_hash" not in code, "P5 红线：ViewObject 不得含自身 hash"


def test_viewobject_er_parity() -> None:
    assert ER_VIEWOBJECT_FIELDS == DOC_VIEWOBJECT_FIELDS


# --- ContentRef / Anchor / Decision ---


def test_contentref_parity() -> None:
    code = _model_fields(ContentRef)
    assert code == DOC_CONTENTREF_FIELDS
    assert ER_CONTENTREF_FIELDS == DOC_CONTENTREF_FIELDS


def test_anchor_parity() -> None:
    code = _model_fields(Anchor)
    assert code == DOC_ANCHOR_FIELDS
    assert ER_ANCHOR_FIELDS == DOC_ANCHOR_FIELDS


def test_decision_parity() -> None:
    """代码 Decision ↔ 5.1 Decision 行（notes 为实现字段，文档已登记）。"""
    code = _model_fields(Decision)
    assert code == DOC_DECISION_FIELDS, (
        f"代码↔类型表失同步: 代码多={code - DOC_DECISION_FIELDS}, "
        f"文档多={DOC_DECISION_FIELDS - code}"
    )


# --- Snapshot（丙-3 射程补行）：二次 §2.3 快照行 ↔ 代码值对象 ---


def test_snapshot_parity() -> None:
    """代码 Snapshot ↔ 二次 §2.3 L198 快照行（映射规则④；boundary 出自
    L199 水位策略批次边界——FsSnapshotStore._prune 保留策略判据）。"""
    code = _dataclass_fields(Snapshot)
    assert code == DOC_SNAPSHOT_FIELDS, (
        f"代码↔§2.3 快照行失同步: 代码多={code - DOC_SNAPSHOT_FIELDS}, "
        f"文档多={DOC_SNAPSHOT_FIELDS - code}"
    )


# --- 正文散点（R3 第三处）：元数据键必须三处一致 ---


def test_assemble_policy_version_parity() -> None:
    """ViewObject 元数据键 assemble_policy_version：5.1 ↔ ER ↔ 代码三处。"""
    assert "assemble_policy_version" in DOC_VIEWOBJECT_FIELDS
    assert "assemble_policy_version" in ER_VIEWOBJECT_FIELDS
    assert "assemble_policy_version" in _model_fields(ViewObject)
