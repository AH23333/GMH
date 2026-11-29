"""langgraph 内核接线（L5 切片 B；蓝图 §13.4 接线纪律 + P17/P18 前置纪律）。

- import 隔离（蓝图 §13.4-3）：`langgraph` 只出现在本文件——check_deps
  红线脚本 + 证人双看护；版本钉死走 pyproject（下限）；
- P17（双真相源纪律）：checkpointer 仅回合内缓存（InMemorySaver，
  可丢弃）——恢复以事件日志为准，不一致即弃 checkpoint 重建；
  跨回合续跑（thread 复用）属 L5 阶段 B，不在本切片；
- P18（判定先行）：PEP 判定仍在图节点内部（节点 = AgentLoop 步骤
  方法，判定经 EWS checked 路径先行），LangGraph 只承接"挂起/恢复/
  续跑"的控制流外壳，不承接判定；
- 图拓扑（蓝图 §8.2 时序）：START→assemble→model→(route)→tool→
  assemble 循环 / END；路由函数 = AgentLoop.route_after_model。
"""

from collections.abc import Callable
from typing import TYPE_CHECKING, TypedDict

from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, StateGraph

from harness.protocol.canonical import JSONValue
from harness.session import SessionContext

if TYPE_CHECKING:
    from harness.runtime.agent_loop import AgentLoop


class LoopState(TypedDict):
    """图状态（回合内；checkpoint 缓存的本状态即 P17"仅缓存"边界）。"""

    budget_chars: int
    input_hash: str
    judgment_uuid: str
    tool_rounds: int
    model_name: str
    prompt_version: str
    instruction: dict[str, JSONValue] | None
    message: str | None
    report_uuid: str | None


def new_checkpointer() -> InMemorySaver:
    """P17：仅内存缓存（可丢弃，非真相源）。"""
    return InMemorySaver()


def build_graph(
    loop: "AgentLoop",
    session: SessionContext,
    checkpointer: InMemorySaver | None = None,
):
    """AgentLoop 步骤方法 → StateGraph（节点=本项目服务函数，蓝图 §13.2）。"""
    saver = checkpointer if checkpointer is not None else new_checkpointer()
    builder = StateGraph(LoopState)
    builder.add_node("assemble", _node(loop.step_assemble, session))
    builder.add_node("model", _node(loop.step_model, session))
    builder.add_node("tool", _node(loop.step_tool, session))
    builder.add_edge(START, "assemble")
    builder.add_edge("assemble", "model")
    builder.add_conditional_edges(
        "model",
        loop.route_after_model,
        {"tool": "tool", "stop": END},
    )
    builder.add_edge("tool", "assemble")
    return builder.compile(checkpointer=saver)


def _node(
    step: Callable[..., dict], session: SessionContext
) -> Callable[[LoopState], dict]:
    """步骤方法包装：闭包注入 session（session 不进图状态，不可序列化纪律）。"""

    def wrapped(state: LoopState) -> dict:
        return step(dict(state), session)

    return wrapped
