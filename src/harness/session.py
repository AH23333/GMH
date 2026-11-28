"""SessionContext：一次会话的运行身份（顶层值对象，蓝图 §3）。

- 顶层模块（零依赖）：L2/L4/L5 都要引用它，放进任何子包都会造出反向依赖边；
  蓝图 §2 图的 L2→L4 是运行时注入调用边，非 import 边（与 §1 的 L4→L3
  降级"逻辑引用，非 import"同模式），SessionContext 落顶层即为此服务；
- 字段（蓝图 §3 行）：writer_id / unit_id / batch_id / slider 档；
  session_id 供审计轨迹定位（pep_denied 载荷记"谁在哪个会话被拒"）。
"""

from dataclasses import dataclass

#: 治理滑轨档位封闭词表（构想 6.5 三档：全自动/守门员/全手动；评审 §3 3011 行
#: "批准=用户/滑轨"）。档位注入 PDP 的行为语义=P24 拍板位（H-H3 阶段 0 只收
#: 受控档位：自由字符串 → 封闭词表 fail-closed 校验，不臆造行为差异）。
SLIDER_LEVELS: tuple[str, ...] = ("auto", "gatekeeper", "manual")


def validate_slider(value: str | None) -> str | None:
    """档位校验（DM-01 阶段 0 消费）：None=未设置；非空必须 ∈ 封闭词表。"""
    if value is None:
        return None
    if value not in SLIDER_LEVELS:
        msg = f"滑轨档位 {value!r} 不在封闭词表 {SLIDER_LEVELS}（fail-closed）"
        raise ValueError(msg)
    return value


@dataclass(frozen=True)
class SessionContext:
    """会话上下文：PEP writer 绑定基准（架构 v5.1.3 H3）+ 生命周期标识。"""

    session_id: str
    writer_id: str
    unit_id: str | None = None
    batch_id: str | None = None
    slider: str | None = None

    def __post_init__(self) -> None:
        validate_slider(self.slider)
