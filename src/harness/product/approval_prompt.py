"""ApprovalPrompt：approval_required 终端交互（L7 产品面·批次 F4）。

- 阶段 0 形态：行内 y/N 确认（input_fn 可注入——测试与未来 UI 宿主同构）；
- fail-closed：未识别输入/空输入一律视为否决（默认不放行）；
- 纯交互：不落账——批准/否决落账走调用方（approve/deny 命令，3003/3013）。
"""

from collections.abc import Callable


class ApprovalPrompt:
    """approval_required 交互确认（呈现给人工，决定权在人）。"""

    def __init__(self, input_fn: Callable[[str], str] | None = None) -> None:
        self._input_fn = input_fn if input_fn is not None else input

    def confirm(self, required_uuid: str, description: str = "") -> bool:
        """单笔确认：y/yes=批准；其余（含空输入/中断语义）=否决——fail-closed。"""
        suffix = f"（{description}）" if description else ""
        answer = self._input_fn(f"批准 {required_uuid}{suffix} [y/N]: ")
        return answer.strip().lower() in ("y", "yes")
