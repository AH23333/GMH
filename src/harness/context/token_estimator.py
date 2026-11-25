r"""TokenEstimator（L3，架构 10.4 装配预算的计量口径；v5.1.4 R4 / v5.2 H5）。

- 阶段 0 唯一一把尺：估算字符 ≈ CJK 字符数 × 1 + 非CJK 字符数 × 0.25，
  总和向上取整（保守偏大，不追求精确）；
- `len(text)/2` 对中文低估约一半（汉字 ≈ 1 token），禁止用旧尺卡预算；
- CJK 码位范围钉死（架构 10.4）：`\p{Script=Han}` + `\p{Script=Hiragana}`
  + `\p{Script=Katakana}` + `\p{Script=Hangul}` + CJK 标点两块
  （CJK_Symbols_and_Punctuation + Halfwidth_and_Fullwidth_Forms，
  全角标点按 CJK 计）——用 `regex` 库的 Unicode script/block 属性，
  不用 `unicodedata` 名称近似；
- 系数 0.25 是保守近似不是定值：允许上调，调整即新策略版本
  （计入 ViewObject.assemble_policy_version，使 G3/G4 数字同尺可比）；
- 估算器是纯函数（架构 B4）：无状态、确定性，同输入同输出。
"""

import math

import regex

#: CJK 判定（码位范围钉死，架构 10.4；regex 库 Unicode 属性）
_CJK_RE = regex.compile(
    r"[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}"
    r"\p{Block=CJK_Symbols_and_Punctuation}\p{Block=Halfwidth_and_Fullwidth_Forms}]"
)

#: 非CJK 系数（保守近似：英文散文实测约 0.27–0.29 字符/token；上调即新策略版本）
NON_CJK_WEIGHT = 0.25


def is_cjk_char(ch: str) -> bool:
    """单字符是否按 CJK 计（码位范围钉死，证人可逐类验证）。"""
    return _CJK_RE.match(ch) is not None


class TokenEstimator:
    """装配预算估算器（主进程单例；纯函数，零状态）。"""

    def estimate_chars(self, text: str) -> int:
        """正文估算：CJK×1 + 非CJK×0.25，总和向上取整。"""
        if not text:
            return 0
        cjk = sum(1 for ch in text if _CJK_RE.match(ch))
        non_cjk = len(text) - cjk
        return math.ceil(cjk * 1 + non_cjk * NON_CJK_WEIGHT)
