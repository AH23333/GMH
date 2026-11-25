"""TokenEstimator 证人（架构 10.4 / B4 翻案金样本；v5.2 H5）。

- B4 金样本：**仅限纯中文样本**断言新尺 ≥ 旧尺（len/2）× 1.8——
  1.8 来自 1/0.5 系数比；混排语料比例滑向 1，拿混排跑同断言属误用（H5）；
- 估算器是纯函数（架构 B4）：复刻公式无妨，但码位分类必须逐类验证
  （Han / Hiragana / Katakana / Hangul / CJK 标点两块 / 全角）；
- 估算器无状态：同输入同输出。
"""

from harness.context.token_estimator import NON_CJK_WEIGHT, TokenEstimator, is_cjk_char

#: 纯中文金样本（全角标点属 CJK 计数，见 is_cjk_char 证人）
PURE_CJK_SAMPLE = "今天天气很好，我们去公园散步。这里的风景确实不错，值得再来。"

est = TokenEstimator()


class TestH5Purity:
    def test_pure_cjk_new_scale_ge_old_scale_x1_8(self) -> None:
        """B4 翻案金样本：纯中文新尺 ≥ 旧尺 × 1.8（H5：仅限纯中文）。"""
        new_scale = est.estimate_chars(PURE_CJK_SAMPLE)
        old_scale = len(PURE_CJK_SAMPLE) / 2
        assert new_scale >= old_scale * 1.8

    def test_mixed_sample_assertion_not_misused(self) -> None:
        """混排语料比例滑向 1（H5 误用看护）：1.8 断言对混排必然失败——证它。"""
        mixed = "中文内容 with English words mixed in 一起。"
        new_scale = est.estimate_chars(mixed)
        old_scale = len(mixed) / 2
        assert new_scale < old_scale * 1.8  # 混排比率 < 1.8：跑 1.8 断言属误用


class TestCodepointClasses:
    def test_han_full_weight(self) -> None:
        assert est.estimate_chars("中文") == 2

    def test_kana_full_weight(self) -> None:
        assert est.estimate_chars("あいう") == 3  # Hiragana
        assert est.estimate_chars("アイウ") == 3  # Katakana

    def test_hangul_full_weight(self) -> None:
        assert est.estimate_chars("한글") == 2

    def test_cjk_punctuation_full_weight(self) -> None:
        """CJK 标点两块钉死（架构 10.4）：U+3000 段与全角段都按 CJK 计。"""
        assert est.estimate_chars("、。〝〞") == 4  # CJK_Symbols_and_Punctuation
        assert est.estimate_chars("，！？") == 3  # Halfwidth_and_Fullwidth_Forms
        assert is_cjk_char("，")
        assert is_cjk_char("、")

    def test_non_cjk_quarter_weight(self) -> None:
        assert est.estimate_chars("abcdefgh") == 2  # 8 × 0.25
        assert est.estimate_chars("abcd") == 1  # ceil(1.0)
        assert est.estimate_chars("abc") == 1  # ceil(0.75) 保守向上取整
        assert not is_cjk_char("A")
        assert not is_cjk_char(" ")
        assert not is_cjk_char("1")

    def test_mixed_weight_sum(self) -> None:
        """混合：2 CJK + 4 ASCII = 2 + 1.0 = 3（总和取整，非逐字符取整）。"""
        assert est.estimate_chars("中文abcd") == 3

    def test_empty_and_single(self) -> None:
        assert est.estimate_chars("") == 0
        assert est.estimate_chars("中") == 1
        assert est.estimate_chars("a") == 1  # ceil(0.25) 保守

    def test_weight_constant_registered(self) -> None:
        """0.25 系数钉死（调整即新策略版本，架构 10.4）。"""
        assert NON_CJK_WEIGHT == 0.25


class TestPurity:
    def test_deterministic(self) -> None:
        assert est.estimate_chars(PURE_CJK_SAMPLE) == est.estimate_chars(PURE_CJK_SAMPLE)

    def test_stateless(self) -> None:
        a = TokenEstimator()
        b = TokenEstimator()
        assert a.estimate_chars(PURE_CJK_SAMPLE) == b.estimate_chars(PURE_CJK_SAMPLE)
