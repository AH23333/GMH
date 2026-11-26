"""RegexRedactor 证人（L1）：结构保持替换 / 只记规则 ID+位置 / 白名单 /
规则表校验 / 同起点长匹配优先。"""

import json
from pathlib import Path

import pytest

from harness.substrate.redactor import RegexRedactor


def write_rules(tmp_path: Path, rules: list[dict]) -> Path:
    path = tmp_path / "secrets.json"
    path.write_text(json.dumps({"rules": rules}, ensure_ascii=False), encoding="utf-8")
    return path


class TestStructurePreservingReplace:
    def test_basic_replacement_form(self, tmp_path: Path) -> None:
        """替换形 `REDACTED<rule_id-posN>`（N=原文起始偏移），不记原文。"""
        rules = write_rules(
            tmp_path, [{"rule_id": "api-key", "pattern": r"sk-[0-9a-f]{8}"}]
        )
        redactor = RegexRedactor(rules)
        result = redactor.redact("key=sk-abcdef01 end")
        assert result.text == "key=REDACTED<api-key-pos4> end"
        assert len(result.findings) == 1
        assert result.findings[0].rule_id == "api-key"
        assert result.findings[0].position == 4

    def test_line_and_json_structure_preserved(self, tmp_path: Path) -> None:
        """结构保持：行数、JSON 合法性不破——只换命中片段。"""
        rules = write_rules(
            tmp_path, [{"rule_id": "api-key", "pattern": r"sk-[0-9a-f]{8}"}]
        )
        redactor = RegexRedactor(rules)
        payload = json.dumps(
            {"key": "sk-abcdef01", "note": "第二行\nsk-11223344"}, ensure_ascii=False
        )
        result = redactor.redact(payload)
        assert result.text.count("\n") == payload.count("\n")  # 行结构不变
        parsed = json.loads(result.text)  # JSON 仍合法
        assert "sk-abcdef01" not in parsed["key"]
        assert "sk-11223344" not in parsed["note"]
        assert len(result.findings) == 2

    def test_multiple_hits_positions_ascending(self, tmp_path: Path) -> None:
        rules = write_rules(
            tmp_path, [{"rule_id": "api-key", "pattern": r"sk-[0-9a-f]{4}"}]
        )
        redactor = RegexRedactor(rules)
        result = redactor.redact("a sk-1111 b sk-2222 c sk-3333")
        positions = [f.position for f in result.findings]
        assert positions == sorted(positions)
        assert len(result.findings) == 3
        assert "sk-1111" not in result.text
        assert "sk-2222" not in result.text
        assert "sk-3333" not in result.text

    def test_clean_text_untouched(self, tmp_path: Path) -> None:
        rules = write_rules(tmp_path, [{"rule_id": "api-key", "pattern": r"sk-[0-9]"}])
        redactor = RegexRedactor(rules)
        result = redactor.redact("干净文本，无密钥。")
        assert result.text == "干净文本，无密钥。"
        assert result.findings == ()


class TestWhitelist:
    def test_whitelisted_path_skips_rule(self, tmp_path: Path) -> None:
        """P11：白名单按 rule_id × path 评估（fnmatch 通配）。"""
        rules = write_rules(
            tmp_path,
            [
                {
                    "rule_id": "api-key",
                    "pattern": r"sk-[0-9a-f]{8}",
                    "whitelist": ["docs/examples/*"],
                }
            ],
        )
        redactor = RegexRedactor(rules)
        kept = redactor.redact("sk-abcdef01", source_path="docs/examples/README.md")
        assert kept.text == "sk-abcdef01"
        assert kept.findings == ()
        hit = redactor.redact("sk-abcdef01", source_path="src/main.py")
        assert "sk-abcdef01" not in hit.text

    def test_windows_path_separator_normalized(self, tmp_path: Path) -> None:
        rules = write_rules(
            tmp_path,
            [
                {
                    "rule_id": "api-key",
                    "pattern": r"sk-[0-9a-f]{8}",
                    "whitelist": ["docs/*"],
                }
            ],
        )
        redactor = RegexRedactor(rules)
        result = redactor.redact("sk-abcdef01", source_path="docs\\example.md")
        assert result.text == "sk-abcdef01"

    def test_no_source_path_means_no_whitelist(self, tmp_path: Path) -> None:
        rules = write_rules(
            tmp_path,
            [{"rule_id": "api-key", "pattern": r"sk-[0-9a-f]{8}", "whitelist": ["*"]}],
        )
        redactor = RegexRedactor(rules)
        result = redactor.redact("sk-abcdef01")  # 无来源路径：白名单不生效
        assert "sk-abcdef01" not in result.text

    def test_whitelist_match_is_case_sensitive(self, tmp_path: Path) -> None:
        """LF-10：白名单匹配大小写敏感（fnmatchcase）——

        Windows 下 fnmatch 会折叠大小写（跨平台漂移，踩坑 012），
        events/MAIN.jsonl 白名单不得放行 events/main.jsonl。
        """
        rules = write_rules(
            tmp_path,
            [
                {
                    "rule_id": "api-key",
                    "pattern": r"sk-[0-9a-f]{8}",
                    "whitelist": ["events/MAIN.jsonl"],
                }
            ],
        )
        redactor = RegexRedactor(rules)
        hit = redactor.redact("sk-abcdef01", source_path="events/main.jsonl")
        assert "sk-abcdef01" not in hit.text  # 大小写不同：不豁免，照常脱敏
        kept = redactor.redact("sk-abcdef01", source_path="events/MAIN.jsonl")
        assert kept.text == "sk-abcdef01"


class TestOverlapResolution:
    def test_same_start_longer_match_wins(self, tmp_path: Path) -> None:
        """同起点：长匹配优先——短规则不得把长密钥截成半截留在正文。"""
        rules = write_rules(
            tmp_path,
            [
                {"rule_id": "short", "pattern": r"sk-[0-9a-f]{4}"},
                {"rule_id": "long", "pattern": r"sk-[0-9a-f]{8}"},
            ],
        )
        redactor = RegexRedactor(rules)
        result = redactor.redact("token sk-abcdef01 here")
        assert "abcdef01" not in result.text  # 长匹配吃掉整段
        assert result.findings[0].rule_id == "long"

    def test_overlapping_spans_deterministic(self, tmp_path: Path) -> None:
        rules = write_rules(
            tmp_path,
            [
                {"rule_id": "rule-a", "pattern": r"sk-[0-9a-f]{4}"},
                {"rule_id": "rule-b", "pattern": r"f01-tail"},
            ],
        )
        redactor = RegexRedactor(rules)
        first = redactor.redact("x sk-abcdef01-tail y")
        second = redactor.redact("x sk-abcdef01-tail y")
        assert first == second  # 确定性：两次结果一致


class TestRulesValidation:
    def test_rules_array_required(self, tmp_path: Path) -> None:
        path = tmp_path / "secrets.json"
        path.write_text("{}", encoding="utf-8")
        with pytest.raises(ValueError, match="rules 数组"):
            RegexRedactor(path)

    def test_bad_rule_id_rejected(self, tmp_path: Path) -> None:
        rules = write_rules(tmp_path, [{"rule_id": "../evil", "pattern": "x"}])
        with pytest.raises(ValueError, match="非法 rule_id"):
            RegexRedactor(rules)

    def test_duplicate_rule_id_rejected(self, tmp_path: Path) -> None:
        rules = write_rules(
            tmp_path,
            [
                {"rule_id": "dup", "pattern": "x"},
                {"rule_id": "dup", "pattern": "y"},
            ],
        )
        with pytest.raises(ValueError, match="重复的 rule_id"):
            RegexRedactor(rules)

    def test_invalid_regex_rejected(self, tmp_path: Path) -> None:
        rules = write_rules(tmp_path, [{"rule_id": "bad", "pattern": "sk-["}])
        with pytest.raises(ValueError, match="正则非法"):
            RegexRedactor(rules)

    def test_missing_pattern_rejected(self, tmp_path: Path) -> None:
        rules = write_rules(tmp_path, [{"rule_id": "no-pattern"}])
        with pytest.raises(ValueError, match="缺 pattern"):
            RegexRedactor(rules)
