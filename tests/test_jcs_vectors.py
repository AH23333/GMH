"""证人：RFC 8785 Appendix B 数字向量 + 数字边界组（架构 1.2）——JCS 库开工闸门。

不过闸不开工：rfc8785 库必须先通过本组向量，才允许任何依赖 JCS 的代码开工。
期望值来源：RFC 8785 Appendix B 与《架构设计.md》1.2（文档即金样本）。
"""

import pytest
import rfc8785

from harness.protocol.canonical import (
    GENESIS_PREV_HASH,
    jcs_bytes,
    jcs_sha256_hex,
    loads_strict,
    sha256_hex,
)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (333333333.33333329, b"333333333.3333333"),
        (1e30, b"1e+30"),
        (4.50, b"4.5"),
        (2e-3, b"0.002"),
        (1e-27, b"1e-27"),
        (15, b"15"),
        (-15, b"-15"),
        (32, b"32"),
        (-32, b"-32"),
        (33, b"33"),
        (-33, b"-33"),
        (34, b"34"),
        (-34, b"-34"),
        (35, b"35"),
        (-35, b"-35"),
        (36, b"36"),
        (-36, b"-36"),
        (9007199254740992.0, b"9007199254740992"),  # MAX_SAFE_INTEGER+1 边界（IEEE double）
        (1e21, b"1e+21"),
        (1e-7, b"1e-7"),
        (-0.0, b"-0"),
        (5e-324, b"5e-324"),
        (1.7976931348623157e308, b"1.7976931348623157e+308"),
    ],
)
def test_appendix_b_numbers(value: float, expected: bytes) -> None:
    assert jcs_bytes(value) == expected


def test_key_order_utf16_code_units() -> None:
    """键序按 UTF-16 码元：U+000D < U+20AC（RFC 8785 §3.2.3 示例）。"""
    assert jcs_bytes({"\u20ac": "Euro Sign", "\r": "Carriage Return"}) == (
        b'{"\\r":"Carriage Return","\xe2\x82\xac":"Euro Sign"}'
    )


def test_surrogate_pair_preserved() -> None:
    r"""代理对 U+1F600 原样输出（不转 \u 转义、不拆对）。"""
    assert jcs_bytes({"\U0001f600": 1}) == b'{"\xf0\x9f\x98\x80":1}'


def test_duplicate_key_rejected() -> None:
    with pytest.raises(ValueError, match="重复"):
        loads_strict('{"a": 1, "a": 2}')


def test_loads_strict_accepts_normal_json() -> None:
    assert loads_strict('{"a": 1, "b": {"c": [1, 2.5, null, true]}}') == {
        "a": 1,
        "b": {"c": [1, 2.5, None, True]},
    }


def test_genesis_prev_hash_constant() -> None:
    assert GENESIS_PREV_HASH == "0" * 64


def test_rfc8785_int_domain_guard() -> None:
    """rfc8785 的整数域护栏：|int| > 2^53-1 抛 IntegerDomainError（防静默错序列化）。

    Appendix B 的大数向量是 IEEE double，必须传 float（见上）；裸传大 int 是调用方错误。
    """
    with pytest.raises(rfc8785.IntegerDomainError):
        jcs_bytes(9007199254740992)
    assert jcs_bytes(9007199254740991) == b"9007199254740991"
    assert jcs_bytes(-9007199254740991) == b"-9007199254740991"


def test_jcs_determinism_and_hash() -> None:
    obj_a: dict = {"b": 1, "a": {"y": [1, 2.5, None, True], "x": "s"}}
    obj_b: dict = {"a": {"x": "s", "y": [1, 2.5, None, True]}, "b": 1}
    assert jcs_bytes(obj_a) == jcs_bytes(obj_b)
    digest = jcs_sha256_hex(obj_a)
    assert len(digest) == 64
    assert digest == sha256_hex(jcs_bytes(obj_a))
