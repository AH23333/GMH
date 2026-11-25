"""FsContentStore 证人（L1）：CAS 双根布局 / 幂等重写 / 读取 hash 校验 /
ContentRef.hash 格式钉死（防路径穿越）。"""

from pathlib import Path

import pytest
from pydantic import ValidationError

from harness.protocol.canonical import sha256_hex
from harness.protocol.refs import ContentRef
from harness.substrate.content_store import (
    FsContentStore,
    ObjectHashMismatchError,
)


class TestPut:
    def test_text_goes_to_objects_root(self, tmp_path: Path) -> None:
        store = FsContentStore(tmp_path)
        data = "# 治理单元报告\n正文".encode()
        ref = store.put(data, "text")
        assert ref.kind == "text"
        assert ref.hash == sha256_hex(data)
        assert ref.media_type == "text/plain"  # P16：text 默认
        assert (tmp_path / "objects" / ref.hash).read_bytes() == data
        assert not (tmp_path / "cas").exists()

    def test_text_with_explicit_media_type(self, tmp_path: Path) -> None:
        store = FsContentStore(tmp_path)
        ref = store.put(b"# h1", "text", media_type="text/markdown")
        assert ref.media_type == "text/markdown"

    def test_binary_requires_media_type(self, tmp_path: Path) -> None:
        store = FsContentStore(tmp_path)
        with pytest.raises(ValidationError, match="media_type"):
            store.put(b"\x00\x01", "binary")

    def test_binary_goes_to_cas_root(self, tmp_path: Path) -> None:
        store = FsContentStore(tmp_path)
        data = bytes(range(256))
        ref = store.put(data, "binary", media_type="application/octet-stream")
        assert (tmp_path / "cas" / ref.hash).read_bytes() == data
        assert not (tmp_path / "objects").exists()

    def test_put_is_idempotent_rewrite(self, tmp_path: Path) -> None:
        """D6：幂等重写覆盖——同内容两次 put，同一文件、内容完好。"""
        store = FsContentStore(tmp_path)
        data = b"stable content"
        ref1 = store.put(data, "text")
        ref2 = store.put(data, "text")
        assert ref1 == ref2
        assert store.get(ref1) == data
        files = list((tmp_path / "objects").iterdir())
        assert len(files) == 1

    def test_no_tmp_leftover(self, tmp_path: Path) -> None:
        store = FsContentStore(tmp_path)
        store.put(b"x", "text")
        leftovers = [p for p in (tmp_path / "objects").iterdir() if p.name.startswith(".")]
        assert leftovers == []


class TestGet:
    def test_roundtrip_text_and_binary(self, tmp_path: Path) -> None:
        store = FsContentStore(tmp_path)
        text = "中文内容①".encode()
        blob = b"\x89PNG-ish\xff"
        ref_t = store.put(text, "text")
        ref_b = store.put(blob, "binary", media_type="image/png")
        assert store.get(ref_t) == text
        assert store.get(ref_b) == blob

    def test_missing_object_raises(self, tmp_path: Path) -> None:
        store = FsContentStore(tmp_path)
        ref = ContentRef(
            hash="a" * 64, kind="text"
        )
        with pytest.raises(FileNotFoundError, match="对象不存在"):
            store.get(ref)

    def test_tampered_object_detected(self, tmp_path: Path) -> None:
        """对象文件被动过 → 读取当场报错（深防：文件名即 hash 不是免检通行证）。"""
        store = FsContentStore(tmp_path)
        ref = store.put(b"original", "text")
        (tmp_path / "objects" / ref.hash).write_bytes(b"tampered!")
        with pytest.raises(ObjectHashMismatchError, match="文件被改动"):
            store.get(ref)

    def test_kind_routes_to_different_root(self, tmp_path: Path) -> None:
        """text 引用不落 cas、binary 引用不落 objects：拿错根即缺文件。"""
        store = FsContentStore(tmp_path)
        ref_t = store.put(b"text-bytes", "text")
        with pytest.raises(FileNotFoundError):
            store.get(
                ContentRef(hash=ref_t.hash, kind="binary", media_type="application/x")
            )


class TestContentRefHashFormat:
    @pytest.mark.parametrize(
        "bad",
        [
            "short",
            "A" * 64,  # 大写拒绝
            "z" * 64,  # 非 hex
            "g" * 63 + "0",
            "../" + "a" * 61,  # 路径穿越
            "a" * 63 + "/",
        ],
    )
    def test_invalid_hash_rejected(self, bad: str) -> None:
        with pytest.raises(ValidationError, match="64 位小写 hex"):
            ContentRef(hash=bad, kind="text")

    def test_valid_hash_accepted(self) -> None:
        ref = ContentRef(hash="0" * 64, kind="text")
        assert ref.hash == "0" * 64
