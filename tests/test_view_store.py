"""FsViewStore 证人（L1）：P5 input_hash 计算 / 先落盘后引用 / 自校验 / 幂等。"""

from pathlib import Path

import pytest

from harness.protocol.canonical import jcs_bytes, sha256_hex
from harness.protocol.refs import ContentRef
from harness.protocol.view import ViewObject
from harness.substrate.view_store import FsViewStore, ViewHashMismatchError


def sample_view() -> ViewObject:
    return ViewObject(
        refs=[ContentRef(hash="a" * 64, kind="text", media_type="text/plain")],
        tools_hash="b" * 64,
        model_params={"temperature": 0.2},
        prompt_hash="c" * 64,
        assemble_policy_version="v0",
    )


class TestPut:
    def test_input_hash_is_jcs_sha256_of_view(self, tmp_path: Path) -> None:
        """P5：input_hash = sha256(JCS(完整 ViewObject))，文件名即身份。"""
        store = FsViewStore(tmp_path)
        vo = sample_view()
        input_hash = store.put(vo)
        expected = sha256_hex(jcs_bytes(vo.model_dump(mode="json")))
        assert input_hash == expected
        assert (tmp_path / "views" / f"{input_hash}.json").exists()

    def test_file_content_is_jcs_bytes(self, tmp_path: Path) -> None:
        """落盘内容 = JCS canonical bytes：sha256(文件) == 文件名 hash（自校验）。"""
        store = FsViewStore(tmp_path)
        vo = sample_view()
        input_hash = store.put(vo)
        data = (tmp_path / "views" / f"{input_hash}.json").read_bytes()
        assert data == jcs_bytes(vo.model_dump(mode="json"))
        assert sha256_hex(data) == input_hash

    def test_put_is_idempotent(self, tmp_path: Path) -> None:
        store = FsViewStore(tmp_path)
        vo = sample_view()
        assert store.put(vo) == store.put(vo)
        files = list((tmp_path / "views").iterdir())
        assert len(files) == 1

    def test_distinct_views_distinct_hashes(self, tmp_path: Path) -> None:
        store = FsViewStore(tmp_path)
        h1 = store.put(sample_view())
        other = sample_view().model_copy(update={"tools_hash": "d" * 64})
        h2 = store.put(other)
        assert h1 != h2


class TestGet:
    def test_roundtrip(self, tmp_path: Path) -> None:
        store = FsViewStore(tmp_path)
        vo = sample_view()
        input_hash = store.put(vo)
        assert store.get(input_hash) == vo

    def test_missing_view_raises(self, tmp_path: Path) -> None:
        store = FsViewStore(tmp_path)
        with pytest.raises(FileNotFoundError, match="视图不存在"):
            store.get("a" * 64)

    def test_tampered_view_detected(self, tmp_path: Path) -> None:
        store = FsViewStore(tmp_path)
        input_hash = store.put(sample_view())
        path = tmp_path / "views" / f"{input_hash}.json"
        path.write_bytes(b'{"tampered": true}')
        with pytest.raises(ViewHashMismatchError, match="文件被改动"):
            store.get(input_hash)

    @pytest.mark.parametrize(
        "bad", ["short", "A" * 64, "../" + "a" * 61, "z" * 64, ""]
    )
    def test_input_hash_format_validated(self, tmp_path: Path, bad: str) -> None:
        store = FsViewStore(tmp_path)
        with pytest.raises(ValueError, match="64 位小写 hex"):
            store.get(bad)
        with pytest.raises(ValueError, match="64 位小写 hex"):
            store.view_path(bad)
