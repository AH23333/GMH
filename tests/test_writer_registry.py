"""WriterRegistry 证人（L1）：1:1 不可变 / 分片路径约定 / writer_id 形态校验。"""

import pytest

from harness.substrate.writer_registry import (
    WriterRegistry,
    WriterSpec,
    shard_relpath,
    validate_writer_id,
)


def spec(writer_id: str = "main", domain: str = "harness") -> WriterSpec:
    return WriterSpec(
        writer_id=writer_id,
        shard_path=shard_relpath(writer_id),
        permission_domain=domain,
    )


class TestRegister:
    def test_register_get_roundtrip(self) -> None:
        reg = WriterRegistry()
        s = spec("main", "harness")
        reg.register(s)
        assert reg.get("main") == s
        assert reg.has("main")
        assert reg.has("worker-a") is False
        assert reg.writer_ids() == ("main",)

    def test_idempotent_same_spec(self) -> None:
        reg = WriterRegistry()
        reg.register(spec("main"))
        reg.register(spec("main"))  # 幂等
        assert reg.writer_ids() == ("main",)

    def test_immutable_on_change(self) -> None:
        reg = WriterRegistry()
        reg.register(spec("main", "harness"))
        with pytest.raises(ValueError, match="不可变"):
            reg.register(spec("main", "other-domain"))

    def test_unknown_writer_raises_keyerror(self) -> None:
        reg = WriterRegistry()
        with pytest.raises(KeyError, match="未注册的 writer"):
            reg.get("ghost")


class TestShardConvention:
    def test_shard_path_must_match_convention(self) -> None:
        reg = WriterRegistry()
        bad = WriterSpec(
            writer_id="main",
            shard_path="events/others.jsonl",
            permission_domain="harness",
        )
        with pytest.raises(ValueError, match="约定"):
            reg.register(bad)

    def test_shard_relpath_shape(self) -> None:
        assert shard_relpath("main") == "events/main.jsonl"
        assert shard_relpath("worker-a") == "events/worker-a.jsonl"

    def test_empty_permission_domain_rejected(self) -> None:
        reg = WriterRegistry()
        with pytest.raises(ValueError, match="permission_domain"):
            reg.register(WriterSpec("main", "events/main.jsonl", ""))


class TestWriterIdValidation:
    @pytest.mark.parametrize(
        "bad",
        [
            "",
            "../evil",
            "a/b",
            "a\\b",
            ".hidden",
            "-dash",
            "has space",
            "中文写入者",
            "a" * 129,
        ],
    )
    def test_invalid_writer_ids(self, bad: str) -> None:
        with pytest.raises(ValueError, match="非法 writer_id"):
            validate_writer_id(bad)

    @pytest.mark.parametrize(
        "good",
        ["main", "worker-a", "worker_1", "intermediary.node", "w" * 128],
    )
    def test_valid_writer_ids(self, good: str) -> None:
        validate_writer_id(good)  # 不抛即过

    def test_register_rejects_invalid_writer_id(self) -> None:
        reg = WriterRegistry()
        with pytest.raises(ValueError, match="非法 writer_id"):
            reg.register(WriterSpec("../evil", "events/x.jsonl", "harness"))
