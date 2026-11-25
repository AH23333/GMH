"""QueryService 证人（L2 只读门面；委托 ReplayService 防漂移）。

- 全序/过滤/排除三投影与 ReplayService 直查一致（防第二套读路径漂移）；
- 金样本语料驱动（clean.jsonl 4 事件：tool_call×? / batch_started / …）；
- 只读：查询前后事件分片字节不变。
"""

from pathlib import Path

from harness.bootstrap import bootstrap, init_repo
from harness.substrate.event_store import JsonlEventStore
from harness.versioning.query_service import QueryService

CORPUS = Path(__file__).resolve().parent / "golden" / "torn_tail_corpus"


def make_repo_with_corpus(tmp_path: Path) -> Path:
    repo = init_repo(tmp_path / "repo")
    shard = repo / "events" / "main.jsonl"
    shard.parent.mkdir(parents=True, exist_ok=True)
    shard.write_bytes((CORPUS / "clean.jsonl").read_bytes())
    return repo


class TestQueryService:
    def test_ordered_events_matches_replay(self, tmp_path: Path) -> None:
        """全序投影 = ReplayService 直查结果（门面不漂移）。"""
        repo = make_repo_with_corpus(tmp_path)
        app = bootstrap(repo)
        query = QueryService(app.replay)
        assert query.ordered_events() == app.replay.replay().events
        assert len(query.ordered_events()) == 4

    def test_events_of_type_filter(self, tmp_path: Path) -> None:
        repo = make_repo_with_corpus(tmp_path)
        app = bootstrap(repo)
        query = QueryService(app.replay)
        tool_calls = query.events_of_type("tool_call")
        assert tool_calls
        assert all(e.event_type == "tool_call" for e in tool_calls)
        assert query.events_of_type("no-such-type") == ()

    def test_events_excluding_types(self, tmp_path: Path) -> None:
        repo = make_repo_with_corpus(tmp_path)
        app = bootstrap(repo)
        query = QueryService(app.replay)
        all_events = query.ordered_events()
        types = tuple(sorted({e.event_type for e in all_events}))
        one_type = types[0]
        rest = query.events_excluding_types((one_type,))
        assert all(e.event_type != one_type for e in rest)
        assert len(rest) == len(all_events) - len(query.events_of_type(one_type))

    def test_readonly_no_shard_mutation(self, tmp_path: Path) -> None:
        """只读契约：查询前后分片字节不变。"""
        repo = make_repo_with_corpus(tmp_path)
        app = bootstrap(repo)
        shard = repo / "events" / "main.jsonl"
        before = shard.read_bytes()
        query = QueryService(app.replay)
        query.ordered_events()
        query.events_of_type("tool_call")
        query.events_excluding_types(("tool_call",))
        assert shard.read_bytes() == before

    def test_empty_repo_empty_projection(self, tmp_path: Path) -> None:
        repo = init_repo(tmp_path / "repo")
        app = bootstrap(repo)
        query = QueryService(app.replay)
        assert query.ordered_events() == ()
        assert JsonlEventStore(repo).writer_ids() == ()
