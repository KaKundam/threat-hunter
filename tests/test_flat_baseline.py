from datetime import datetime, timezone

from src.eval.evaluate import aggregate, render_markdown, score_scenario
from src.eval.flat_baseline import FlatTracer, build_flat_trace
from src.hunt.pipeline import hunt
from src.hunt.seeds import SeedCandidate
from src.ingest.schema import FileCreate, NetworkConnect, ProcessCreate, RegistryEvent
from tests.test_chain_backtest import ATTACK, BENIGN, EVENTS
from tests.test_evaluate import assessment, result, seed
from tests.test_backtest import RULE_RENAMED

T0 = datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc)
SEED_KEY = "H|{seed}"


def ts(sec):
    return T0.replace(second=sec) if sec < 60 else T0.replace(minute=sec // 60, second=sec % 60)


def base(**kw):
    d = dict(host="H", record_id=1, ts=T0, process_guid="{seed}", process_id=10, image=r"C:\Users\a\Temp\updater.exe", user="u")
    d.update(kw)
    return d


def events():
    return [
        ProcessCreate(**base(record_id=1, command_line="updater.exe -x", sha256="AA", integrity_level="High",
                             parent_guid="{par}", parent_image=r"C:\Windows\explorer.exe", parent_command_line="explorer.exe")),
        NetworkConnect(**base(record_id=2, ts=ts(5), dst_ip="1.2.3.4", dst_port=443, protocol="tcp", initiated=True)),
        NetworkConnect(**base(record_id=3, ts=ts(6), dst_ip="1.2.3.4", dst_port=443, protocol="tcp", initiated=True)),
        RegistryEvent(**base(record_id=4, ts=ts(7), event_id=13, event_type="SetValue",
                             target_object=r"HKU\x\Run\Upd", details="updater.exe")),
        # event of another process: must not leak into the flat log
        FileCreate(**base(record_id=5, ts=ts(8), process_guid="{child}", image=r"C:\Windows\cmd.exe", target_filename=r"C:\x\a.txt")),
        # outside the 30-minute window
        NetworkConnect(**base(record_id=6, ts=T0.replace(hour=12), dst_ip="9.9.9.9", dst_port=80, protocol="tcp")),
    ]


def test_flat_trace_has_only_seed_events_and_no_graph_context():
    trace = build_flat_trace(events(), SEED_KEY, window_minutes=30)
    assert [p.key for p in trace.processes] == [SEED_KEY]
    targets = [a.target for a in trace.actions]
    assert "C:\\x\\a.txt" not in targets and "9.9.9.9" not in targets
    net = [a for a in trace.actions if a.relation == "CONNECTS_TO"]
    assert len(net) == 1 and net[0].count == 2                     # repetitions merged as in the graph variant
    text = trace.to_prompt_text()
    assert "[SEED, depth +0]" in text and "[ancestor" not in text and "[descendant" not in text
    assert "ParentImage=C:\\Windows\\explorer.exe" in text         # Parent* fields of the Event ID 1 itself
    assert "renamed_copy" not in text


def test_flat_trace_without_parent_fields_and_stub():
    no_create = [e for e in events() if not isinstance(e, ProcessCreate)]
    text = build_flat_trace(no_create, SEED_KEY).to_prompt_text()
    assert "no creation event" in text and "parent fields" not in text
    text2 = build_flat_trace(events(), SEED_KEY, parent_fields=False).to_prompt_text()
    assert "parent fields" not in text2


def test_flat_trace_unknown_seed_raises():
    try:
        build_flat_trace(events(), "H|{nope}")
    except KeyError:
        return
    raise AssertionError("an error was expected")


class Fake:
    model = "fake"

    def __init__(self):
        self.usage = {"calls": 0, "input_tokens": 0, "output_tokens": 0}
        self.prompts = []

    def structured(self, **kw):
        self.prompts.append(kw["user"])
        raise RuntimeError("stop")


def test_flat_tracer_plugs_into_hunt_pipeline():
    llm = Fake()
    s = SeedCandidate(key=SEED_KEY, name="updater.exe", score=9)
    res = hunt(FlatTracer(events()), llm, [s], with_chains=False)
    assert res[0].trace_text and "updater.exe" in res[0].trace_text      # the trace is built; only the fake LLM fails
    assert llm.prompts and "UNTRUSTED LOG DATA" in llm.prompts[0]


def test_scoring_and_report_compare_graph_with_flat():
    s = seed(ATTACK, "updater.exe", 10)
    graph = result(1, s, "malicious", ["T1036.003"], RULE_RENAMED)
    flat = result(1, s, "benign", [], None)
    scenario = {"id": "s1", "technique": "T1036.003", "attack_guids": [ATTACK]}
    score = score_scenario(scenario, [s], {s.key: {ATTACK.lower()}}, [graph], EVENTS, {}, set(), flat_results=[flat])
    assert score.flat_ran and score.flat_verdict == "benign" and score.flat_verdict_ok is False
    agg = aggregate([score])
    assert (agg["flat_judged"], agg["flat_verdict_ok"], agg["flat_graph_verdict_ok_same_set"]) == (1, 0, 1)
    text = render_markdown([score], agg, {"started": "t", "model": "m", "min_score": 4, "benign_logs": 0})
    assert "## Graph vs flat log" in text
    assert "| Correct verdict (attack seed) | 1/1 | 0/1 |" in text


def test_without_flat_no_section():
    s = seed(ATTACK, "updater.exe", 10)
    score = score_scenario({"id": "s1", "technique": "T1036.003", "attack_guids": [ATTACK]}, [s],
                           {s.key: {ATTACK.lower()}}, [result(1, s, "malicious", ["T1036.003"])], EVENTS, {}, set())
    agg = aggregate([score])
    assert agg["flat_ran"] == 0
    assert "Graph vs flat log" not in render_markdown([score], agg, {"started": "t", "model": "m", "min_score": 4})
