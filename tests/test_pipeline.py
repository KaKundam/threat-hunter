import json
import os
import tempfile
from collections import Counter
from types import SimpleNamespace

import pytest

from src.agent.assess import Assessment
from src.agent.sigma_gen import RuleResult, SigmaResult
from src.graph.ingest import ensure_jsonl, ingest_log
from src.hunt.auto import missing_env, result_to_dict, summary_line
from src.hunt.pipeline import HuntResult, hunt, make_stem
from src.hunt.report import render_report
from src.hunt.seeds import SeedCandidate
from tests.test_chain_gen import good_chain
from tests.test_sigma_gen import TRACE, renamed_spec

BENIGN_TRACE = r"""=== UNTRUSTED LOG DATA (begin) ===
## PROCESS TREE
P1 [SEED, depth +0] parent=- name=onedrive.exe pid=7 user=H\REM integrity=Medium start=2026-11-23 09:00:00.000
    image: C:\Users\REM\AppData\Local\Microsoft\OneDrive\OneDrive.exe
=== UNTRUSTED LOG DATA (end) ==="""


def answer(verdict):
    return {"verdict": verdict, "confidence": "high", "summary": f"verdict {verdict}",
            "attack_chain": ["P5 runs P6"], "benign_explanations": ["administrator"],
            "techniques": ([{"id": "T1036.003", "name": "Rename System Utilities", "evidence": "same hash"}]
                           if verdict == "malicious" else []),
            "iocs": ([{"type": "ip", "value": "192.168.150.1", "process": "P6"}]
                     if verdict == "malicious" else [])}


class FakeLLM:
    model = "fake-model"

    def __init__(self):
        self.usage = {"calls": 0, "input_tokens": 0, "output_tokens": 0}
        self.tools = []

    def structured(self, **kw):
        self.tools.append(kw["tool_name"])
        self.usage["calls"] += 1
        self.usage["input_tokens"] += 100
        self.usage["output_tokens"] += 10
        if kw["tool_name"] == "report_assessment":
            return answer("malicious" if "updater.exe" in kw["user"] else "benign")
        if kw["tool_name"] == "write_correlation_rules":
            return {"chains": [good_chain()]}
        return {"rules": [renamed_spec()]}


class FakeTracer:
    def __init__(self, texts):
        self.texts = texts

    def trace(self, key, up, down, window_minutes):
        if key not in self.texts:
            raise RuntimeError("not in the graph")
        return SimpleNamespace(to_prompt_text=lambda: self.texts[key])


def seeds():
    return [SeedCandidate(key="k1", name="updater.exe", score=10, reasons=["[renamed_copy] x"], kinds={"renamed_copy"}),
            SeedCandidate(key="k2", name="onedrive.exe", score=4, reasons=["[persistence_other] y"])]


def test_hunt_assesses_every_seed_and_generates_rules_only_for_malicious():
    llm = FakeLLM()
    with tempfile.TemporaryDirectory() as out:
        results = hunt(FakeTracer({"k1": TRACE, "k2": BENIGN_TRACE}), llm, seeds(), out_dir=out)
        files = sorted(os.listdir(out))
        saved = json.load(open(os.path.join(out, "s01_updater.exe.assessment.json"), encoding="utf-8"))

    assert [r.assessment.verdict for r in results] == ["malicious", "benign"]
    assert len(results[0].sigma.rules) == 1 and results[1].sigma is None
    assert len(results[0].chains.rules) == 1 and results[1].chains is None
    assert llm.tools == ["report_assessment", "write_sigma_rules", "write_correlation_rules",
                         "report_assessment"]
    assert (results[0].tokens_in, results[1].tokens_in) == (300, 100)
    assert files == ["s01_updater.exe.assessment.json", "s01_updater.exe.chain.yml",
                     "s01_updater.exe.sigma.yml",
                     "s01_updater.exe.trace.txt", "s02_onedrive.exe.assessment.json",
                     "s02_onedrive.exe.trace.txt"]
    assert saved["seed_key"] == "k1" and saved["verdict"] == "malicious"


def test_one_failing_seed_does_not_stop_the_run_and_sigma_can_be_disabled():
    llm = FakeLLM()
    results = hunt(FakeTracer({"k2": BENIGN_TRACE}), llm, seeds(), with_sigma=False)
    assert results[0].error.startswith("RuntimeError") and results[0].assessment is None
    assert results[1].assessment.verdict == "benign"

    results = hunt(FakeTracer({"k1": TRACE}), FakeLLM(), seeds()[:1], with_sigma=False, with_chains=False)
    assert results[0].assessment.verdict == "malicious" and results[0].sigma is None and results[0].chains is None

    results = hunt(FakeTracer({"k1": TRACE}), FakeLLM(), seeds()[:1], with_sigma=False)
    assert results[0].sigma is None and len(results[0].chains.rules) == 1


def test_stem_is_filesystem_safe_and_matches_refine_convention():
    assert make_stem(3, "weird name?.exe") == "s03_weird_name_.exe"
    assert make_stem(1, None) == "s01_unknown"


def test_report_orders_by_severity_and_sanitises_untrusted_text():
    llm = FakeLLM()
    results = hunt(FakeTracer({"k1": TRACE, "k2": BENIGN_TRACE}), llm, seeds())
    results[0].seed.name = "evil|name`.exe"
    results.append(HuntResult(rank=3, seed=SeedCandidate(key="k3", name="broken.exe", score=5),
                              stem="s03_broken.exe", error="RuntimeError: boom"))
    text = render_report(results, {"log": "x.jsonl", "model": "fake", "events": 10, "tokens_in": 300, "tokens_out": 30})

    assert text.index("## #1") < text.index("## #2") < text.index("## #3")      # malicious before benign, errors last
    assert "evil\\|name'.exe" in text                                              # | and ` are neutralised
    assert "```yaml" in text and "selection and not filter" in text
    assert "| 1 | evil\\|name'.exe | 10 | MALICIOUS (high) | T1036.003 | 1 | 1 |" in text
    assert "Correlation rule 1" in text and "correlation:" in text
    assert "Error while processing this seed" in text and "## Limitations" in text


def test_result_to_dict_is_json_serialisable_and_summary_line_reads_well():
    results = hunt(FakeTracer({"k1": TRACE}), FakeLLM(), seeds()[:1])
    json.dumps(result_to_dict(results[0]), ensure_ascii=False)
    line = summary_line(results[0])
    assert "MALICIOUS (high)" in line and "T1036.003" in line
    assert "1 single-event rule(s), 1 correlation rule(s)" in line


def test_missing_env_reports_blank_and_absent_variables():
    assert missing_env(["A", "B", "C"], {"A": "x", "B": "  "}) == ["B", "C"]


# ---------------------------------------------------------------- one-step ingestion

class FakeLoader:
    def __init__(self):
        self.calls = []

    def init_schema(self):
        self.calls.append("init")

    def wipe(self):
        self.calls.append("wipe")

    def load(self, events, batch_size):
        self.calls.append("load")
        list(events)
        return Counter({"process": 3, "registry": 2})


def fake_parse(path, drop_noise):
    stats = SimpleNamespace(read=10, parsed=Counter({1: 3, 13: 3}), dropped_noise=Counter({13: 1}), error_count=0)
    return [1, 2, 3], stats


def test_ingest_jsonl_and_wipe_order():
    loader = FakeLoader()
    result = ingest_log("x.jsonl", loader, parse=fake_parse)
    assert loader.calls == ["init", "load"] and not result.converted
    assert (result.read, result.parsed, result.loaded, result.dropped_noise) == (10, 6, 5, 1)

    loader = FakeLoader()
    ingest_log("x.jsonl", loader, wipe=True, parse=fake_parse)
    assert loader.calls == ["init", "wipe", "load"]


def test_evtx_is_converted_once_and_unknown_extensions_rejected():
    with tempfile.TemporaryDirectory() as d:
        evtx = os.path.join(d, "log.evtx")
        open(evtx, "wb").close()
        calls = []

        def convert(src, dst):
            calls.append((src, dst))
            open(dst, "w").close()

        path, converted = ensure_jsonl(evtx, convert)
        assert converted and path.endswith("log.jsonl") and len(calls) == 1

        later = os.path.getmtime(evtx) + 10
        os.utime(path, (later, later))
        path2, converted2 = ensure_jsonl(evtx, convert)
        assert not converted2 and path2 == path and len(calls) == 1      # a newer jsonl already exists
    with pytest.raises(ValueError):
        ensure_jsonl("log.txt")


class BadSigmaLLM(FakeLLM):
    """Always returns a rule relying only on a legitimate system binary: rejected by lint every time."""

    def structured(self, **kw):
        if kw["tool_name"] == "write_sigma_rules":
            self.tools.append(kw["tool_name"])
            self.usage["calls"] += 1
            bad = renamed_spec(selection=[{"field": "Image", "op": "endswith", "values": ["\\powershell.exe"]}],
                               filter=[])
            return {"rules": [bad]}
        return super().structured(**kw)


def test_failed_rule_generation_is_visible_in_summary_and_report():
    results = hunt(FakeTracer({"k1": TRACE}), BadSigmaLLM(), seeds()[:1], with_chains=False)
    sigma = results[0].sigma
    assert sigma.rules == [] and sigma.errors                      # rejection reasons are kept
    line = summary_line(results[0])
    assert "NO rule generated" in line and "0 single-event" not in line
    text = render_report(results, {"log": "x", "model": "m"})
    assert "Why rules were rejected during generation" in text
    assert "legitimate system binary" in text


class ChainBoomLLM(FakeLLM):
    def structured(self, **kw):
        if kw["tool_name"] == "write_correlation_rules":
            raise RuntimeError("Gemini quota exhausted")
        return super().structured(**kw)


def test_chain_failure_keeps_assessment_and_single_rules():
    results = hunt(FakeTracer({"k1": TRACE}), ChainBoomLLM(), seeds()[:1])
    result = results[0]
    assert result.error is None and result.assessment.verdict == "malicious"
    assert len(result.sigma.rules) == 1
    assert result.chains.rules == [] and "quota exhausted" in result.chains.skipped_reason
    assert "NO rule" not in summary_line(result)                    # single-event rules still exist
    assert "No correlation rule generated" in render_report(results, {"log": "x", "model": "m"})
