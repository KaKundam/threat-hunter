import copy
import importlib.util
import sys

import yaml

from src.agent.chain_gen import (CHAIN_SCHEMA, MAX_CHAINS, build_chain_rule, format_chain_report,
                                 generate_chains, lint_chain)
from src.agent.assess import _norm
from tests.test_sigma_gen import HASH, TRACE, assessment

HAS_PYSIGMA = importlib.util.find_spec("sigma") is not None


def good_chain(**overrides):
    chain = {
        "title": "Renamed system binary from Temp connects out",
        "description": "A copy of powershell.exe runs from Temp and then makes a network connection.",
        "level": "high",
        "timespan_minutes": 10,
        "steps": [
            {"label": "renamed binary starts from Temp", "who": "anchor",
             "logsource_category": "process_creation",
             "selection": [{"field": "Hashes", "op": "contains", "values": ["SHA256=" + HASH.upper()]},
                           {"field": "Image", "op": "contains", "values": ["\\Temp\\"]}],
             "filter": [{"field": "Image", "op": "endswith", "values": ["\\powershell.exe"]}]},
            {"label": "same process connects out", "who": "anchor",
             "logsource_category": "network_connection",
             "selection": [{"field": "Image", "op": "contains", "values": ["\\Temp\\"]}]},
        ],
        "false_positives": ["Portable tool run from Temp"],
        "attack_ids": ["T1036.003", "T9999"],
        "rationale": "P6 runs from Temp (F2) and is a renamed copy (F1).",
    }
    chain.update(overrides)
    return chain


class FakeLLM:
    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = 0
        self.prompts = []

    def structured(self, system, user, tool_name, tool_description, schema):
        self.prompts.append(user)
        self.calls += 1
        return self.answers.pop(0)


def lint(chain):
    return lint_chain(chain, _norm(TRACE))


def test_good_chain_has_no_errors():
    errors, _ = lint(good_chain())
    assert errors == []


def test_rejects_wrong_number_of_steps_and_bad_timespan():
    one = good_chain()
    one["steps"] = one["steps"][:1]
    assert any("2 to 4 steps" in e for e in lint(one)[0])
    assert any("timespan_minutes" in e for e in lint(good_chain(timespan_minutes=0))[0])
    assert any("timespan_minutes" in e for e in lint(good_chain(timespan_minutes=5000))[0])
    assert any("timespan_minutes" in e for e in lint(good_chain(timespan_minutes=True))[0])


def test_rejects_anchor_child_on_non_process_creation():
    chain = good_chain()
    chain["steps"][1]["who"] = "anchor_child"
    assert any("anchor_child" in e for e in lint(chain)[0])


def test_rejects_chain_made_only_of_legit_binaries():
    chain = good_chain()
    chain["steps"] = [
        {"label": "a", "who": "anchor", "logsource_category": "process_creation",
         "selection": [{"field": "Image", "op": "endswith", "values": ["\\reg.exe"]}]},
        {"label": "b", "who": "anchor", "logsource_category": "registry_set",
         "selection": [{"field": "Image", "op": "endswith", "values": ["\\reg.exe"]}]},
    ]
    errors, _ = lint(chain)
    assert any("no distinguishing feature" in e for e in errors)


def test_a_single_legit_step_is_fine_when_another_step_discriminates():
    chain = good_chain()
    chain["steps"][1]["selection"] = [{"field": "Image", "op": "endswith", "values": ["\\powershell.exe"]}]
    assert lint(chain)[0] == []        # step 1 still carries a distinguishing feature (hash + Temp)


def test_rejects_duplicate_steps_and_bad_field():
    chain = good_chain()
    chain["steps"][1] = copy.deepcopy(chain["steps"][0])
    assert any("identical" in e for e in lint(chain)[0])
    chain = good_chain()
    chain["steps"][1]["selection"][0]["field"] = "TargetObject"
    assert any("step 2" in e and "TargetObject" in e for e in lint(chain)[0])


def test_build_produces_base_rules_and_a_correlation_rule():
    result = build_chain_rule(good_chain(), assessment(), _norm(TRACE))
    assert result.errors == []
    docs = list(yaml.safe_load_all(result.yaml))
    assert len(docs) == 3
    base, corr = docs[:2], docs[2]
    assert all(d["level"] == "informational" and d["name"] for d in base)
    assert corr["correlation"]["type"] == "temporal_ordered"
    assert corr["correlation"]["rules"] == [d["name"] for d in base]
    assert corr["correlation"]["group-by"] == ["ProcessGuid"]
    assert corr["correlation"]["timespan"] == "10m"
    assert corr["tags"] == ["attack.t1036.003"]                      # T9999 dropped
    assert any("T9999" in w for w in result.warnings)
    if HAS_PYSIGMA:
        assert result.validated


def test_anchor_child_uses_alias_for_group_by():
    chain = good_chain()
    chain["steps"] = [
        {"label": "dropper writes Run key", "who": "anchor", "logsource_category": "registry_set",
         "selection": [{"field": "TargetObject", "op": "contains", "values": ["\\CurrentVersion\\Run\\"]},
                       {"field": "Image", "op": "contains", "values": ["\\Temp\\"]}]},
        {"label": "dropper spawns powershell", "who": "anchor_child", "logsource_category": "process_creation",
         "selection": [{"field": "Image", "op": "endswith", "values": ["\\powershell.exe"]}]},
    ]
    result = build_chain_rule(chain, assessment(), _norm(TRACE))
    assert result.errors == [], result.errors
    corr = list(yaml.safe_load_all(result.yaml))[-1]["correlation"]
    assert corr["group-by"] == ["anchor"]
    mapping = corr["aliases"]["anchor"]
    assert list(mapping.values()) == ["ProcessGuid", "ParentProcessGuid"]
    if HAS_PYSIGMA:
        assert result.validated


def test_suspicious_verdict_caps_level_at_medium():
    result = build_chain_rule(good_chain(), assessment("suspicious"), _norm(TRACE))
    assert list(yaml.safe_load_all(result.yaml))[-1]["level"] == "medium"


def test_generate_skips_llm_for_benign_verdict():
    llm = FakeLLM()
    result = generate_chains(assessment("benign"), TRACE, llm)
    assert llm.calls == 0 and result.rules == [] and "benign" in result.skipped_reason


def test_generate_retries_with_feedback_and_keeps_good_chain():
    bad = good_chain(timespan_minutes=0)
    llm = FakeLLM({"chains": [bad]}, {"chains": [good_chain()]})
    result = generate_chains(assessment(), TRACE, llm)
    assert llm.calls == 2 and len(result.rules) == 1 and not result.errors
    assert "rejected" in llm.prompts[1] and "timespan_minutes" in llm.prompts[1]


def test_generate_reports_failure_after_retries():
    llm = FakeLLM({"chains": [good_chain(timespan_minutes=0)]}, {"chains": [good_chain(timespan_minutes=0)]})
    result = generate_chains(assessment(), TRACE, llm)
    assert result.rules == [] and result.skipped_reason and result.errors
    assert "CORRELATION RULES" in format_chain_report(result)


def test_generate_handles_malformed_llm_answer():
    llm = FakeLLM({"nothing": 1}, {"chains": [good_chain()]})
    result = generate_chains(assessment(), TRACE, llm)
    assert len(result.rules) == 1


def test_schema_limits():
    assert MAX_CHAINS == 2
    props = CHAIN_SCHEMA["properties"]["chains"]["items"]["properties"]
    assert props["steps"]["items"]["properties"]["who"]["enum"] == ["anchor", "anchor_child"]
