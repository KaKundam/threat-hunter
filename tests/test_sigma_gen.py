import sys
import types
from datetime import date

import yaml

from src.agent.assess import Assessment
from src.agent.sigma_gen import generate_rules, validate_yaml

HASH = "b4e7bc24bf3f5c3da2eb6e9ec5ec10f90099defa91b820f2f3fc70dd9e4785c4"

TRACE = r"""=== UNTRUSTED LOG DATA (begin) ===
## PROCESS TREE
P5 [ancestor, depth -1] parent=- name=powershell.exe pid=1996 user=H\REM integrity=High start=2026-11-23 09:54:25.483
    image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
    cmd  : "PowerShell.exe" -noexit
    sha256: b4e7bc24bf3f5c3da2eb6e9ec5ec10f90099defa91b820f2f3fc70dd9e4785c4
P6 [SEED, depth +0] parent=P5 name=updater.exe pid=348 user=H\REM integrity=High start=2026-11-23 09:58:51.727
    image: C:\Users\REM\AppData\Local\Temp\updater.exe
    cmd  : "C:\Users\REM\AppData\Local\Temp\updater.exe" -c "Invoke-WebRequest http://192.168.150.1:8000"
    sha256: b4e7bc24bf3f5c3da2eb6e9ec5ec10f90099defa91b820f2f3fc70dd9e4785c4

## FACTS (computed by code from the data above; reliable)
F1 [renamed_copy] P6 updater.exe has the same sha256 as P5 powershell.exe (sha256=b4e7bc24bf3f5c3da2eb6e9ec5ec10f90099defa91b820f2f3fc70dd9e4785c4); likely a renamed copy.
F2 [user_writable_location] P6 updater.exe runs from the Temp folder.

## TIMELINE (seed and descendants)
2026-11-23 09:58:52.138  P6  CONNECTS_TO  192.168.150.1  port=8000 proto=tcp initiated=True
=== UNTRUSTED LOG DATA (end) ==="""


def assessment(verdict="malicious"):
    return Assessment.from_dict({
        "verdict": verdict, "confidence": "high", "summary": "s",
        "attack_chain": [], "benign_explanations": [],
        "techniques": [
            {"id": "T1036.003", "name": "Rename System Utilities", "evidence": "same hash"},
            {"id": "T1059.001", "name": "PowerShell", "evidence": "cmd"},
        ],
        "iocs": [
            {"type": "sha256", "value": HASH, "process": "P6"},
            {"type": "process_image", "value": r"C:\Users\REM\AppData\Local\Temp\updater.exe",
             "process": "P6"},
        ],
    })


def renamed_spec(**overrides):
    spec = {
        "title": "Renamed PowerShell executed from Temp",
        "description": "A copy of powershell.exe under another name runs from a Temp folder.",
        "level": "high",
        "logsource_category": "process_creation",
        "selection": [
            {"field": "Hashes", "op": "contains", "values": ["SHA256=" + HASH.upper()]},
            {"field": "Image", "op": "contains", "values": ["\\Temp\\"]},
        ],
        "filter": [{"field": "Image", "op": "endswith", "values": ["\\powershell.exe"]}],
        "false_positives": ["Administrators testing with a copied PowerShell"],
        "attack_ids": ["T1036.003", "T9999"],
        "rationale": "P6 shares the hash of P5 (F1) and runs from Temp (F2).",
    }
    spec.update(overrides)
    return spec


class FakeLLM:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def structured(self, **kwargs):
        self.calls.append(kwargs)
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


def run(llm, verdict="malicious"):
    return generate_rules(assessment(verdict), TRACE, llm, today=date(2026, 11, 25))


def test_structured_spec_becomes_valid_sigma_yaml():
    result = run(FakeLLM({"rules": [renamed_spec()]}))
    assert len(result.rules) == 1 and not result.errors
    rule = result.rules[0]
    assert not rule.errors
    doc = yaml.safe_load(rule.yaml)
    assert doc["detection"]["selection"]["Hashes|contains"] == "SHA256=" + HASH.upper()
    assert doc["detection"]["selection"]["Image|contains"] == "\\Temp\\"
    assert doc["detection"]["filter"] == {"Image|endswith": "\\powershell.exe"}
    assert doc["detection"]["condition"] == "selection and not filter"
    assert doc["logsource"] == {"category": "process_creation", "product": "windows"}
    assert doc["level"] == "high" and doc["status"] == "experimental"
    assert doc["date"] == "2026/11/25"
    assert doc["tags"] == ["attack.t1036.003"]                      # T9999 dropped
    assert any("T9999" in w for w in rule.warnings)
    assert "&id" not in rule.yaml and "*id" not in rule.yaml        # no YAML aliases


def test_benign_verdict_skips_without_calling_llm():
    llm = FakeLLM()
    result = run(llm, verdict="benign")
    assert result.rules == [] and "benign" in result.skipped_reason
    assert llm.calls == []


def test_only_user_message_carries_usable_iocs_and_untrusted_marker():
    llm = FakeLLM({"rules": [renamed_spec()]})
    run(llm)
    user = llm.calls[0]["user"]
    assert "usable_iocs" in user and "UNTRUSTED LOG DATA (begin)" in user
    # a hash shared with a legitimate process is not in usable_iocs
    assert '"type": "sha256"' not in user


def test_rule_on_legit_binary_only_is_rejected_then_corrected():
    bad = renamed_spec(
        selection=[{"field": "Image", "op": "endswith", "values": ["\\powershell.exe"]}], filter=[])
    llm = FakeLLM({"rules": [bad]}, {"rules": [renamed_spec()]})
    result = run(llm)
    assert len(result.rules) == 1 and len(llm.calls) == 2
    assert "rejected" in llm.calls[1]["user"]
    assert "legitimate system binary" in llm.calls[1]["user"]


def test_malformed_response_is_retried():
    llm = FakeLLM(ValueError("not JSON"), {"rules": [renamed_spec()]})
    result = run(llm)
    assert len(result.rules) == 1 and len(llm.calls) == 2


def test_control_character_in_value_is_rejected():
    mangled = renamed_spec(selection=[
        {"field": "Image", "op": "contains", "values": ["Users\tREM"]},      # \t is read as a tab
        {"field": "CommandLine", "op": "contains", "values": ["Invoke-WebRequest"]},
    ], filter=[])
    result = run(FakeLLM({"rules": [mangled]}, {"rules": [mangled]}))
    assert result.rules == []
    assert any("control character" in e for e in result.errors)


def test_field_must_belong_to_logsource_category():
    wrong = renamed_spec(selection=[{"field": "TargetObject", "op": "contains", "values": ["Run"]}],
                         filter=[])
    result = run(FakeLLM({"rules": [wrong]}, {"rules": [wrong]}))
    assert result.rules == []
    assert any("TargetObject" in e for e in result.errors)


def test_known_benign_artifact_and_duplicate_conditions_rejected():
    artifact = {
        "title": "t", "description": "d", "level": "low", "logsource_category": "file_event",
        "selection": [{"field": "TargetFilename", "op": "endswith",
                       "values": ["__PSScriptPolicyTest_abc.ps1"]}],
        "false_positives": [], "rationale": "r",
    }
    duplicate = renamed_spec(selection=[
        {"field": "Image", "op": "contains", "values": ["\\Temp\\"]},
        {"field": "Image", "op": "contains", "values": ["\\AppData\\"]},
    ])
    result = run(FakeLLM({"rules": [artifact, duplicate]}, {"rules": [artifact, duplicate]}))
    joined = " ".join(result.errors)
    assert "tool-generated" in joined and "duplicate condition" in joined
    assert "contains_all" in joined                                   # the message explains how to keep AND semantics


def test_suspicious_verdict_caps_level_and_private_ip_warns():
    net = {
        "title": "Temp binary connects out", "description": "d", "level": "critical",
        "logsource_category": "network_connection",
        "selection": [{"field": "Image", "op": "contains", "values": ["\\Temp\\"]},
                      {"field": "DestinationIp", "op": "equals", "values": ["192.168.150.1"]}],
        "false_positives": ["Installers"], "rationale": "P6 connects out (F2).",
    }
    result = run(FakeLLM({"rules": [net]}), verdict="suspicious")
    rule = result.rules[0]
    assert yaml.safe_load(rule.yaml)["level"] == "medium"
    assert any("level lowered" in w for w in rule.warnings)
    assert any("private IP" in w for w in rule.warnings)
    assert "tags" not in yaml.safe_load(rule.yaml)                 # no attack_ids


def test_validate_yaml_with_missing_and_stubbed_pysigma():
    saved = {name: sys.modules.get(name) for name in ("sigma", "sigma.rule")}
    try:
        sys.modules["sigma.rule"] = None                           # the import raises ImportError
        assert validate_yaml("title: x") == (False, [])

        package, module = types.ModuleType("sigma"), types.ModuleType("sigma.rule")

        class SigmaRule:
            @classmethod
            def from_yaml(cls, text):
                if "BAD" in text:
                    raise ValueError("bad rule")
                rule = cls()
                rule.errors = []
                rule.detection = types.SimpleNamespace(parsed_condition=[])
                return rule

        module.SigmaRule = SigmaRule
        package.rule = module
        sys.modules["sigma"], sys.modules["sigma.rule"] = package, module
        assert validate_yaml("title: ok") == (True, [])
        ok, problems = validate_yaml("BAD")
        assert ok is False and "bad rule" in problems[0]
    finally:
        for name, value in saved.items():
            if value is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = value
