import pytest

from src.agent.assess import ASSESSMENT_SCHEMA, Assessment, assess, format_report, ground_check

TRACE = r"""=== UNTRUSTED LOG DATA (begin) ===
## PROCESS TREE
P5 [ancestor, depth -1] parent=P4 name=powershell.exe pid=1996 user=H\REM integrity=High start=2026-11-23 09:54:25.483
    image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
    cmd  : "PowerShell.exe" -noexit
    sha256: b4e7bc24bf3f
P6 [SEED, depth +0] parent=P5 name=updater.exe pid=348 user=H\REM integrity=High start=2026-11-23 09:58:51.727
    image: C:\Users\REM\AppData\Local\Temp\updater.exe
    cmd  : "C:\Users\REM\AppData\Local\Temp\updater.exe" -c "Invoke-WebRequest http://192.168.150.1:8000 -UseBasicParsing | Out-Null"
    sha256: b4e7bc24bf3f
## TIMELINE (seed and descendants)
2026-11-23 09:58:52.138  P6  CONNECTS_TO  192.168.150.1  port=8000 proto=tcp initiated=True
=== UNTRUSTED LOG DATA (end) ==="""


def good_answer(**overrides):
    data = {
        "verdict": "suspicious",
        "confidence": "high",
        "summary": "updater.exe là bản sao PowerShell chạy từ Temp.",
        "attack_chain": ["P5 khởi chạy P6", "P6 kết nối tới 192.168.150.1"],
        "benign_explanations": ["Quản trị viên đổi tên PowerShell để thử nghiệm"],
        "techniques": [{"id": "T1036.003", "name": "Rename System Utilities",
                        "evidence": "sha256 của P6 trùng với P5 (powershell.exe)"}],
        "iocs": [
            {"type": "ip", "value": "192.168.150.1", "process": "P6"},
            {"type": "process_image", "value": r"C:\Users\REM\AppData\Local\Temp\updater.exe", "process": "P6"},
            {"type": "sha256", "value": "B4E7BC24BF3F", "process": "P6"},
        ],
    }
    data.update(overrides)
    return data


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


def test_schema_requires_core_fields():
    assert set(ASSESSMENT_SCHEMA["required"]) >= {"verdict", "confidence", "summary", "iocs"}


def test_from_dict_accepts_valid_answer():
    a = Assessment.from_dict(good_answer())
    assert a.verdict == "suspicious"
    assert a.techniques[0].id == "T1036.003"
    assert len(a.iocs) == 3


def test_from_dict_rejects_bad_verdict_and_bad_ioc():
    with pytest.raises(ValueError) as exc:
        Assessment.from_dict(good_answer(verdict="evil", iocs=[{"type": "banana", "value": "x"}]))
    message = str(exc.value)
    assert "verdict" in message and "ioc" in message


def test_ground_check_flags_invented_evidence():
    data = good_answer()
    data["iocs"].append({"type": "domain", "value": "evil.example.com", "process": "P6"})
    data["iocs"].append({"type": "ip", "value": "192.168.150.1", "process": "P9"})
    data["techniques"].append({"id": "T99", "name": "Fake", "evidence": "x"})
    a = ground_check(Assessment.from_dict(data), TRACE)

    grounded = {(i.type, i.value, i.process): i.grounded for i in a.iocs}
    assert grounded[("ip", "192.168.150.1", "P6")] is True
    assert grounded[("sha256", "B4E7BC24BF3F", "P6")] is True      # không phân biệt hoa/thường
    assert grounded[("domain", "evil.example.com", "P6")] is False
    assert any("evil.example.com" in w for w in a.warnings)
    assert any("P9" in w for w in a.warnings)
    assert any("T99" in w for w in a.warnings)


def test_assess_retries_once_after_invalid_answer():
    llm = FakeLLM({"verdict": "evil"}, good_answer())
    a = assess(TRACE, llm)
    assert a.verdict == "suspicious"
    assert len(llm.calls) == 2
    assert "rejected" in llm.calls[1]["user"]          # lỗi được phản hồi lại cho mô hình
    assert llm.calls[0]["tool_name"] == "report_assessment"
    assert "Vietnamese" in llm.calls[0]["system"]
    assert TRACE in llm.calls[0]["user"]


def test_assess_retries_when_provider_returns_malformed_json():
    llm = FakeLLM(ValueError("đầu ra không phải JSON hợp lệ"), good_answer())
    a = assess(TRACE, llm)
    assert a.verdict == "suspicious"
    assert len(llm.calls) == 2


def test_assess_gives_up_after_retries():
    llm = FakeLLM({"verdict": "evil"}, {"verdict": "still evil"})
    with pytest.raises(RuntimeError):
        assess(TRACE, llm)


def test_format_report_marks_ungrounded_iocs():
    data = good_answer()
    data["iocs"].append({"type": "domain", "value": "evil.example.com"})
    report = format_report(ground_check(Assessment.from_dict(data), TRACE))
    assert "[ok] ip: 192.168.150.1" in report
    assert "[!!] domain: evil.example.com" in report
    assert "SUSPICIOUS" in report


def test_ground_check_marks_non_specific_iocs():
    data = good_answer()
    data["iocs"] += [
        {"type": "process_image",
         "value": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "process": "P5"},
        {"type": "file_path",
         "value": r"C:\Users\REM\AppData\Local\Temp\__PSScriptPolicyTest_abc.jcn.ps1", "process": "P6"},
    ]
    a = ground_check(Assessment.from_dict(data), TRACE)
    specific = {(i.type, i.process): i.specific for i in a.iocs}
    assert specific[("ip", "P6")] is True
    assert specific[("process_image", "P6")] is True               # updater.exe không phải tiến trình hệ thống
    assert specific[("sha256", "P6")] is False                    # hash dùng chung với powershell.exe
    assert specific[("process_image", "P5")] is False             # powershell.exe hợp lệ
    assert specific[("file_path", "P6")] is False                 # tập tin tự sinh của PowerShell
    assert sum("không đặc trưng" in w for w in a.warnings) == 3
    assert "không đặc trưng" in format_report(a)
