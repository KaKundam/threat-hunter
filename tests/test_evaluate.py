from src.agent.assess import Assessment
from src.agent.sigma_gen import RuleResult, SigmaResult
from src.eval.evaluate import (
    RuleScore,
    ScenarioScore,
    aggregate,
    guid_of,
    render_markdown,
    score_scenario,
    technique_match,
)
from src.eval.label import find_events
from src.hunt.pipeline import HuntResult
from src.hunt.seeds import SeedCandidate
from tests.test_backtest import PS_HASH, REG_ADD, REG_DELETE, RULE_RENAMED, RULE_RUNKEY, UPDATER, ev

PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
TEMP_UPDATER = r"C:\Users\REM\AppData\Local\Temp\updater.exe"
REG = r"C:\Windows\System32\reg.exe"
HASHES = f"MD5=1,SHA256={PS_HASH},IMPHASH=2"
RUN = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"


def assessment(verdict, techniques=()):
    return Assessment.from_dict({
        "verdict": verdict, "confidence": "high", "summary": "s", "attack_chain": [],
        "benign_explanations": [], "iocs": [],
        "techniques": [{"id": t, "name": "n", "evidence": "e"} for t in techniques]})


def result(rank, seed, verdict, techniques=(), rule_yaml=None):
    sigma = SigmaResult(rules=[RuleResult(spec={}, yaml=rule_yaml, validated=True)]) if rule_yaml else None
    return HuntResult(rank=rank, seed=seed, stem=f"s{rank}", assessment=assessment(verdict, techniques), sigma=sigma)


def seed(key_guid, name, score):
    return SeedCandidate(key="H|" + key_guid, name=name, score=score)


SCENARIO1_EVENTS = [
    ev(1, "{aaaa}", Image=PS, CommandLine="powershell", Hashes=HASHES),
    ev(1, UPDATER, Image=TEMP_UPDATER, CommandLine="updater.exe -c x", Hashes=HASHES),
    ev(1, "{cccc}", Image=r"C:\Program Files\App\app.exe", CommandLine="app.exe", Hashes="SHA256=zz"),
]
BENIGN = {"benign.jsonl": [ev(1, "{dddd}", Image=r"C:\Users\x\AppData\Local\Temp\setup.exe",
                              CommandLine="setup", Hashes="SHA256=zz")]}


def test_scenario_scoring_end_to_end_with_false_alarm_and_clean_rule():
    s_attack, s_noise = seed(UPDATER, "updater.exe", 10), seed("{cccc}", "app.exe", 5)
    scenario = {"id": "s1", "technique": "T1036.003", "attack_guids": [UPDATER]}
    trace_guids = {s_attack.key: {UPDATER.lower(), "{aaaa}"}, s_noise.key: {"{cccc}"}}
    results = [result(1, s_attack, "malicious", ["T1036.003", "T1059.001"], RULE_RENAMED),
               result(2, s_noise, "suspicious")]

    score = score_scenario(scenario, [s_attack, s_noise], trace_guids, results, SCENARIO1_EVENTS, BENIGN, set())

    assert score.seed_found and (score.attack_seed, score.attack_seed_rank) == ("updater.exe", 1)
    assert score.verdict_ok and score.technique_exact and score.technique_parent
    assert (score.benign_seeds, score.false_alarm_seeds) == (1, 1)         # app.exe bị kết luận suspicious: báo động giả
    rule = score.rules[0]
    assert rule.supported and rule.validated
    assert (rule.tp, rule.positives, rule.fp_own) == (1, 1, 0)
    assert (rule.benign_fp, rule.benign_events) == (0, 1)


def test_rule_that_matches_benign_log_and_own_log_is_penalised():
    s_attack = seed(REG_ADD, "reg.exe", 4)
    events = [ev(1, REG_ADD, Image=REG, CommandLine=f'reg.exe add {RUN} /v LabTest /f'),
              ev(1, REG_DELETE, Image=REG, CommandLine=f'reg.exe delete {RUN} /v LabTest /f')]
    benign = {"b.jsonl": [ev(1, "{eeee}", Image=REG, CommandLine=f"reg.exe query {RUN}")]}
    scenario = {"id": "s2", "technique": "T1547.001", "attack_guids": [REG_ADD]}

    score = score_scenario(scenario, [s_attack], {}, [result(1, s_attack, "malicious", ["T1547.001"], RULE_RUNKEY)],
                           events, benign, set())
    rule = score.rules[0]
    assert (rule.tp, rule.fp_own) == (1, 1)                   # luật khớp cả reg delete (không có nhãn): FP
    assert (rule.benign_fp, rule.benign_events) == (1, 1)     # và khớp lệnh reg query lành tính


def test_missing_seed_neutral_seeds_and_seeds_only_mode():
    scenario = {"id": "s3", "technique": "T1053.005", "attack_guids": ["{attack}"]}
    only_noise = seed("{cccc}", "app.exe", 5)
    score = score_scenario(scenario, [only_noise], {}, [], SCENARIO1_EVENTS, {}, set())
    assert not score.seed_found and score.attack_verdict is None and score.verdict_ok is None
    assert score.benign_seeds == 1 and score.false_alarm_seeds == 0       # chưa thẩm định thì chưa có báo động giả

    other = seed("{other}", "reg.exe", 4)                                    # seed thuộc kịch bản khác dùng chung log
    score = score_scenario(scenario, [other], {other.key: {"{other}"}}, [], SCENARIO1_EVENTS, {}, {"{other}"})
    assert score.benign_seeds == 0


def test_unsupported_rule_is_reported_not_counted():
    broken = RULE_RUNKEY.replace("condition: selection", "condition: selection | count() > 2")
    s = seed(REG_ADD, "reg.exe", 4)
    score = score_scenario({"id": "s", "technique": "T1547.001", "attack_guids": [REG_ADD]}, [s], {},
                           [result(1, s, "malicious", ["T1547.001"], broken)], SCENARIO1_EVENTS, {}, set())
    assert not score.rules[0].supported and "aggregation" in score.rules[0].error
    assert aggregate([score])["rules_supported"] == 0


def test_technique_matching_exact_and_parent_level():
    assert technique_match("T1053.005", ["T1053.005"]) == (True, True)
    assert technique_match("T1053.005", ["t1053.002"]) == (False, True)
    assert technique_match("T1036.003", ["T1059.001"]) == (False, False)
    assert technique_match("T1105", ["T1105"]) == (True, True)
    assert guid_of("DESKTOP|{ABC}") == "{abc}"


def test_aggregate_and_markdown_report():
    found = ScenarioScore(id="s1", technique="T1036.003", n_events=100, n_seeds=3, seed_found=True,
                          attack_seed="updater.exe", attack_seed_rank=1, attack_verdict="malicious", verdict_ok=True,
                          technique_exact=True, technique_parent=True, benign_seeds=2, false_alarm_seeds=1,
                          rules=[RuleScore(title="r1", seed_name="updater.exe", category="process_creation",
                                           validated=True, tp=1, positives=1, benign_fp=0, benign_events=400),
                                 RuleScore(title="r2", seed_name="x", category="network_connection", validated=False,
                                           tp=0, positives=0, fp_own=1, benign_fp=2, benign_events=100)])
    missed = ScenarioScore(id="s3", technique="T1053.005", n_events=50, n_seeds=0, seed_found=False)
    agg = aggregate([found, missed])

    assert agg["seed_recall"] == 0.5 and agg["verdict_accuracy"] == 1.0
    assert agg["false_alarm_rate"] == 0.5
    assert (agg["rules"], agg["rules_validated"], agg["attack_rules"], agg["attack_rules_with_tp"]) == (2, 1, 1, 1)
    assert agg["benign_fp"] == 2 and agg["benign_events"] == 500
    assert abs(agg["benign_fp_per_1000"] - 4.0) < 1e-9

    text = render_markdown([found, missed], agg, {"started": "t", "model": "m", "min_score": 4, "benign_logs": 1})
    assert "s1" in text and "s3" in text and "KHÔNG" in text            # seed bị bỏ sót được nêu rõ
    assert "Seed recall: **1/2** (50%)" in text and "Giới hạn khi đọc số liệu" in text
    empty = aggregate([missed])
    assert empty["verdict_accuracy"] is None and empty["benign_fp_per_1000"] is None


def test_label_helper_finds_events_by_substrings_and_time():
    events = [ev(1, "{a}", Image=r"C:\Windows\System32\schtasks.exe", CommandLine="schtasks /create /tn X"),
              ev(1, "{b}", Image=r"C:\Windows\System32\schtasks.exe", CommandLine="schtasks /query"),
              ev(3, "{c}", Image="x.exe", CommandLine="schtasks /create")]
    assert [e.guid for e in find_events(events, ["SCHTASKS", "/create"])] == ["{a}"]
    assert find_events(events, ["schtasks", "/create"], since="2030-01-01 00:00:00") == []
    assert [e.guid for e in find_events(events, ["schtasks"], event_id=3)] == ["{c}"]