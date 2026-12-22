from src.hunt.seeds import (
    SeedCandidate,
    find_seeds,
    group_candidates,
    hash_group_hits,
    merge_hits,
    persistence_hits,
    risky_location_hits,
    system_name_hits,
)

SHA = "b4e7" * 16
PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
UPDATER = r"C:\Users\REM\AppData\Local\Temp\updater.exe"
ONEDRIVE = r"C:\Users\REM\AppData\Local\Microsoft\OneDrive\OneDrive.exe"
REG = r"C:\Windows\System32\reg.exe"


def row(key, name, image, **extra):
    return {"key": key, "name": name, "image": image, "start_time": "2026-11-23T09:00:00", **extra}


def kinds(hits):
    return sorted((h[0]["key"], h[1]) for h in hits)


def test_location_and_system_name_providers():
    rows = [row("u", "updater.exe", UPDATER), row("o", "onedrive.exe", ONEDRIVE),
            row("s", "svchost.exe", r"C:\Users\REM\AppData\Local\Temp\svchost.exe"),
            row("n", "svchost.exe", r"C:\Windows\System32\svchost.exe")]
    assert kinds(risky_location_hits(rows)) == [("s", "risky_location"), ("u", "risky_location")]
    assert kinds(system_name_hits(rows)) == [("s", "system_name_wrong_path")]


def test_hash_groups_find_renamed_copy_or_just_shared_hash():
    renamed = {"sha": SHA, "procs": [row("p", "powershell.exe", PS), row("u", "updater.exe", UPDATER)]}
    unknown = {"sha": "aa", "procs": [row("x", "a.exe", r"C:\Tools\a.exe"), row("y", "b.exe", r"C:\Tools\b.exe")]}
    assert kinds(hash_group_hits([renamed])) == [("u", "renamed_copy")]
    assert kinds(hash_group_hits([unknown])) == [("x", "same_hash_different_names"),
                                                 ("y", "same_hash_different_names")]


def test_persistence_provider_distinguishes_lolbin_writers():
    rows = [row("r", "reg.exe", REG, reg_path=r"HKU\S-1\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\LabTest"),
            row("o", "onedrive.exe", ONEDRIVE, reg_path=r"HKU\S-1\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\OneDrive")]
    assert kinds(persistence_hits(rows)) == [("o", "persistence_other"), ("r", "persistence_by_lolbin")]


def test_scores_add_up_once_per_kind():
    hits = (risky_location_hits([row("u", "updater.exe", UPDATER)])
            + risky_location_hits([row("u", "updater.exe", UPDATER)])          # repeated: not counted twice
            + hash_group_hits([{"sha": SHA, "procs": [row("p", "powershell.exe", PS), row("u", "updater.exe", UPDATER)]}]))
    candidates = merge_hits(hits)
    assert candidates["u"].score == 3 + 5
    assert len(candidates["u"].reasons) == 2


def test_group_candidates_keeps_highest_scoring_member_per_chain():
    a, b, c = SeedCandidate("a", "a.exe", score=4), SeedCandidate("b", "b.exe", score=9), SeedCandidate("c", "c.exe", score=5)
    result = group_candidates([a, b, c], [("a", "b")])            # a spawned b; c stands alone
    assert [r.key for r in result] == ["b", "c"]
    assert result[0].members == ["a"] and result[1].members == []


class FakeTracer:
    """Return data per query type (recognised by keywords in the Cypher text)."""

    def __init__(self):
        self.queries = []

    def _run(self, query, **params):
        self.queries.append(query)
        if "MODIFIES_REGISTRY" in query:
            return [row("r", "reg.exe", REG, reg_path=r"HKU\S-1\...\CurrentVersion\Run\LabTest"),
                    row("o", "onedrive.exe", ONEDRIVE, reg_path=r"HKU\S-1\...\CurrentVersion\Run\OneDrive")]
        if "p.sha256 IS NOT NULL" in query:
            return [{"sha": SHA, "procs": [row("p", "powershell.exe", PS), row("u", "updater.exe", UPDATER)]}]
        if "p.name IN $names" in query:
            return []
        if "CONNECTS_TO" in query:
            return [{"key": "u", "n": 1}]
        if "SPAWNS" in query:
            return []
        if "$fragments" in query:
            return [row("u", "updater.exe", UPDATER)]
        raise AssertionError(query)


def test_find_seeds_selects_attack_chains_and_drops_weak_signals():
    seeds = find_seeds(FakeTracer(), min_score=4, max_seeds=10)
    assert [s.key for s in seeds] == ["u", "r"]                      # updater: 5+3+2=10, reg add: 4
    assert seeds[0].score == 10 and seeds[1].score == 4
    assert all(s.name != "onedrive.exe" for s in seeds)              # only 1 point: dropped

    everything = find_seeds(FakeTracer(), min_score=1, max_seeds=10)
    assert {s.key for s in everything} == {"u", "r", "o"}
    assert len(find_seeds(FakeTracer(), min_score=1, max_seeds=2)) == 2
