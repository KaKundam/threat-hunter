from src.agent.chain_gen import ChainResult, ChainRuleResult
from src.agent.sigma_gen import RuleResult, SigmaResult
from src.eval.evaluate import aggregate, render_markdown, score_scenario
from src.hunt.pipeline import HuntResult
from src.hunt.seeds import SeedCandidate
from tests.test_backtest import RULE_RENAMED
from tests.test_chain_backtest import ATTACK, BENIGN, EVENTS, NO_NET, build_yaml
from tests.test_evaluate import assessment


def attack_result(chain_yaml, single_yaml=None):
    seed = SeedCandidate(key="H|" + ATTACK, name="updater.exe", score=10)
    sigma = SigmaResult(rules=[RuleResult(spec={}, yaml=single_yaml, validated=True)]) if single_yaml else None
    chains = ChainResult(rules=[ChainRuleResult(spec={}, yaml=chain_yaml, validated=True)])
    return seed, HuntResult(rank=1, seed=seed, stem="s01", assessment=assessment("malicious", ["T1036.003"]),
                            sigma=sigma, chains=chains)


SCENARIO = {"id": "s1", "technique": "T1036.003", "attack_guids": [ATTACK]}
BENIGN_LOGS = {"benign.jsonl": [e for e in EVENTS if e.guid in (NO_NET, BENIGN)]}


def test_chain_is_scored_per_process_with_tp_and_no_benign_fp():
    seed, result = attack_result(build_yaml())
    score = score_scenario(SCENARIO, [seed], {seed.key: {ATTACK.lower()}}, [result], EVENTS, BENIGN_LOGS, set())
    assert len(score.chains) == 1
    chain = score.chains[0]
    assert chain.supported and (chain.tp, chain.positives, chain.fp_own) == (1, 1, 0)
    assert chain.benign_fp == 0 and chain.benign_anchors > 0


def test_unsupported_chain_is_reported_not_crashing():
    seed, result = attack_result(build_yaml().replace("temporal_ordered", "event_count"))
    score = score_scenario(SCENARIO, [seed], {seed.key: {ATTACK.lower()}}, [result], EVENTS, {}, set())
    assert score.chains[0].supported is False and "event_count" in score.chains[0].error
    agg = aggregate([score])
    assert agg["chains"] == 1 and agg["chains_supported"] == 0


def test_aggregate_and_markdown_compare_single_and_chain_rules():
    seed, result = attack_result(build_yaml(), RULE_RENAMED)
    score = score_scenario(SCENARIO, [seed], {seed.key: {ATTACK.lower()}}, [result], EVENTS, BENIGN_LOGS, set())
    agg = aggregate([score])
    assert (agg["chains"], agg["attack_chains"], agg["attack_chains_with_tp"]) == (1, 1, 1)
    assert agg["chains_with_benign_fp"] == 0 and agg["chains_with_own_fp"] == 0
    text = render_markdown([score], agg, {"started": "t", "model": "m", "min_score": 4, "benign_logs": 1})
    assert "## Correlation rules (backtest)" in text and "## Single-event vs correlation rules" in text
    assert "| Targeting the attack and catching it | 1/1 | 1/1 |" in text
