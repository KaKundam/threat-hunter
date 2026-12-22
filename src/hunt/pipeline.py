"""Orchestrator: for each seed -> trace -> AI assessment -> (if malicious/suspicious) single-event
Sigma rules and correlation rules -> save.

A failure on one seed (network, API, trace) is recorded and never aborts the whole run.
Output files follow the s01_<name>.trace.txt / .assessment.json / .sigma.yml / .chain.yml
convention read by src.eval.refine and src.eval.backtest.
"""
import json
import os
import re
from dataclasses import dataclass
from typing import Callable, List, Optional

from src.agent.assess import Assessment, assess
from src.agent.chain_gen import ChainResult, generate_chains
from src.agent.sigma_gen import SigmaResult, generate_rules
from src.hunt.seeds import SeedCandidate


@dataclass
class HuntResult:
    rank: int
    seed: SeedCandidate
    stem: str
    trace_text: Optional[str] = None
    assessment: Optional[Assessment] = None
    sigma: Optional[SigmaResult] = None
    chains: Optional[ChainResult] = None
    error: Optional[str] = None
    tokens_in: int = 0
    tokens_out: int = 0


def make_stem(rank: int, name: Optional[str]) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", name or "unknown")
    return f"s{rank:02d}_{safe}"


def _save(result: HuntResult, llm, out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    if result.trace_text:
        with open(os.path.join(out_dir, f"{result.stem}.trace.txt"), "w", encoding="utf-8") as f:
            f.write(result.trace_text)
    if result.assessment:
        payload = {"model": getattr(llm, "model", None), "seed_key": result.seed.key,
                   "seed_score": result.seed.score,
                   "usage": {"input_tokens": result.tokens_in, "output_tokens": result.tokens_out},
                   **result.assessment.to_dict()}
        with open(os.path.join(out_dir, f"{result.stem}.assessment.json"), "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
    if result.sigma and result.sigma.rules:
        with open(os.path.join(out_dir, f"{result.stem}.sigma.yml"), "w", encoding="utf-8") as f:
            f.write(result.sigma.yaml_text())
    if result.chains and result.chains.rules:
        with open(os.path.join(out_dir, f"{result.stem}.chain.yml"), "w", encoding="utf-8") as f:
            f.write(result.chains.yaml_text())


def hunt(tracer, llm, seeds: List[SeedCandidate], *, language: str = "English", up: int = 5,
         down: int = 3, window: int = 30, with_sigma: bool = True, with_chains: bool = True,
         out_dir: Optional[str] = None,
         progress: Optional[Callable[[int, int, SeedCandidate], None]] = None) -> List[HuntResult]:
    results: List[HuntResult] = []
    for rank, seed in enumerate(seeds, 1):
        if progress:
            progress(rank, len(seeds), seed)
        result = HuntResult(rank=rank, seed=seed, stem=make_stem(rank, seed.name))
        before = dict(llm.usage)
        try:
            trace = tracer.trace(seed.key, up=up, down=down, window_minutes=window)
            result.trace_text = trace.to_prompt_text()
            result.assessment = assess(result.trace_text, llm, language=language)
            if with_sigma and result.assessment.verdict in ("malicious", "suspicious"):
                result.sigma = generate_rules(result.assessment, result.trace_text, llm)
            if with_chains and result.assessment.verdict in ("malicious", "suspicious"):
                try:
                    result.chains = generate_chains(result.assessment, result.trace_text, llm)
                except Exception as exc:  # noqa: BLE001 - a correlation failure must not lose the assessment
                    result.chains = ChainResult(rules=[], skipped_reason=f"correlation rule generation failed: "
                                                                          f"{type(exc).__name__}: {exc}")
        except Exception as exc:  # noqa: BLE001 - one failing seed must not break the run
            result.error = f"{type(exc).__name__}: {exc}"
        result.tokens_in = llm.usage["input_tokens"] - before["input_tokens"]
        result.tokens_out = llm.usage["output_tokens"] - before["output_tokens"]
        if out_dir:
            _save(result, llm, out_dir)
        results.append(result)
    return results
