"""Markdown report of one hunt run: ranking table, per-seed verdict, IoCs and Sigma rules."""
import re
from typing import Any, Dict, List

from src.hunt.pipeline import HuntResult

_SEVERITY = {"malicious": 0, "suspicious": 1, "insufficient_data": 2, "benign": 3}


def _md(value: Any, limit: int = 300) -> str:
    """Sanitize log/LLM text before it goes into Markdown."""
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value)).replace("|", "\\|").replace("`", "'")
    return text if len(text) <= limit else text[:limit] + "..."


def _fence(text: str) -> str:
    return text.replace("```", "'''")


def _order_key(result: HuntResult):
    verdict = result.assessment.verdict if result.assessment else None
    return (_SEVERITY.get(verdict, 4), -result.seed.score, result.rank)


def render_report(results: List[HuntResult], meta: Dict[str, Any]) -> str:
    ordered = sorted(results, key=_order_key)
    lines = ["# Automated Threat Hunting Report", ""]
    lines += [f"- Log: `{_md(meta.get('log', '?'))}`",
              f"- Run started: {meta.get('started', '?')}",
              f"- Model: `{_md(meta.get('model', '?'))}`",
              f"- Suspicious seeds assessed: {len(results)}"]
    if meta.get("events") is not None:
        lines.append(f"- Events loaded into the graph: {meta['events']}")
    lines += [f"- Tokens used: {meta.get('tokens_in', 0)} in / {meta.get('tokens_out', 0)} out", ""]

    lines += ["## Summary", "",
              "| # | Seed | Score | Verdict | ATT&CK | Single-event rules | Correlation rules |", "|---|---|---|---|---|---|---|"]
    for r in ordered:
        if r.assessment:
            verdict = f"{r.assessment.verdict.upper()} ({r.assessment.confidence})"
            techniques = ", ".join(_md(t.id) for t in r.assessment.techniques) or "-"
        else:
            verdict, techniques = "ERROR", "-"
        rules = len(r.sigma.rules) if r.sigma else 0
        chains = len(r.chains.rules) if r.chains else 0
        lines.append(f"| {r.rank} | {_md(r.seed.name)} | {r.seed.score} | {verdict} | {techniques} | "
                     f"{rules} | {chains} |")
    lines.append("")

    for r in ordered:
        lines += [f"## #{r.rank} {_md(r.seed.name)}", "",
                  f"Seed score: **{r.seed.score}**. Indicators that selected this process:", ""]
        lines += [f"- {_md(reason)}" for reason in r.seed.reasons] or ["- (none)"]
        if r.seed.members:
            lines.append(f"- {len(r.seed.members)} other seed(s) in the same chain were merged into this one.")
        lines.append("")

        if r.error:
            lines += [f"**Error while processing this seed:** `{_md(r.error)}`", ""]
            continue
        a = r.assessment
        lines += [f"**Verdict: {a.verdict.upper()}** (confidence: {a.confidence})", "", _md(a.summary, 1500), ""]
        if a.attack_chain:
            lines += ["Attack chain:", ""] + [f"{i}. {_md(s, 600)}" for i, s in enumerate(a.attack_chain, 1)] + [""]
        if a.benign_explanations:
            lines += ["Possible benign explanations:", ""] + [f"- {_md(s, 600)}" for s in a.benign_explanations] + [""]
        if a.techniques:
            lines += ["MITRE ATT&CK techniques:", ""]
            lines += [f"- **{_md(t.id)}** {_md(t.name)}: {_md(t.evidence, 600)}" for t in a.techniques] + [""]
        if a.iocs:
            lines += ["IoCs (✓ = found in the data, ✗ = not found in the data; "
                      "\"generic\" = non-specific, never use as the only condition):", ""]
            for i in a.iocs:
                mark = "✓" if i.grounded else "✗"
                generic = " (generic)" if i.specific is False else ""
                owner = f" ({_md(i.process)})" if i.process else ""
                lines.append(f"- {mark} {_md(i.type)}: `{_md(i.value, 400)}`{owner}{generic}")
            lines.append("")
        if a.warnings:
            lines += ["Warnings:", ""] + [f"- {_md(w, 400)}" for w in a.warnings] + [""]

        if r.sigma is not None:
            if r.sigma.rules:
                for n, rule in enumerate(r.sigma.rules, 1):
                    status = "pySigma: valid" if rule.validated else "pySigma: NOT validated"
                    lines += [f"Sigma rule {n} ({status}; not backtested):", "", "```yaml",
                              _fence(rule.yaml.rstrip()), "```", ""]
                    lines += [f"- Note: {_md(w, 400)}" for w in rule.warnings]
                    if rule.warnings:
                        lines.append("")
            else:
                lines += [f"No rule generated: {_md(r.sigma.skipped_reason)}", ""]
            if r.sigma.errors:
                lines += ["Why rules were rejected during generation:", ""]
                lines += [f"- {_md(e, 500)}" for e in r.sigma.errors] + [""]
        elif a.verdict not in ("malicious", "suspicious"):
            lines += ["No rules generated because the verdict is not malicious/suspicious.", ""]

        if r.chains is not None:
            if r.chains.rules:
                for n, rule in enumerate(r.chains.rules, 1):
                    status = "pySigma: valid" if rule.validated else "pySigma: NOT validated"
                    lines += [f"Correlation rule {n} ({status}; not backtested). It consists of base rules (one "
                              "per step) and a `correlation` rule that joins them in order, for the same process, "
                              "within a time window:", "", "```yaml", _fence(rule.yaml.rstrip()), "```", ""]
                    lines += [f"- Note: {_md(w, 400)}" for w in rule.warnings]
                    if rule.warnings:
                        lines.append("")
            else:
                lines += [f"No correlation rule generated: {_md(r.chains.skipped_reason)}", ""]
            if r.chains.errors:
                lines += ["Why correlation rules were rejected during generation:", ""]
                lines += [f"- {_md(e, 500)}" for e in r.chains.errors] + [""]

    lines += ["## Limitations", "",
              "- Seeds are selected only by the programmed indicators; attacks without such indicators are not found.",
              "- Verdicts come from a language model and can be wrong; IoCs are checked against the data but need analyst review.",
              "- Sigma rules (single-event and correlation) are only syntax-checked here; backtest them on benign logs before deployment.",
              "- Correlation rules require a target backend that supports Sigma correlations; the chain model only covers events "
              "of ONE anchor process or its direct child processes."]
    return "\n".join(lines) + "\n"
