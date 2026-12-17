"""Báo cáo Markdown cho một lần chạy: bảng xếp hạng, kết luận từng seed, IoC và luật Sigma."""
import re
from typing import Any, Dict, List

from src.hunt.pipeline import HuntResult

_SEVERITY = {"malicious": 0, "suspicious": 1, "insufficient_data": 2, "benign": 3}


def _md(value: Any, limit: int = 300) -> str:
    """Làm sạch chuỗi lấy từ log/LLM trước khi đưa vào Markdown."""
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value)).replace("|", "\\|").replace("`", "'")
    return text if len(text) <= limit else text[:limit] + "..."


def _fence(text: str) -> str:
    return text.replace("```", "'''")


def _order_key(result: HuntResult):
    verdict = result.assessment.verdict if result.assessment else None
    return (_SEVERITY.get(verdict, 4), -result.seed.score, result.rank)


def render_report(results: List[HuntResult], meta: Dict[str, Any]) -> str:
    ordered = sorted(results, key=_order_key)
    lines = ["# Báo cáo Threat Hunting tự động", ""]
    lines += [f"- Log: `{_md(meta.get('log', '?'))}`",
              f"- Thời điểm chạy: {meta.get('started', '?')}",
              f"- Mô hình: `{_md(meta.get('model', '?'))}`",
              f"- Số seed đáng ngờ được thẩm định: {len(results)}"]
    if meta.get("events") is not None:
        lines.append(f"- Số sự kiện đã nạp vào đồ thị: {meta['events']}")
    lines += [f"- Token đã dùng: {meta.get('tokens_in', 0)} vào / {meta.get('tokens_out', 0)} ra", ""]

    lines += ["## Tổng hợp", "",
              "| # | Seed | Điểm | Kết luận | ATT&CK | Luật đơn | Luật phối hợp |", "|---|---|---|---|---|---|---|"]
    for r in ordered:
        if r.assessment:
            verdict = f"{r.assessment.verdict.upper()} ({r.assessment.confidence})"
            techniques = ", ".join(_md(t.id) for t in r.assessment.techniques) or "-"
        else:
            verdict, techniques = "LỖI", "-"
        rules = len(r.sigma.rules) if r.sigma else 0
        chains = len(r.chains.rules) if r.chains else 0
        lines.append(f"| {r.rank} | {_md(r.seed.name)} | {r.seed.score} | {verdict} | {techniques} | "
                     f"{rules} | {chains} |")
    lines.append("")

    for r in ordered:
        lines += [f"## #{r.rank} {_md(r.seed.name)}", "",
                  f"Điểm seed: **{r.seed.score}**. Dấu hiệu khiến tiến trình được chọn:", ""]
        lines += [f"- {_md(reason)}" for reason in r.seed.reasons] or ["- (không có)"]
        if r.seed.members:
            lines.append(f"- Đã gộp thêm {len(r.seed.members)} seed cùng chuỗi.")
        lines.append("")

        if r.error:
            lines += [f"**Lỗi khi xử lý seed này:** `{_md(r.error)}`", ""]
            continue
        a = r.assessment
        lines += [f"**Kết luận: {a.verdict.upper()}** (độ tin cậy: {a.confidence})", "", _md(a.summary, 1500), ""]
        if a.attack_chain:
            lines += ["Chuỗi hành vi:", ""] + [f"{i}. {_md(s, 600)}" for i, s in enumerate(a.attack_chain, 1)] + [""]
        if a.benign_explanations:
            lines += ["Giải thích lành tính có thể có:", ""] + [f"- {_md(s, 600)}" for s in a.benign_explanations] + [""]
        if a.techniques:
            lines += ["Kỹ thuật MITRE ATT&CK:", ""]
            lines += [f"- **{_md(t.id)}** {_md(t.name)}: {_md(t.evidence, 600)}" for t in a.techniques] + [""]
        if a.iocs:
            lines += ["IoC (✓ = có trong dữ liệu, ✗ = không có trong dữ liệu; "
                      "\"chung\" = không đặc trưng, không dùng làm điều kiện duy nhất):", ""]
            for i in a.iocs:
                mark = "✓" if i.grounded else "✗"
                generic = " (chung)" if i.specific is False else ""
                owner = f" ({_md(i.process)})" if i.process else ""
                lines.append(f"- {mark} {_md(i.type)}: `{_md(i.value, 400)}`{owner}{generic}")
            lines.append("")
        if a.warnings:
            lines += ["Cảnh báo:", ""] + [f"- {_md(w, 400)}" for w in a.warnings] + [""]

        if r.sigma is not None:
            if r.sigma.rules:
                for n, rule in enumerate(r.sigma.rules, 1):
                    status = "pySigma: hợp lệ" if rule.validated else "pySigma: CHƯA kiểm tra"
                    lines += [f"Luật Sigma {n} ({status}; chưa backtest):", "", "```yaml",
                              _fence(rule.yaml.rstrip()), "```", ""]
                    lines += [f"- Lưu ý: {_md(w, 400)}" for w in rule.warnings]
                    if rule.warnings:
                        lines.append("")
            else:
                lines += [f"Không sinh được luật: {_md(r.sigma.skipped_reason)}", ""]
            if r.sigma.errors:
                lines += ["Lý do các luật bị từ chối khi sinh:", ""]
                lines += [f"- {_md(e, 500)}" for e in r.sigma.errors] + [""]
        elif a.verdict not in ("malicious", "suspicious"):
            lines += ["Không sinh luật vì kết luận không phải malicious/suspicious.", ""]

        if r.chains is not None:
            if r.chains.rules:
                for n, rule in enumerate(r.chains.rules, 1):
                    status = "pySigma: hợp lệ" if rule.validated else "pySigma: CHƯA kiểm tra"
                    lines += [f"Luật phối hợp {n} ({status}; chưa backtest). Gồm các luật cơ sở (mỗi bước một "
                              "luật) và luật `correlation` ghép chúng theo thứ tự, cùng một tiến trình, trong "
                              "một khoảng thời gian:", "", "```yaml", _fence(rule.yaml.rstrip()), "```", ""]
                    lines += [f"- Lưu ý: {_md(w, 400)}" for w in rule.warnings]
                    if rule.warnings:
                        lines.append("")
            else:
                lines += [f"Không sinh được luật phối hợp: {_md(r.chains.skipped_reason)}", ""]
            if r.chains.errors:
                lines += ["Lý do các luật phối hợp bị từ chối khi sinh:", ""]
                lines += [f"- {_md(e, 500)}" for e in r.chains.errors] + [""]

    lines += ["## Giới hạn cần nhớ", "",
              "- Seed chỉ được chọn bởi các dấu hiệu đã lập trình sẵn; tấn công không có dấu hiệu đó sẽ không được phát hiện.",
              "- Kết luận do mô hình ngôn ngữ đưa ra và có thể sai; IoC đã được đối chiếu với dữ liệu nhưng cần người kiểm tra.",
              "- Luật Sigma (đơn và phối hợp) chỉ được kiểm tra cú pháp; hãy backtest trên log lành tính trước khi triển khai.",
              "- Luật phối hợp chỉ có ý nghĩa khi hệ thống phát hiện đích hỗ trợ correlation của Sigma; mô hình chuỗi ở đây chỉ gồm "
              "các sự kiện của MỘT tiến trình neo hoặc tiến trình con trực tiếp của nó."]
    return "\n".join(lines) + "\n"