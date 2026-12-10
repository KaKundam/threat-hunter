"""Nạp log vào Neo4j bằng một hàm: nhận file .evtx hoặc .jsonl.

- .evtx : tự đổi sang .jsonl (cần thư viện evtx và src/ingest/evtx_to_jsonl.py), bỏ qua nếu file
          .jsonl cùng tên đã có và mới hơn.
- .jsonl: dùng trực tiếp.
Nạp lặp lại cùng một log không tạo dữ liệu trùng.
"""
import os
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Optional, Tuple


@dataclass
class IngestResult:
    jsonl_path: str
    converted: bool
    read: int = 0
    parsed: int = 0
    loaded: int = 0
    dropped_noise: int = 0
    errors: int = 0
    seconds: float = 0.0
    loaded_by_kind: Dict[str, int] = field(default_factory=dict)


def ensure_jsonl(path: str, convert: Optional[Callable[[str, str], Any]] = None) -> Tuple[str, bool]:
    """Trả về (đường dẫn jsonl, đã chuyển đổi hay chưa)."""
    lower = path.lower()
    if lower.endswith(".jsonl"):
        return path, False
    if not lower.endswith(".evtx"):
        raise ValueError("Chỉ hỗ trợ file .evtx hoặc .jsonl")

    target = os.path.splitext(path)[0] + ".jsonl"
    if os.path.exists(target) and os.path.getmtime(target) >= os.path.getmtime(path):
        return target, False
    if convert is None:
        try:
            from src.ingest.evtx_to_jsonl import convert as default_convert
        except ImportError as exc:
            raise RuntimeError(
                "Không đổi được .evtx sang .jsonl: thiếu src/ingest/evtx_to_jsonl.py hoặc "
                "thư viện evtx (pip install evtx)") from exc
        convert = default_convert
    convert(path, target)
    return target, True


def _default_parse(path: str, drop_noise: bool):
    from src.ingest.parser import ParseStats, iter_events

    stats = ParseStats()
    return iter_events(path, stats, drop_noise), stats


def ingest_log(path: str, loader, drop_noise: bool = True, wipe: bool = False,
               batch_size: int = 1000, convert=None, parse=None) -> IngestResult:
    """Đổi định dạng (nếu cần) rồi nạp vào Neo4j qua `loader` (src.graph.loader.GraphLoader)."""
    jsonl_path, converted = ensure_jsonl(path, convert)
    parse = parse or _default_parse

    start = time.time()
    loader.init_schema()
    if wipe:
        loader.wipe()
    events, stats = parse(jsonl_path, drop_noise)
    loaded = loader.load(events, batch_size)       # tiêu thụ hết `events`, nên stats đã đầy đủ

    return IngestResult(
        jsonl_path=jsonl_path, converted=converted,
        read=stats.read, parsed=sum(stats.parsed.values()), loaded=sum(loaded.values()),
        dropped_noise=sum(stats.dropped_noise.values()), errors=stats.error_count,
        seconds=time.time() - start, loaded_by_kind=dict(loaded))