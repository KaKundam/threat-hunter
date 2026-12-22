"""Load a log into Neo4j with one call: accepts an .evtx or a .jsonl file.

- .evtx : converted to .jsonl automatically (needs the evtx package and src/ingest/evtx_to_jsonl.py);
          skipped when a .jsonl with the same name already exists and is newer.
- .jsonl: used as is.
Loading the same log again creates no duplicate data.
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
    """Returns (JSONL path, whether a conversion happened)."""
    lower = path.lower()
    if lower.endswith(".jsonl"):
        return path, False
    if not lower.endswith(".evtx"):
        raise ValueError("Only .evtx and .jsonl files are supported")

    target = os.path.splitext(path)[0] + ".jsonl"
    if os.path.exists(target) and os.path.getmtime(target) >= os.path.getmtime(path):
        return target, False
    if convert is None:
        try:
            from src.ingest.evtx_to_jsonl import convert as default_convert
        except ImportError as exc:
            raise RuntimeError(
                "Cannot convert .evtx to .jsonl: src/ingest/evtx_to_jsonl.py or the evtx package "
                "is missing (pip install evtx)") from exc
        convert = default_convert
    convert(path, target)
    return target, True


def _default_parse(path: str, drop_noise: bool):
    from src.ingest.parser import ParseStats, iter_events

    stats = ParseStats()
    return iter_events(path, stats, drop_noise), stats


def ingest_log(path: str, loader, drop_noise: bool = True, wipe: bool = False,
               batch_size: int = 1000, convert=None, parse=None) -> IngestResult:
    """Convert if needed, then load into Neo4j through `loader` (src.graph.loader.GraphLoader)."""
    jsonl_path, converted = ensure_jsonl(path, convert)
    parse = parse or _default_parse

    start = time.time()
    loader.init_schema()
    if wipe:
        loader.wipe()
    events, stats = parse(jsonl_path, drop_noise)
    loaded = loader.load(events, batch_size)       # consumes `events`, so stats are complete afterwards

    return IngestResult(
        jsonl_path=jsonl_path, converted=converted,
        read=stats.read, parsed=sum(stats.parsed.values()), loaded=sum(loaded.values()),
        dropped_noise=sum(stats.dropped_noise.values()), errors=stats.error_count,
        seconds=time.time() - start, loaded_by_kind=dict(loaded))
