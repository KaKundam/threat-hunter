r"""Flat-log baseline: the AI only sees the events of the seed process ITSELF, no graph.

Purpose: measure whether the knowledge graph helps. The flat and the graph variants use the SAME
seeds, the SAME model, the SAME prompts and the SAME input text format
(src.hunt.trace.TraceResult.to_prompt_text); only the relational context differs:

  |                                            | Graph               | Flat log |
  | ancestor / descendant processes            | yes (up/down levels)| NO |
  | actions of descendants                     | yes                 | NO |
  | cross-process FACTS (renamed_copy, same_hash...) | yes           | NO (impossible with one process) |
  | single-process FACTS (location, system name)     | yes           | yes |
  | actions of the seed within the window      | yes                 | yes (same window, same merging) |
  | Parent* fields of the creation event       | (as the ancestor)   | yes, they are part of Sysmon Event ID 1 |

How to read the results: the seed list is still chosen with the graph (seed providers use
relations). This experiment measures the assessment and rule-generation stages only, NOT seeding.
"""
from dataclasses import replace
from datetime import timedelta
from typing import Dict, Iterable, List, Optional

from src.hunt.trace import Action, ProcInfo, TraceResult, _collapse
from src.ingest.schema import (DnsQuery, FileCreate, NetworkConnect, ProcessCreate, RegistryEvent,
                               SysmonEvent)


def _action_of(e: SysmonEvent) -> Optional[Action]:
    """Same target and property conventions as src.graph.loader, so the text matches the graph variant."""
    if isinstance(e, NetworkConnect):
        return Action(e.ts, e.process_key, "CONNECTS_TO", "IP", e.dst_ip,
                      {"dst_port": e.dst_port, "protocol": e.protocol, "initiated": e.initiated})
    if isinstance(e, FileCreate):
        return Action(e.ts, e.process_key, "CREATES_FILE", "File", e.target_filename, {})
    if isinstance(e, RegistryEvent):
        return Action(e.ts, e.process_key, "MODIFIES_REGISTRY", "RegistryKey", e.target_object,
                      {"event_type": e.event_type, "details": e.details, "new_name": e.new_name})
    if isinstance(e, DnsQuery):
        return Action(e.ts, e.process_key, "QUERIES_DNS", "Domain", e.domain,
                      {"status": e.query_status, "results": e.query_results})
    return None


def build_flat_trace(events: Iterable[SysmonEvent], seed_key: str, window_minutes: int = 30,
                     max_actions: int = 150, parent_fields: bool = True) -> TraceResult:
    """Build a TraceResult holding only the seed process and its own actions."""
    own = [e for e in events if e.process_key == seed_key]
    if not own:
        raise KeyError(f"No events for process: {seed_key}")
    created = next((e for e in own if isinstance(e, ProcessCreate)), None)
    first = created or own[0]
    proc = ProcInfo(key=seed_key, name=first.process_name, image=first.image, user=first.user,
                    pid=first.process_id, depth=0, stub=created is None)
    if created:
        proc = replace(proc, command_line=created.command_line, integrity=created.integrity_level,
                       sha256=created.sha256, start_time=created.ts)
        if parent_fields:
            proc.parent_fields = f"ParentImage={created.parent_image} ParentCommandLine={created.parent_command_line}"
    start = proc.start_time
    t_to = start + timedelta(minutes=window_minutes) if (start and window_minutes) else None

    actions = []
    for e in sorted(own, key=lambda x: x.ts):
        a = _action_of(e)
        if a is None or (start and e.ts < start) or (t_to and e.ts > t_to):
            continue
        a.details = {k: v for k, v in a.details.items() if v is not None}
        actions.append(a)
    merged = _collapse(actions)
    return TraceResult(seed_key=seed_key, processes=[proc], actions=merged[:max_actions],
                       window_from=start, window_to=t_to, truncated_actions=len(merged) > max_actions)


class FlatTracer:
    """Same `.trace(...)` interface as Tracer, so it plugs into src.hunt.pipeline.hunt()."""

    def __init__(self, events: List[SysmonEvent], parent_fields: bool = True):
        self.events = events
        self.parent_fields = parent_fields

    def trace(self, seed_key: str, up: int = 0, down: int = 0, window_minutes: int = 30, **_ignored) -> TraceResult:
        return build_flat_trace(self.events, seed_key, window_minutes, parent_fields=self.parent_fields)


def load_flat_events(jsonl_path: str, drop_noise: bool = True) -> List[SysmonEvent]:
    from src.ingest.parser import iter_events
    return list(iter_events(jsonl_path, drop_noise=drop_noise))
