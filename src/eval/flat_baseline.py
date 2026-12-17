r"""Đường cơ sở "log phẳng": AI chỉ thấy các sự kiện của CHÍNH tiến trình seed, không có đồ thị.

Mục đích: đo xem đồ thị tri thức có giúp ích không. Bản phẳng và bản đồ thị dùng CÙNG danh sách seed,
CÙNG mô hình, CÙNG prompt, CÙNG định dạng văn bản đầu vào (src.hunt.trace.TraceResult.to_prompt_text);
chỉ khác lượng ngữ cảnh quan hệ:

  | | Đồ thị | Log phẳng |
  | tiến trình tổ tiên / hậu duệ        | có (up/down bậc)       | KHÔNG |
  | hành vi của hậu duệ                 | có                     | KHÔNG |
  | FACTS liên tiến trình (renamed_copy, same_hash...) | có   | KHÔNG (một tiến trình thì không thể xảy ra) |
  | hành vi của chính seed trong cửa sổ | có                     | có (cùng cửa sổ, cùng cách gộp) |
  | trường Parent* của sự kiện tạo tiến trình | (là tổ tiên)     | có, vì chúng nằm ngay trong sự kiện Sysmon ID 1 |

Lưu ý khi đọc kết quả: danh sách seed vẫn do đồ thị chọn (seed provider dùng quan hệ). Thí nghiệm này
chỉ đo giai đoạn thẩm định và sinh luật, KHÔNG đo khả năng tìm seed.
"""
from dataclasses import replace
from datetime import timedelta
from typing import Dict, Iterable, List, Optional

from src.hunt.trace import Action, ProcInfo, TraceResult, _collapse
from src.ingest.schema import (DnsQuery, FileCreate, NetworkConnect, ProcessCreate, RegistryEvent,
                               SysmonEvent)


def _action_of(e: SysmonEvent) -> Optional[Action]:
    """Cùng quy ước đích và thuộc tính với src.graph.loader để văn bản giống hệt bản đồ thị."""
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
    """Dựng TraceResult chỉ gồm một tiến trình (seed) và hành vi của chính nó."""
    own = [e for e in events if e.process_key == seed_key]
    if not own:
        raise KeyError(f"Không có sự kiện nào của tiến trình: {seed_key}")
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
    """Có cùng giao diện `.trace(...)` với Tracer nên dùng được trong src.hunt.pipeline.hunt()."""

    def __init__(self, events: List[SysmonEvent], parent_fields: bool = True):
        self.events = events
        self.parent_fields = parent_fields

    def trace(self, seed_key: str, up: int = 0, down: int = 0, window_minutes: int = 30, **_ignored) -> TraceResult:
        return build_flat_trace(self.events, seed_key, window_minutes, parent_fields=self.parent_fields)


def load_flat_events(jsonl_path: str, drop_noise: bool = True) -> List[SysmonEvent]:
    from src.ingest.parser import iter_events
    return list(iter_events(jsonl_path, drop_noise=drop_noise))
