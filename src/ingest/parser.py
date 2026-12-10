"""Đọc file jsonl (xuất từ evtx) và chuyển thành các sự kiện đã chuẩn hóa."""
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional, Tuple

from src.ingest.schema import (
    DnsQuery,
    FileCreate,
    NetworkConnect,
    ProcessCreate,
    RegistryEvent,
    SysmonEvent,
)


@dataclass
class ParseStats:
    """Thống kê để báo cáo và để đo tỷ lệ nén sau này (đếm TRƯỚC khi lọc nhiễu)."""

    read: int = 0
    parsed: Counter = field(default_factory=Counter)          # theo Event ID
    unsupported: Counter = field(default_factory=Counter)     # Event ID chưa hỗ trợ
    dropped_noise: Counter = field(default_factory=Counter)   # bị lọc nhiễu
    error_count: int = 0
    errors: List[Tuple[int, str]] = field(default_factory=list)  # giữ tối đa 20 lỗi đầu

    def add_error(self, line_no: int, exc: Exception) -> None:
        self.error_count += 1
        if len(self.errors) < 20:
            self.errors.append((line_no, f"{type(exc).__name__}: {exc}"))


# ---------------------------------------------------------------- tiện ích

def _clean(value: Any) -> Any:
    """Sysmon dùng '-' cho giá trị rỗng; đổi về None."""
    if isinstance(value, str):
        value = value.strip()
        return None if value in ("", "-") else value
    return value


def _s(value: Any) -> Optional[str]:
    return None if value is None else str(value)


def _event_id(system: Dict[str, Any]) -> int:
    value = system.get("EventID")
    if isinstance(value, dict):  # một số bản xuất: {"#attributes": ..., "#text": 1}
        value = value.get("#text")
    return int(value)


_FRACTION = re.compile(r"(\.\d{6})\d+")


def _parse_ts(data: Dict[str, Any], system: Dict[str, Any]) -> datetime:
    """Ưu tiên UtcTime (lúc hành vi xảy ra), không dùng SystemTime (lúc ghi log)."""
    utc = data.get("UtcTime")
    if utc:
        for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
            try:
                return datetime.strptime(utc, fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    system_time = system["TimeCreated"]["#attributes"]["SystemTime"]
    system_time = _FRACTION.sub(r"\1", system_time).replace("Z", "+00:00")
    return datetime.fromisoformat(system_time)


def _sha256(hashes: Optional[str]) -> Optional[str]:
    if not hashes:
        return None
    for part in hashes.split(","):
        name, _, value = part.partition("=")
        if name.strip().upper() == "SHA256":
            return value.strip().lower()
    return None


# ------------------------------------------------------- bộ dựng theo Event ID

def _build_process_create(base: dict, d: dict) -> ProcessCreate:
    return ProcessCreate(
        **base,
        command_line=d.get("CommandLine"),
        current_directory=d.get("CurrentDirectory"),
        integrity_level=d.get("IntegrityLevel"),
        sha256=_sha256(d.get("Hashes")),
        parent_guid=d["ParentProcessGuid"],
        parent_process_id=d.get("ParentProcessId"),
        parent_image=d.get("ParentImage"),
        parent_command_line=d.get("ParentCommandLine"),
    )


def _build_network(base: dict, d: dict) -> NetworkConnect:
    return NetworkConnect(
        **base,
        protocol=d.get("Protocol"),
        initiated=d.get("Initiated"),
        src_ip=d.get("SourceIp"),
        src_port=d.get("SourcePort"),
        dst_ip=d["DestinationIp"],
        dst_port=d.get("DestinationPort"),
        dst_hostname=d.get("DestinationHostname"),
    )


def _build_file(base: dict, d: dict) -> FileCreate:
    return FileCreate(**base, target_filename=d["TargetFilename"])


def _registry_builder(event_id: int):
    def build(base: dict, d: dict) -> RegistryEvent:
        return RegistryEvent(
            **base,
            event_id=event_id,
            event_type=d.get("EventType"),
            target_object=d["TargetObject"],
            details=_s(d.get("Details")),
            new_name=d.get("NewName"),
        )

    return build


def _build_dns(base: dict, d: dict) -> DnsQuery:
    return DnsQuery(
        **base,
        query_name=d["QueryName"],
        query_status=_s(d.get("QueryStatus")),
        query_results=_s(d.get("QueryResults")),
    )


_BUILDERS = {
    1: _build_process_create,
    3: _build_network,
    11: _build_file,
    12: _registry_builder(12),
    13: _registry_builder(13),
    14: _registry_builder(14),
    22: _build_dns,
}


# ------------------------------------------------------------ API chính

def parse_event(raw: dict, stats: Optional[ParseStats] = None) -> Optional[SysmonEvent]:
    """Một sự kiện thô -> model chuẩn hóa; trả None nếu Event ID chưa hỗ trợ.

    Ném KeyError/ValueError nếu sự kiện thiếu trường bắt buộc.
    """
    event = raw.get("Event", raw)
    system = event["System"]
    event_id = _event_id(system)
    builder = _BUILDERS.get(event_id)
    if builder is None:
        if stats is not None:
            stats.unsupported[event_id] += 1
        return None

    data = {k: _clean(v) for k, v in (event.get("EventData") or {}).items()}
    base = {
        "host": system["Computer"],
        "record_id": system["EventRecordID"],
        "ts": _parse_ts(data, system),
        "process_guid": data["ProcessGuid"],
        "process_id": data["ProcessId"],
        "image": data["Image"],
        "user": data.get("User"),
    }
    return builder(base, data)


# Nhiễu Registry quan sát được: tiến trình System (PID 4) ghi khóa DeviceClasses
# liên tục khi thiết bị thay đổi. Chỉnh danh sách này sau khi xem thống kê thực tế.
_NOISE_REGISTRY = re.compile(r"\\DeviceClasses\\", re.IGNORECASE)


def is_noise(event: SysmonEvent) -> bool:
    if isinstance(event, RegistryEvent):
        return event.image == "System" or bool(_NOISE_REGISTRY.search(event.target_object))
    return False


def iter_events(
    path: str,
    stats: Optional[ParseStats] = None,
    drop_noise: bool = False,
) -> Iterator[SysmonEvent]:
    """Đọc từng dòng jsonl, sinh ra sự kiện chuẩn hóa. Dòng lỗi được đếm, không làm dừng."""
    stats = stats if stats is not None else ParseStats()
    with open(path, encoding="utf-8") as f:
        for line_no, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            stats.read += 1
            try:
                event = parse_event(json.loads(line), stats)
            except (KeyError, ValueError, TypeError, AttributeError) as exc:
                stats.add_error(line_no, exc)
                continue
            if event is None:
                continue
            stats.parsed[event.event_id] += 1
            if drop_noise and is_noise(event):
                stats.dropped_noise[event.event_id] += 1
                continue
            yield event
