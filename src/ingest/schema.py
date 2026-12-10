"""Mô hình dữ liệu chuẩn hóa cho các sự kiện Sysmon được hỗ trợ.

Sự kiện thô (JSON xuất từ evtx) -> các model này -> nút/cạnh trong Neo4j.
Mọi khóa định danh đều có tiền tố tên máy (host) để không nhầm lẫn giữa các máy.
"""
import ntpath
from datetime import datetime
from typing import Literal, Optional, Union

from pydantic import BaseModel, ConfigDict


class BaseEvent(BaseModel):
    """Các trường chung: tiến trình nào thực hiện hành vi, trên máy nào, lúc nào."""

    model_config = ConfigDict(extra="ignore")

    host: str
    record_id: int
    ts: datetime  # UtcTime trong EventData: thời điểm hành vi xảy ra (UTC)
    process_guid: str
    process_id: int
    image: str
    user: Optional[str] = None

    @property
    def eid(self) -> str:
        """Định danh duy nhất của sự kiện; nạp lại cùng file không tạo cạnh trùng."""
        return f"{self.host}:{self.record_id}"

    @property
    def process_key(self) -> str:
        return f"{self.host}|{self.process_guid}"

    @property
    def process_name(self) -> str:
        return ntpath.basename(self.image).lower()


class ProcessCreate(BaseEvent):  # Event ID 1
    event_id: Literal[1] = 1
    command_line: Optional[str] = None
    current_directory: Optional[str] = None
    integrity_level: Optional[str] = None
    sha256: Optional[str] = None
    parent_guid: str
    parent_process_id: Optional[int] = None
    parent_image: Optional[str] = None
    parent_command_line: Optional[str] = None

    @property
    def parent_key(self) -> str:
        return f"{self.host}|{self.parent_guid}"

    @property
    def parent_name(self) -> Optional[str]:
        return ntpath.basename(self.parent_image).lower() if self.parent_image else None


class NetworkConnect(BaseEvent):  # Event ID 3
    event_id: Literal[3] = 3
    protocol: Optional[str] = None
    initiated: Optional[bool] = None
    src_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_ip: str
    dst_port: Optional[int] = None
    dst_hostname: Optional[str] = None


class FileCreate(BaseEvent):  # Event ID 11
    event_id: Literal[11] = 11
    target_filename: str

    @property
    def file_key(self) -> str:
        return f"{self.host}|{self.target_filename.lower()}"

    @property
    def file_name(self) -> str:
        return ntpath.basename(self.target_filename).lower()


class RegistryEvent(BaseEvent):  # Event ID 12 (tạo/xóa), 13 (ghi giá trị), 14 (đổi tên)
    event_id: Literal[12, 13, 14]
    event_type: Optional[str] = None
    target_object: str
    details: Optional[str] = None
    new_name: Optional[str] = None

    @property
    def registry_key(self) -> str:
        return f"{self.host}|{self.target_object.lower()}"


class DnsQuery(BaseEvent):  # Event ID 22
    event_id: Literal[22] = 22
    query_name: str
    query_status: Optional[str] = None
    query_results: Optional[str] = None

    @property
    def domain(self) -> str:
        return self.query_name.lower().rstrip(".")


SysmonEvent = Union[ProcessCreate, NetworkConnect, FileCreate, RegistryEvent, DnsQuery]
