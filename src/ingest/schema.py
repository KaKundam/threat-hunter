"""Normalized data model for the supported Sysmon events.

Raw event (JSON exported from evtx) -> these models -> nodes/edges in Neo4j.
Every identity key is prefixed with the host name so that hosts never collide.
"""
import ntpath
from datetime import datetime
from typing import Literal, Optional, Union

from pydantic import BaseModel, ConfigDict


class BaseEvent(BaseModel):
    """Common fields: which process acted, on which host, and when."""

    model_config = ConfigDict(extra="ignore")

    host: str
    record_id: int
    ts: datetime  # UtcTime from EventData: when the action happened (UTC)
    process_guid: str
    process_id: int
    image: str
    user: Optional[str] = None

    @property
    def eid(self) -> str:
        """Unique event id; re-loading the same file never creates duplicate edges."""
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


class RegistryEvent(BaseEvent):  # Event ID 12 (create/delete), 13 (set value), 14 (rename)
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
