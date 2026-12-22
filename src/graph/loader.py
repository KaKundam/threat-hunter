"""Load normalized Sysmon events into Neo4j (property graph).

Nodes: Process, File, RegistryKey, IP, Domain
Edges: SPAWNS, CONNECTS_TO, CREATES_FILE, MODIFIES_REGISTRY, QUERIES_DNS

Principles:
- Loading the same file again creates no duplicates (MERGE on node key / on the event's eid).
- A process without an Event ID 1 (started before Sysmon was running, or the parent of the
  first logged process) is created as a "stub" (stub = true) and completed later if its
  creation event shows up.
- No Host node: a hub node linked to every process would create fake shortcuts in path
  queries. The host name is stored in the `host` property of each node.
"""
import logging
from collections import Counter, defaultdict
from typing import Dict, Iterable, List

from neo4j import GraphDatabase

from src.ingest.schema import (
    DnsQuery,
    FileCreate,
    NetworkConnect,
    ProcessCreate,
    RegistryEvent,
    SysmonEvent,
)

log = logging.getLogger(__name__)

SCHEMA_STATEMENTS = [
    "CREATE CONSTRAINT process_key IF NOT EXISTS FOR (n:Process) REQUIRE n.key IS UNIQUE",
    "CREATE CONSTRAINT file_key IF NOT EXISTS FOR (n:File) REQUIRE n.key IS UNIQUE",
    "CREATE CONSTRAINT registry_key IF NOT EXISTS FOR (n:RegistryKey) REQUIRE n.key IS UNIQUE",
    "CREATE CONSTRAINT ip_address IF NOT EXISTS FOR (n:IP) REQUIRE n.address IS UNIQUE",
    "CREATE CONSTRAINT domain_name IF NOT EXISTS FOR (n:Domain) REQUIRE n.name IS UNIQUE",
    "CREATE INDEX process_name IF NOT EXISTS FOR (n:Process) ON (n.name)",
    "CREATE INDEX process_start IF NOT EXISTS FOR (n:Process) ON (n.start_time)",
]

# Acting process without an Event ID 1 -> create a stub node; never overwrite a real node.
_ACTOR = """
MERGE (p:Process {key: r.key})
  ON CREATE SET p.guid = r.guid, p.pid = r.pid, p.image = r.image, p.name = r.name,
                p.user = r.user, p.host = r.host, p.stub = true
"""

_CYPHER = {
    "process": """
UNWIND $rows AS r
MERGE (p:Process {key: r.key})
SET p.guid = r.guid, p.pid = r.pid, p.image = r.image, p.name = r.name,
    p.user = r.user, p.host = r.host, p.command_line = r.command_line,
    p.current_directory = r.cwd, p.integrity = r.integrity, p.sha256 = r.sha256,
    p.start_time = r.ts, p.stub = false
MERGE (pp:Process {key: r.parent_key})
  ON CREATE SET pp.guid = r.parent_guid, pp.pid = r.parent_pid, pp.image = r.parent_image,
                pp.name = r.parent_name, pp.command_line = r.parent_command_line,
                pp.host = r.host, pp.stub = true
MERGE (pp)-[s:SPAWNS]->(p)
SET s.ts = r.ts
""",
    "network": f"""
UNWIND $rows AS r
{_ACTOR}
MERGE (ip:IP {{address: r.dst_ip}})
MERGE (p)-[c:CONNECTS_TO {{eid: r.eid}}]->(ip)
SET c.ts = r.ts, c.dst_port = r.dst_port, c.protocol = r.protocol,
    c.initiated = r.initiated, c.src_ip = r.src_ip, c.src_port = r.src_port,
    c.dst_hostname = r.dst_hostname
""",
    "file": f"""
UNWIND $rows AS r
{_ACTOR}
MERGE (f:File {{key: r.file_key}})
  ON CREATE SET f.path = r.path, f.name = r.fname, f.host = r.host
MERGE (p)-[c:CREATES_FILE {{eid: r.eid}}]->(f)
SET c.ts = r.ts
""",
    "registry": f"""
UNWIND $rows AS r
{_ACTOR}
MERGE (k:RegistryKey {{key: r.reg_key}})
  ON CREATE SET k.path = r.path, k.host = r.host
MERGE (p)-[m:MODIFIES_REGISTRY {{eid: r.eid}}]->(k)
SET m.ts = r.ts, m.event_id = r.event_id, m.event_type = r.event_type,
    m.details = r.details, m.new_name = r.new_name
""",
    "dns": f"""
UNWIND $rows AS r
{_ACTOR}
MERGE (d:Domain {{name: r.domain}})
MERGE (p)-[q:QUERIES_DNS {{eid: r.eid}}]->(d)
SET q.ts = r.ts, q.status = r.status, q.results = r.results
""",
}

_KIND = {1: "process", 3: "network", 11: "file", 12: "registry", 13: "registry",
         14: "registry", 22: "dns"}
# Load processes first so that fewer stub nodes are needed.
_ORDER = ["process", "network", "file", "registry", "dns"]


def _actor(e: SysmonEvent) -> dict:
    return {"key": e.process_key, "guid": e.process_guid, "pid": e.process_id,
            "image": e.image, "name": e.process_name, "user": e.user,
            "host": e.host, "eid": e.eid, "ts": e.ts}


def _row_process(e: ProcessCreate) -> dict:
    return {**_actor(e), "command_line": e.command_line, "cwd": e.current_directory,
            "integrity": e.integrity_level, "sha256": e.sha256,
            "parent_key": e.parent_key, "parent_guid": e.parent_guid,
            "parent_pid": e.parent_process_id, "parent_image": e.parent_image,
            "parent_name": e.parent_name, "parent_command_line": e.parent_command_line}


def _row_network(e: NetworkConnect) -> dict:
    return {**_actor(e), "dst_ip": e.dst_ip, "dst_port": e.dst_port,
            "protocol": e.protocol, "initiated": e.initiated, "src_ip": e.src_ip,
            "src_port": e.src_port, "dst_hostname": e.dst_hostname}


def _row_file(e: FileCreate) -> dict:
    return {**_actor(e), "file_key": e.file_key, "path": e.target_filename,
            "fname": e.file_name}


def _row_registry(e: RegistryEvent) -> dict:
    return {**_actor(e), "reg_key": e.registry_key, "path": e.target_object,
            "event_id": e.event_id, "event_type": e.event_type,
            "details": e.details[:500] if e.details else None, "new_name": e.new_name}


def _row_dns(e: DnsQuery) -> dict:
    return {**_actor(e), "domain": e.domain, "status": e.query_status,
            "results": e.query_results[:500] if e.query_results else None}


_ROW = {"process": _row_process, "network": _row_network, "file": _row_file,
        "registry": _row_registry, "dns": _row_dns}


class GraphLoader:
    def __init__(self, uri: str, user: str, password: str):
        self.driver = GraphDatabase.driver(uri, auth=(user, password))

    def close(self) -> None:
        self.driver.close()

    def init_schema(self) -> None:
        self.driver.verify_connectivity()
        with self.driver.session() as session:
            for statement in SCHEMA_STATEMENTS:
                session.run(statement).consume()

    def wipe(self) -> None:
        """Delete the whole graph. Development use only, on small graphs."""
        with self.driver.session() as session:
            session.run("MATCH (n) DETACH DELETE n").consume()

    def load(self, events: Iterable[SysmonEvent], batch_size: int = 1000) -> Counter:
        """Load in batches; returns the number of loaded events per kind (process/network/...)."""
        buffers: Dict[str, List[dict]] = defaultdict(list)
        loaded: Counter = Counter()
        pending = 0
        for event in events:
            kind = _KIND[event.event_id]
            buffers[kind].append(_ROW[kind](event))
            pending += 1
            if pending >= batch_size:
                self._flush(buffers, loaded)
                pending = 0
        self._flush(buffers, loaded)
        return loaded

    def _flush(self, buffers: Dict[str, List[dict]], loaded: Counter) -> None:
        with self.driver.session() as session:
            for kind in _ORDER:
                rows = buffers.get(kind)
                if not rows:
                    continue
                session.execute_write(
                    lambda tx, q=_CYPHER[kind], r=list(rows): tx.run(q, rows=r).consume()
                )
                loaded[kind] += len(rows)
                rows.clear()
