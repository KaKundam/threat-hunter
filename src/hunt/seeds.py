"""Tự tìm "seed" đáng ngờ trên đồ thị Neo4j (không cần biết trước tên tiến trình).

Mỗi "seed provider" là một luật đơn giản tìm một kiểu dấu hiệu:
    renamed_copy                 cùng sha256 với tiến trình hệ thống hợp lệ nhưng khác tên        (5 điểm)
    system_name_wrong_path       tên giống tiến trình hệ thống nhưng chạy ngoài thư mục hệ thống   (5)
    persistence_by_lolbin        ghi khóa Run/Winlogon/IFEO bằng reg.exe, powershell.exe...        (4)
    same_hash_different_names    cùng sha256, khác tên, không xác định được bản hợp lệ             (3)
    risky_location               chạy từ Temp / Downloads / Public / Recycle Bin                   (3)
    network_from_risky_location  tiến trình ở vị trí rủi ro có kết nối mạng (cộng thêm)             (2)
    persistence_other            tiến trình khác ghi khóa duy trì quyền truy cập                   (1)

Điểm các dấu hiệu của một tiến trình được cộng lại. Chỉ seed đạt điểm tối thiểu (mặc định 4) mới
được giữ, nên một dấu hiệu yếu đơn lẻ (ví dụ chỉ chạy từ Temp) không đủ. Các seed thuộc cùng một
chuỗi cha-con được gộp lại, mỗi chuỗi chỉ giữ seed điểm cao nhất.

GIỚI HẠN: chỉ phát hiện được những gì các luật trên mô tả. Một tấn công không có dấu hiệu nào trong
số đó (ví dụ chỉ dùng công cụ hợp lệ theo cách bình thường) sẽ không được chọn làm seed.

Chạy thử (từ thư mục gốc dự án, trong .venv):
    python -m src.hunt.seeds                 # các seed đạt điểm tối thiểu
    python -m src.hunt.seeds --min-score 1   # xem cả những dấu hiệu yếu
"""
import argparse
import os
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from src.hunt.knowledge import (
    LOLBIN_WRITERS,
    PERSISTENCE_KEY_FRAGMENTS,
    RISKY_LOCATION_FRAGMENTS,
    SYSTEM_BINARIES,
    is_legit_system_binary,
    system_name_outside_system_dir,
    user_writable_location,
)

WEIGHTS = {
    "renamed_copy": 5,
    "system_name_wrong_path": 5,
    "persistence_by_lolbin": 4,
    "same_hash_different_names": 3,
    "risky_location": 3,
    "network_from_risky_location": 2,
    "persistence_other": 1,
}

_PROC_RETURN = ("p.key AS key, p.name AS name, p.image AS image, p.start_time AS start_time, "
                "p.stub AS stub")

Hit = Tuple[dict, str, str]  # (dòng dữ liệu của tiến trình, loại dấu hiệu, mô tả)


@dataclass
class SeedCandidate:
    key: str
    name: Optional[str] = None
    image: Optional[str] = None
    start_time: Any = None
    score: int = 0
    reasons: List[str] = field(default_factory=list)
    kinds: Set[str] = field(default_factory=set)
    members: List[str] = field(default_factory=list)   # key các seed khác cùng chuỗi đã gộp vào đây

    def add(self, kind: str, text: str) -> None:
        if kind in self.kinds:                          # mỗi loại dấu hiệu chỉ tính điểm một lần
            return
        self.kinds.add(kind)
        self.score += WEIGHTS[kind]
        self.reasons.append(f"[{kind}] {text}")


# ------------------------------------------------------------ các seed provider (logic thuần)

def risky_location_hits(rows: Iterable[dict]) -> List[Hit]:
    hits: List[Hit] = []
    for row in rows:
        location = user_writable_location(row.get("image"))
        if location:
            hits.append((row, "risky_location", f"chạy từ thư mục {location}"))
    return hits


def system_name_hits(rows: Iterable[dict]) -> List[Hit]:
    return [(row, "system_name_wrong_path",
             "mang tên tiến trình hệ thống nhưng chạy ngoài thư mục hệ thống")
            for row in rows if system_name_outside_system_dir(row.get("image"))]


def hash_group_hits(groups: Iterable[dict]) -> List[Hit]:
    """Mỗi nhóm = các tiến trình cùng sha256 nhưng khác tên."""
    hits: List[Hit] = []
    for group in groups:
        procs = group.get("procs") or []
        legit = [p for p in procs if p.get("image") and is_legit_system_binary(p["image"])]
        legit_names = {(p.get("name") or "").lower() for p in legit}
        copies = [p for p in procs if (p.get("name") or "").lower() not in legit_names]
        if legit and copies:
            for proc in copies:
                hits.append((proc, "renamed_copy",
                             f"cùng sha256 với {legit[0].get('name')} hợp lệ nhưng mang tên khác"))
        else:
            for proc in procs:
                hits.append((proc, "same_hash_different_names", "cùng sha256 với tiến trình khác tên"))
    return hits


def persistence_hits(rows: Iterable[dict]) -> List[Hit]:
    """Mỗi dòng = một lần ghi khóa duy trì quyền truy cập (đã kèm reg_path)."""
    hits: List[Hit] = []
    for row in rows:
        lolbin = (row.get("name") or "").lower() in LOLBIN_WRITERS
        tail = (row.get("reg_path") or "")[-70:]
        hits.append((row, "persistence_by_lolbin" if lolbin else "persistence_other",
                     f"ghi khóa duy trì quyền truy cập ...{tail}"))
    return hits


def merge_hits(hits: Iterable[Hit]) -> Dict[str, SeedCandidate]:
    candidates: Dict[str, SeedCandidate] = {}
    for row, kind, text in hits:
        candidate = candidates.setdefault(row["key"], SeedCandidate(
            key=row["key"], name=row.get("name"), image=row.get("image"),
            start_time=row.get("start_time")))
        candidate.add(kind, text)
    return candidates


def group_candidates(candidates: List[SeedCandidate], pairs: Iterable[Tuple[str, str]]) -> List[SeedCandidate]:
    """Gộp các seed có quan hệ tổ tiên - hậu duệ; mỗi nhóm giữ seed điểm cao nhất."""
    parent = {c.key: c.key for c in candidates}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for a, b in pairs:
        if a in parent and b in parent:
            parent[find(a)] = find(b)

    components: Dict[str, List[SeedCandidate]] = {}
    for candidate in candidates:
        components.setdefault(find(candidate.key), []).append(candidate)

    representatives: List[SeedCandidate] = []
    for members in components.values():
        members.sort(key=lambda c: (-c.score, str(c.start_time)))
        best = members[0]
        best.members = [m.key for m in members[1:]]
        representatives.append(best)
    return sorted(representatives, key=lambda c: (-c.score, str(c.start_time)))


# ------------------------------------------------------------ truy vấn Neo4j

_Q_LOCATION = (f"MATCH (p:Process) WHERE any(f IN $fragments WHERE toLower(p.image) CONTAINS f) "
               f"RETURN {_PROC_RETURN}")
_Q_SYSTEM_NAMES = (f"MATCH (p:Process) WHERE p.name IN $names AND p.image IS NOT NULL "
                   f"RETURN {_PROC_RETURN}")
_Q_HASHES = """
MATCH (p:Process) WHERE p.sha256 IS NOT NULL
WITH p.sha256 AS sha, collect(DISTINCT p.name) AS names,
     collect({key: p.key, name: p.name, image: p.image, start_time: p.start_time}) AS procs
WHERE size(names) > 1
RETURN sha, procs
"""
_Q_PERSISTENCE = f"""
MATCH (p:Process)-[m:MODIFIES_REGISTRY]->(k:RegistryKey)
WHERE m.event_type IN ['SetValue', 'CreateKey']
  AND any(f IN $fragments WHERE toLower(k.path) CONTAINS f)
RETURN {_PROC_RETURN}, k.path AS reg_path
"""
_Q_NETWORK = "MATCH (p:Process)-[c:CONNECTS_TO]->() WHERE p.key IN $keys RETURN p.key AS key, count(c) AS n"
_Q_PAIRS = ("MATCH (a:Process)-[:SPAWNS*1..5]->(b:Process) WHERE a.key IN $keys AND b.key IN $keys "
            "RETURN a.key AS a, b.key AS b")


def find_seeds(tracer, min_score: int = 4, max_seeds: int = 10) -> List[SeedCandidate]:
    """Chạy mọi seed provider trên đồ thị. `tracer` là đối tượng src.hunt.trace.Tracer."""
    run = tracer._run
    hits: List[Hit] = []
    hits += risky_location_hits(run(_Q_LOCATION, fragments=list(RISKY_LOCATION_FRAGMENTS)))
    hits += system_name_hits(run(_Q_SYSTEM_NAMES, names=sorted(SYSTEM_BINARIES)))
    hits += hash_group_hits(run(_Q_HASHES))
    hits += persistence_hits(run(_Q_PERSISTENCE, fragments=list(PERSISTENCE_KEY_FRAGMENTS)))
    candidates = merge_hits(hits)

    risky = [k for k, c in candidates.items() if "risky_location" in c.kinds]
    if risky:
        for row in run(_Q_NETWORK, keys=risky):
            if row.get("n"):
                candidates[row["key"]].add("network_from_risky_location", f"có {row['n']} kết nối mạng")

    kept = [c for c in candidates.values() if c.score >= min_score]
    if len(kept) > 1:
        pairs = [(r["a"], r["b"]) for r in run(_Q_PAIRS, keys=[c.key for c in kept])]
        kept = group_candidates(kept, pairs)
    else:
        kept.sort(key=lambda c: (-c.score, str(c.start_time)))
    return kept[:max_seeds]


# ------------------------------------------------------------ dòng lệnh

def main() -> None:
    from dotenv import load_dotenv

    from src.hunt.trace import Tracer

    ap = argparse.ArgumentParser(description="Tự tìm seed đáng ngờ trên đồ thị Neo4j")
    ap.add_argument("--min-score", type=int, default=4, help="điểm tối thiểu để giữ seed (mặc định 4)")
    ap.add_argument("--max-seeds", type=int, default=10)
    args = ap.parse_args()

    load_dotenv()
    tracer = Tracer(os.environ["NEO4J_URI"], os.environ["NEO4J_USER"], os.environ["NEO4J_PASSWORD"])
    try:
        seeds = find_seeds(tracer, args.min_score, args.max_seeds)
    finally:
        tracer.close()

    if not seeds:
        print(f"Không có seed nào đạt {args.min_score} điểm. Thử --min-score thấp hơn để xem dấu hiệu yếu.")
        return
    print(f"Tìm thấy {len(seeds)} chuỗi đáng ngờ (điểm tối thiểu {args.min_score}):\n")
    for rank, seed in enumerate(seeds, 1):
        extra = f"  (+{len(seed.members)} seed cùng chuỗi)" if seed.members else ""
        print(f"#{rank}  điểm {seed.score:>2}  {seed.name}  {seed.start_time}{extra}")
        print(f"     key: {seed.key}")
        for reason in seed.reasons:
            print(f"     {reason}")
        print()


if __name__ == "__main__":
    main()