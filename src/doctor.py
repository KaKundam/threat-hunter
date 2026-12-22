"""Environment check: run this first when something does not work.

    python -m src.doctor            # Python, packages, .env, Neo4j connection
    python -m src.doctor --gemini   # also send one tiny request to the configured Gemini model

Nothing is written or deleted. The Gemini check costs one very small API call.
"""
import argparse
import importlib
import os
import sys
from typing import Callable, Dict, List, Optional, Tuple

REQUIRED_PACKAGES = {           # import name -> pip name
    "pydantic": "pydantic",
    "neo4j": "neo4j",
    "yaml": "pyyaml",
    "dotenv": "python-dotenv",
    "google.genai": "google-genai",
    "sigma": "pysigma",
}
OPTIONAL_PACKAGES = {"evtx": "evtx (needed only to read .evtx files directly)"}
REQUIRED_ENV = ("NEO4J_URI", "NEO4J_USER", "NEO4J_PASSWORD", "GEMINI_API_KEY")
PLACEHOLDERS = ("change-me", "your-gemini-api-key", "your-")

Check = Tuple[str, bool, str]          # (name, ok, detail)


def check_python(version=sys.version_info) -> Check:
    ok = version >= (3, 10)
    return "Python >= 3.10", ok, f"{version[0]}.{version[1]}.{version[2]}"


def check_packages(importer: Callable[[str], object] = importlib.import_module) -> List[Check]:
    results: List[Check] = []
    for module, pip_name in {**REQUIRED_PACKAGES, **OPTIONAL_PACKAGES}.items():
        optional = module in OPTIONAL_PACKAGES
        try:
            importer(module)
            results.append((f"package {pip_name}", True, "installed"))
        except ImportError:
            detail = "missing (optional)" if optional else f"missing: pip install {pip_name}"
            results.append((f"package {pip_name}", optional, detail))
    return results


def check_env(env: Optional[Dict[str, str]] = None) -> List[Check]:
    env = os.environ if env is None else env
    results: List[Check] = []
    for name in REQUIRED_ENV:
        value = (env.get(name) or "").strip()
        if not value:
            results.append((f".env {name}", False, "not set"))
        elif any(value.lower().startswith(p) for p in PLACEHOLDERS):
            results.append((f".env {name}", False, "still the placeholder from .env.example"))
        else:
            shown = value if name in ("NEO4J_URI", "NEO4J_USER") else "set (hidden)"
            results.append((f".env {name}", True, shown))
    model = env.get("GEMINI_MODEL") or "(default of src.agent.llm)"
    results.append(("model", True, model))
    return results


def check_neo4j() -> Check:
    try:
        from neo4j import GraphDatabase

        driver = GraphDatabase.driver(os.environ["NEO4J_URI"],
                                      auth=(os.environ["NEO4J_USER"], os.environ["NEO4J_PASSWORD"]))
        try:
            driver.verify_connectivity()
            with driver.session() as session:
                count = session.run("MATCH (n) RETURN count(n) AS n").single()["n"]
        finally:
            driver.close()
        return "Neo4j connection", True, f"ok, {count} nodes in the graph"
    except Exception as exc:  # noqa: BLE001 - report any connection/authentication problem
        return ("Neo4j connection", False,
                f"{type(exc).__name__}: {str(exc)[:120]} (is `docker compose up -d` running? does the password match?)")


def check_gemini() -> Check:
    try:
        from src.agent.llm import LLMClient

        llm = LLMClient(max_retries=0, timeout_seconds=60, max_output_tokens=1024)
        llm.structured("Reply with JSON.", "Say ok", "probe", "probe",
                       {"type": "object", "properties": {"reply": {"type": "string"}}, "required": ["reply"]})
        return "Gemini request", True, f"ok ({llm.model})"
    except Exception as exc:  # noqa: BLE001
        code = getattr(exc, "code", "?")
        return ("Gemini request", False,
                f"[{code}] {str(exc).splitlines()[0][:120] if str(exc) else type(exc).__name__} "
                "(try python -m src.agent.probe_models)")


def main() -> int:
    from dotenv import load_dotenv

    ap = argparse.ArgumentParser(description="Check the threat-hunter environment")
    ap.add_argument("--gemini", action="store_true", help="also send one tiny Gemini request")
    args = ap.parse_args()

    load_dotenv()
    checks: List[Check] = [check_python()] + check_packages() + check_env()
    env_ok = all(ok for name, ok, _ in checks if name.startswith(".env NEO4J"))
    if env_ok:
        checks.append(check_neo4j())
    if args.gemini:
        checks.append(check_gemini())

    for name, ok, detail in checks:
        print(f"[{'OK' if ok else '!!'}] {name:<28} {detail}")
    failed = [name for name, ok, _ in checks if not ok]
    print("\nAll checks passed." if not failed else f"\n{len(failed)} problem(s) found.")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
