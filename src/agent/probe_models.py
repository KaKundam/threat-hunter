"""Quickly probe Gemini models to see which ones actually answer with your API key.

A model listed by the API is not necessarily usable (404, 503 overload, 429 quota...).
The script sends a tiny request to each model (no retry, 30-second timeout) and prints OK with
the latency, or ERR with the status code. A successful tiny request does not guarantee that
large requests will succeed.

Run from the project root, inside .venv:
    python -m src.agent.probe_models                      # preferred models (PREFERRED)
    python -m src.agent.probe_models --models gemini-3.8-flash,gemini-2.5-flash
    python -m src.agent.probe_models --all                # every text model the API lists
"""
import argparse
import os
import sys
import time

# Default probe order: newest Flash first, then Flash-Lite, 2.5 and the Gemini 4 family.
PREFERRED = (
    "gemini-3.8-flash", "gemini-3.7-flash", "gemini-3.6-flash", "gemini-3.5-flash",
    "gemini-3.5-flash-lite", "gemini-3.1-flash-lite",
    "gemini-2.5-flash", "gemini-2.5-flash-lite", "gemini-2.5-pro",
    "gemini-4-argon", "gemini-4-carbon", "gemini-4-hydrogen", "gemini-4-neon",
)

# Skip model families that do not generate text (image, speech, embedding, music...).
_SKIP = ("image", "banana", "tts", "embed", "live", "audio", "veo", "imagen", "aqa",
         "robotics", "computer-use", "lyria", "omni")

_SCHEMA = {
    "type": "object",
    "properties": {"reply": {"type": "string"}},
    "required": ["reply"],
}


def select_models(models) -> list:
    """Select text-generating Gemini model names from the list returned by the API."""
    names = []
    for m in models:
        name = str(m.name).replace("models/", "")
        actions = getattr(m, "supported_actions", None) or []
        if actions and "generateContent" not in actions:
            continue
        if not name.startswith("gemini") or any(s in name for s in _SKIP):
            continue
        names.append(name)
    return names


def order_candidates(available: list, preferred=PREFERRED) -> list:
    """Preferred models (in order) that the API offers; fall back to the whole list if none."""
    chosen = [name for name in preferred if name in available]
    return chosen or list(available)


def main() -> None:
    from dotenv import load_dotenv

    ap = argparse.ArgumentParser(description="Probe Gemini models with the current API key")
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--models", help="comma-separated model names")
    group.add_argument("--all", action="store_true", help="probe every text-generating model")
    ap.add_argument("--max", type=int, default=15, help="maximum number of models to probe")
    args = ap.parse_args()

    load_dotenv()
    from src.agent.llm import LLMClient

    api_key = os.environ["GEMINI_API_KEY"]

    if args.models:
        names = [n.strip().replace("models/", "") for n in args.models.split(",") if n.strip()]
    else:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=api_key, http_options=types.HttpOptions(timeout=20000))
        available = select_models(client.models.list())
        names = available if args.all else order_candidates(available)

    names = names[:args.max]
    print(f"Probing {len(names)} model(s) (30 seconds max each).\n")

    results = []
    for name in names:
        llm = LLMClient(model=name, api_key=api_key, max_retries=0, timeout_seconds=30,
                        max_output_tokens=2048)
        start = time.time()
        try:
            llm.structured("Reply with JSON.", "Say ok", "probe", "probe", _SCHEMA)
            elapsed = time.time() - start
            print(f"OK   {name:<26} {elapsed:5.1f}s  "
                  f"tokens in/out = {llm.usage['input_tokens']}/{llm.usage['output_tokens']}")
            results.append((name, True))
        except Exception as exc:  # noqa: BLE001
            code = getattr(exc, "code", "?")
            message = (str(exc).splitlines() or [""])[0][:100]
            print(f"ERR  {name:<26} {time.time() - start:5.1f}s  [{code}] {message}")
            results.append((name, False))

    ok = [name for name, passed in results if passed]
    print(f"\nUsable: {len(ok)}/{len(results)}")
    if ok:
        print("Hint: set GEMINI_MODEL=" + ok[0] + " in .env (first working model in probe order)")
    else:
        print("No usable model: check the API key and quota, or retry in a few minutes.",
              file=sys.stderr)


if __name__ == "__main__":
    main()
