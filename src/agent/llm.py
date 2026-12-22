"""Thin wrapper around the LLM API (Google Gemini).

The rest of the agent only calls `LLMClient.structured(...)`. Switching provider means
rewriting this file while keeping the method signature.

Structured output is enforced with Gemini's JSON-schema mode (response_mime_type =
application/json plus response_json_schema), so `tool_name` and `tool_description` are unused
here (kept for compatibility with providers that use function calling).
"""
import contextlib
import json
import os
import sys
import threading
import time
from typing import Any, Optional

# Retryable HTTP status codes: temporary rate limit / server-side errors.
_RETRYABLE = (429, 500, 502, 503, 504)


@contextlib.contextmanager
def _heartbeat(interval: int = 30):
    """Print a "still waiting" line every `interval` seconds so the user knows nothing is stuck."""
    stop = threading.Event()
    start = time.time()

    def beat() -> None:
        while not stop.wait(interval):
            print(f"  ... still waiting for Gemini ({int(time.time() - start)}s)",
                  file=sys.stderr, flush=True)

    thread = threading.Thread(target=beat, daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()


class LLMClient:
    def __init__(self, model: Optional[str] = None, api_key: Optional[str] = None,
                 max_output_tokens: int = 8192, temperature: Optional[float] = None,
                 max_retries: int = 5, timeout_seconds: Optional[int] = None,
                 thinking: Optional[str] = None, client: Any = None):
        self.model = model or os.environ.get("GEMINI_MODEL", "gemini-3.8-flash")
        # Thinking tokens count towards this limit, so keep it generous.
        self.max_output_tokens = max_output_tokens
        self.temperature = temperature  # None = API default
        self.max_retries = max_retries
        self.thinking = self._resolve_thinking(thinking)
        self.timeout_seconds = int(
            timeout_seconds if timeout_seconds is not None
            else (os.environ.get("GEMINI_TIMEOUT_SECONDS") or 240))
        if client is None:
            # lazy import so tests do not need google-genai
            from google import genai
            from google.genai import types

            # Explicit timeout (milliseconds) and no hidden SDK retries: otherwise network errors
            # or quota exhaustion can hang for minutes silently.
            # Retrying 429/5xx is handled by _generate() below.
            options = {"timeout": self.timeout_seconds * 1000}
            if hasattr(types, "HttpRetryOptions"):
                options["retry_options"] = types.HttpRetryOptions(attempts=1)
            client = genai.Client(api_key=api_key or os.environ["GEMINI_API_KEY"],
                                  http_options=types.HttpOptions(**options))
        self.client = client
        self._sleep = time.sleep
        # Token usage, reported as cost in the evaluation.
        self.usage = {"calls": 0, "input_tokens": 0, "output_tokens": 0}

    def structured(self, system: str, user: str, tool_name: str,
                   tool_description: str, schema: dict) -> dict:
        """Call the model and force it to return a JSON object matching `schema`."""
        config = {
            "system_instruction": system,
            "response_mime_type": "application/json",
            "response_json_schema": schema,
            "max_output_tokens": self.max_output_tokens,
        }
        if self.temperature is not None:
            config["temperature"] = self.temperature
        thinking_config = self._thinking_config()
        if thinking_config:
            config["thinking_config"] = thinking_config

        response = self._generate(user, config)
        self._count(response)
        return self._parse(response)

    # ---------------------------------------------------------------- internals

    def _generate(self, contents: str, config: dict) -> Any:
        for attempt in range(self.max_retries + 1):
            try:
                with _heartbeat():
                    return self.client.models.generate_content(
                        model=self.model, contents=contents, config=config)
            except Exception as exc:  # noqa: BLE001 - classified by status code below
                code = getattr(exc, "code", None)
                # 504 = model deadline exceeded; each attempt may cost the full timeout,
                # so retry only once.
                limit = min(1, self.max_retries) if code == 504 else self.max_retries
                if code in _RETRYABLE and attempt < limit:
                    wait = min(2 ** attempt * 3, 60)  # 3, 6, 12, 24, 48 seconds
                    print(f"Gemini returned {code} (temporarily overloaded/deadline exceeded); "
                          f"retrying in {wait}s [{attempt + 1}/{limit}]...",
                          file=sys.stderr)
                    self._sleep(wait)
                    continue
                raise
        raise RuntimeError("unreachable")  # pragma: no cover

    @staticmethod
    def _resolve_thinking(thinking: Optional[str]) -> Optional[str]:
        """Model thinking level (higher = slower). Unset = model default."""
        if thinking is None:
            thinking = os.environ.get("GEMINI_THINKING")
        if thinking is None:
            return None
        thinking = str(thinking).strip().lower()
        return None if thinking in ("", "default", "none") else thinking

    def _thinking_config(self) -> Optional[dict]:
        if not self.thinking:
            return None
        if self.thinking.lstrip("-").isdigit():      # Gemini 2.5: token budget (0 = off)
            return {"thinking_budget": int(self.thinking)}
        return {"thinking_level": self.thinking.upper()}  # Gemini 3: MINIMAL/LOW/MEDIUM/HIGH

    def _count(self, response: Any) -> None:
        meta = getattr(response, "usage_metadata", None)
        self.usage["calls"] += 1
        if meta is not None:
            self.usage["input_tokens"] += getattr(meta, "prompt_token_count", 0) or 0
            self.usage["output_tokens"] += (
                (getattr(meta, "candidates_token_count", 0) or 0)
                + (getattr(meta, "thoughts_token_count", 0) or 0)
            )

    @staticmethod
    def _parse(response: Any) -> dict:
        text = getattr(response, "text", None)
        try:
            finish = response.candidates[0].finish_reason
        except (AttributeError, IndexError, TypeError):
            finish = None
        if not text:
            raise RuntimeError(
                f"Gemini returned no content (finish_reason={finish}). "
                "It may have been blocked by a safety filter or hit max_output_tokens.")
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:  # a ValueError: the agent will retry
            raise ValueError(f"output is not valid JSON (finish_reason={finish}): {exc}") from exc
