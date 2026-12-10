"""Lớp mỏng bọc LLM API (Google Gemini).

Phần còn lại của agent chỉ gọi `LLMClient.structured(...)`. Muốn đổi nhà cung cấp chỉ cần
viết lại file này, giữ nguyên chữ ký hàm.

Cấu hình trong .env (không commit lên git):
    GEMINI_API_KEY=...                  # tạo tại Google AI Studio
    GEMINI_MODEL=gemini-3.8-flash       # tùy chọn; đây cũng là giá trị mặc định
    GEMINI_TIMEOUT_SECONDS=240          # tùy chọn: thời gian chờ mỗi yêu cầu (mặc định 240)
    GEMINI_THINKING=                    # tùy chọn; bỏ trống = mặc định của mô hình. Đặt
                                        # minimal|low|medium|high (dòng Gemini 3) hoặc một số
                                        # nguyên = ngân sách token (dòng Gemini 2.5)

Cách ép đầu ra có cấu trúc: dùng chế độ JSON schema của Gemini (response_mime_type =
application/json kèm response_json_schema), nên `tool_name` và `tool_description` trong chữ ký
hàm không được dùng ở đây (giữ lại để tương thích với các nhà cung cấp dùng function calling).
"""
import contextlib
import json
import os
import sys
import threading
import time
from typing import Any, Optional

# Mã lỗi HTTP đáng thử lại: quá hạn mức tạm thời / lỗi phía máy chủ.
_RETRYABLE = (429, 500, 502, 503, 504)


@contextlib.contextmanager
def _heartbeat(interval: int = 30):
    """In dòng "vẫn đang chờ" mỗi `interval` giây để biết chương trình không bị treo."""
    stop = threading.Event()
    start = time.time()

    def beat() -> None:
        while not stop.wait(interval):
            print(f"  ... vẫn đang chờ Gemini ({int(time.time() - start)}s)",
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
        # Token "suy nghĩ" của mô hình tính chung vào giới hạn này, nên để rộng rãi.
        self.max_output_tokens = max_output_tokens
        self.temperature = temperature  # None = dùng mặc định của API
        self.max_retries = max_retries
        self.thinking = self._resolve_thinking(thinking)
        self.timeout_seconds = int(
            timeout_seconds if timeout_seconds is not None
            else (os.environ.get("GEMINI_TIMEOUT_SECONDS") or 240))
        if client is None:
            # nhập muộn để các test không cần cài google-genai
            from google import genai
            from google.genai import types

            # Đặt thời gian chờ rõ ràng (đơn vị mili giây) và tắt cơ chế tự thử lại ngầm của SDK:
            # nếu không, lỗi mạng hoặc hết hạn mức có thể treo hàng phút mà không in gì.
            # Việc thử lại 429/5xx do _generate() bên dưới đảm nhiệm.
            options = {"timeout": self.timeout_seconds * 1000}
            if hasattr(types, "HttpRetryOptions"):
                options["retry_options"] = types.HttpRetryOptions(attempts=1)
            client = genai.Client(api_key=api_key or os.environ["GEMINI_API_KEY"],
                                  http_options=types.HttpOptions(**options))
        self.client = client
        self._sleep = time.sleep
        # Ghi lại mức dùng token để báo cáo chi phí trong phần đánh giá.
        self.usage = {"calls": 0, "input_tokens": 0, "output_tokens": 0}

    def structured(self, system: str, user: str, tool_name: str,
                   tool_description: str, schema: dict) -> dict:
        """Gọi mô hình và ép nó trả về một đối tượng JSON theo `schema`."""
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

    # ---------------------------------------------------------------- nội bộ

    def _generate(self, contents: str, config: dict) -> Any:
        for attempt in range(self.max_retries + 1):
            try:
                with _heartbeat():
                    return self.client.models.generate_content(
                        model=self.model, contents=contents, config=config)
            except Exception as exc:  # noqa: BLE001 - phân loại theo mã lỗi bên dưới
                code = getattr(exc, "code", None)
                # 504 = mô hình chạy quá thời hạn; mỗi lần thử có thể tốn trọn thời gian chờ
                # nên chỉ thử lại 1 lần.
                limit = min(1, self.max_retries) if code == 504 else self.max_retries
                if code in _RETRYABLE and attempt < limit:
                    wait = min(2 ** attempt * 3, 60)  # 3, 6, 12, 24, 48 giây
                    print(f"Gemini trả lỗi {code} (quá tải/quá thời hạn tạm thời); "
                          f"thử lại sau {wait}s [{attempt + 1}/{limit}]...",
                          file=sys.stderr)
                    self._sleep(wait)
                    continue
                raise
        raise RuntimeError("không tới được đây")  # pragma: no cover

    @staticmethod
    def _resolve_thinking(thinking: Optional[str]) -> Optional[str]:
        """Mức "suy nghĩ" của mô hình (càng cao càng chậm). Không đặt = mặc định của mô hình."""
        if thinking is None:
            thinking = os.environ.get("GEMINI_THINKING")
        if thinking is None:
            return None
        thinking = str(thinking).strip().lower()
        return None if thinking in ("", "default", "none") else thinking

    def _thinking_config(self) -> Optional[dict]:
        if not self.thinking:
            return None
        if self.thinking.lstrip("-").isdigit():      # Gemini 2.5: ngân sách token (0 = tắt)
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
                f"Gemini không trả về nội dung (finish_reason={finish}). "
                "Có thể bị bộ lọc an toàn chặn hoặc hết max_output_tokens.")
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:  # là ValueError: agent sẽ thử lại
            raise ValueError(f"đầu ra không phải JSON hợp lệ (finish_reason={finish}): {exc}") from exc
