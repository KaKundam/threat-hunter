"""Thử nhanh các mô hình Gemini để biết mô hình nào thực sự trả lời được với khóa API của bạn.

Danh sách mô hình mà API liệt kê chưa chắc đã dùng được (có thể bị 404, quá tải 503, hết hạn
mức 429...). Script gửi một yêu cầu rất nhỏ tới từng mô hình (không thử lại, chờ tối đa 30 giây)
và in OK kèm thời gian, hoặc ERR kèm mã lỗi.

Chạy từ thư mục gốc dự án, trong .venv:
    python -m src.agent.probe_models                      # các mô hình ưu tiên (PREFERRED)
    python -m src.agent.probe_models --models gemini-3.8-flash,gemini-2.5-flash
    python -m src.agent.probe_models --all                # mọi mô hình sinh văn bản API liệt kê
"""
import argparse
import os
import sys
import time

# Thứ tự thử mặc định: dòng Flash mới trước, rồi Flash-Lite, 2.5, và họ Gemini 4.
PREFERRED = (
    "gemini-3.8-flash", "gemini-3.7-flash", "gemini-3.6-flash", "gemini-3.5-flash",
    "gemini-3.5-flash-lite", "gemini-3.1-flash-lite",
    "gemini-2.5-flash", "gemini-2.5-flash-lite", "gemini-2.5-pro",
    "gemini-4-argon", "gemini-4-carbon", "gemini-4-hydrogen", "gemini-4-neon",
)

# Bỏ các họ mô hình không dùng để sinh văn bản (ảnh, giọng nói, nhúng, nhạc...).
_SKIP = ("image", "banana", "tts", "embed", "live", "audio", "veo", "imagen", "aqa",
         "robotics", "computer-use", "lyria", "omni")

_SCHEMA = {
    "type": "object",
    "properties": {"reply": {"type": "string"}},
    "required": ["reply"],
}


def select_models(models) -> list:
    """Chọn tên mô hình Gemini sinh văn bản từ danh sách do API trả về."""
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
    """Các mô hình ưu tiên (đúng thứ tự) mà API có; nếu không có cái nào thì dùng cả danh sách."""
    chosen = [name for name in preferred if name in available]
    return chosen or list(available)


def main() -> None:
    from dotenv import load_dotenv

    ap = argparse.ArgumentParser(description="Thử các mô hình Gemini với khóa API hiện tại")
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--models", help="danh sách tên mô hình, cách nhau bằng dấu phẩy")
    group.add_argument("--all", action="store_true", help="thử mọi mô hình sinh văn bản")
    ap.add_argument("--max", type=int, default=15, help="số mô hình thử tối đa")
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
    print(f"Thử {len(names)} mô hình (mỗi mô hình tối đa 30 giây).\n")

    results = []
    for name in names:
        llm = LLMClient(model=name, api_key=api_key, max_retries=0, timeout_seconds=30,
                        max_output_tokens=2048)
        start = time.time()
        try:
            llm.structured("Reply with JSON.", "Say ok", "probe", "probe", _SCHEMA)
            elapsed = time.time() - start
            print(f"OK   {name:<26} {elapsed:5.1f}s  "
                  f"token vào/ra = {llm.usage['input_tokens']}/{llm.usage['output_tokens']}")
            results.append((name, True))
        except Exception as exc:  # noqa: BLE001
            code = getattr(exc, "code", "?")
            message = (str(exc).splitlines() or [""])[0][:100]
            print(f"ERR  {name:<26} {time.time() - start:5.1f}s  [{code}] {message}")
            results.append((name, False))

    ok = [name for name, passed in results if passed]
    print(f"\nDùng được: {len(ok)}/{len(results)}")
    if ok:
        print("Gợi ý: đặt GEMINI_MODEL=" + ok[0] + " trong .env (mô hình OK đầu tiên theo thứ tự thử)")
    else:
        print("Chưa có mô hình nào dùng được: kiểm tra khóa, hạn mức, hoặc thử lại sau ít phút.",
              file=sys.stderr)


if __name__ == "__main__":
    main()