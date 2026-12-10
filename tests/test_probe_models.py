from src.agent.probe_models import order_candidates, select_models


class M:
    def __init__(self, name, actions=None):
        self.name = name
        self.supported_actions = actions


def test_select_models_keeps_only_text_generation_gemini():
    models = [
        M("models/gemini-2.5-flash", ["generateContent", "countTokens"]),
        M("models/gemini-2.5-flash-image", ["generateContent"]),
        M("models/gemini-nano-banana-2.1", ["generateContent"]),
        M("models/gemini-omni-flash-preview", ["generateContent"]),
        M("models/gemini-embedding-001", ["embedContent"]),
        M("models/gemma-4-31b-it", ["generateContent"]),
        M("models/gemini-3.1-flash-lite", None),          # không biết hành động: vẫn thử
        M("models/gemini-old", ["countTokens"]),          # không hỗ trợ generateContent
    ]
    assert select_models(models) == ["gemini-2.5-flash", "gemini-3.1-flash-lite"]


def test_order_candidates_follows_preferred_order_and_skips_missing():
    available = ["gemini-2.5-pro", "gemini-3.8-flash", "gemini-2.5-flash", "gemini-4-argon"]
    assert order_candidates(available) == [
        "gemini-3.8-flash", "gemini-2.5-flash", "gemini-2.5-pro", "gemini-4-argon"]


def test_order_candidates_falls_back_to_everything_when_no_preferred_match():
    assert order_candidates(["gemini-9-x", "gemini-9-y"]) == ["gemini-9-x", "gemini-9-y"]