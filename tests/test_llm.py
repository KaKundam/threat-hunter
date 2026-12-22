import pytest

from src.agent.llm import LLMClient

SCHEMA = {"type": "object", "properties": {"x": {"type": "string"}}}


class Obj:
    def __init__(self, **kwargs):
        self.__dict__.update(kwargs)


def make_response(text, prompt=100, out=20, thoughts=5, finish="STOP"):
    return Obj(
        text=text,
        usage_metadata=Obj(prompt_token_count=prompt, candidates_token_count=out,
                           thoughts_token_count=thoughts),
        candidates=[Obj(finish_reason=finish)],
    )


class FakeModels:
    def __init__(self, *outcomes):
        self.outcomes = list(outcomes)
        self.calls = []

    def generate_content(self, model, contents, config):
        self.calls.append({"model": model, "contents": contents, "config": config})
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class FakeClient:
    def __init__(self, *outcomes):
        self.models = FakeModels(*outcomes)


class FakeAPIError(Exception):
    def __init__(self, code):
        super().__init__(f"HTTP {code}")
        self.code = code


def make_llm(*outcomes, **kwargs):
    client = FakeClient(*outcomes)
    llm = LLMClient(model="gemini-test", client=client, **kwargs)
    llm._sleep = lambda seconds: None  # no real waiting on retries
    return llm, client


def call(llm):
    return llm.structured(system="SYS", user="USER", tool_name="t", tool_description="d", schema=SCHEMA)


def test_request_is_built_for_json_schema_mode():
    llm, client = make_llm(make_response('{"x": "ok"}'))
    assert call(llm) == {"x": "ok"}
    sent = client.models.calls[0]
    assert sent["model"] == "gemini-test"
    assert sent["contents"] == "USER"
    config = sent["config"]
    assert config["system_instruction"] == "SYS"
    assert config["response_mime_type"] == "application/json"
    assert config["response_json_schema"] == SCHEMA
    assert config["max_output_tokens"] == 8192
    assert "temperature" not in config


def test_temperature_is_sent_only_when_set():
    llm, client = make_llm(make_response("{}"), temperature=0.0)
    call(llm)
    assert client.models.calls[0]["config"]["temperature"] == 0.0


def test_usage_counts_thinking_tokens_as_output():
    llm, _ = make_llm(make_response("{}", prompt=100, out=20, thoughts=5),
                      make_response("{}", prompt=50, out=10, thoughts=None))
    call(llm)
    call(llm)
    assert llm.usage == {"calls": 2, "input_tokens": 150, "output_tokens": 35}


def test_invalid_json_raises_value_error_so_agent_can_retry():
    llm, _ = make_llm(make_response('{"x": ', finish="MAX_TOKENS"))
    with pytest.raises(ValueError):
        call(llm)


def test_empty_response_raises_runtime_error():
    llm, _ = make_llm(make_response(None, finish="SAFETY"))
    with pytest.raises(RuntimeError):
        call(llm)


def test_retries_on_rate_limit_then_succeeds():
    llm, client = make_llm(FakeAPIError(429), FakeAPIError(503), make_response('{"x": "ok"}'))
    assert call(llm) == {"x": "ok"}
    assert len(client.models.calls) == 3


def test_does_not_retry_on_client_error():
    llm, client = make_llm(FakeAPIError(400), make_response("{}"))
    with pytest.raises(FakeAPIError):
        call(llm)
    assert len(client.models.calls) == 1
