"""The OpenAI-compatible client - Chat Completions format, spec §8.3 guardrails."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest
import respx
from pydantic import BaseModel

from aegis.ai.client import LlmError, LlmRefusal, LlmUnavailable, build_client
from aegis.ai.openai_compat import OpenAiCompatibleLlmClient
from aegis.ai.privacy import PrivacyGuard, PrivacyViolation, PublicPayload, TenantIdentifiers
from aegis.config import Settings

BASE = "https://llm.example.test/v1"
URL = f"{BASE}/chat/completions"


class Reply(BaseModel):
    verdict: str


def _settings(**overrides: Any) -> Settings:
    fields: dict[str, Any] = {
        "llm_provider": "third_party",
        "llm_api_format": "openai",
        "llm_base_url": BASE,
        "llm_api_key": "test-key",
        "llm_model": "some-model",
        "llm_max_tokens": 1000,
        "llm_require_zero_retention": False,
        "llm_max_retries": 2,
    }
    fields.update(overrides)
    return Settings(**fields)


def _client(**overrides: Any) -> OpenAiCompatibleLlmClient:
    return OpenAiCompatibleLlmClient(
        settings=_settings(**overrides), http=httpx.Client(), sleep=lambda _s: None
    )


def _payload(text: str = "CVE-2024-21762 affects FortiOS.") -> PublicPayload:
    return PublicPayload(kind="intel_record", text=text)


def _completion(content: str | None, *, finish: str = "stop", **message: Any) -> dict[str, Any]:
    return {
        "choices": [
            {
                "message": {"role": "assistant", "content": content, **message},
                "finish_reason": finish,
            }
        ],
        "usage": {"prompt_tokens": 12, "completion_tokens": 3},
    }


def _sent(route: respx.Route, index: int = 0) -> dict[str, Any]:
    return json.loads(route.calls[index].request.content)  # type: ignore[no-any-return]


class TestBuildClient:
    def test_the_openai_format_selects_this_client(self) -> None:
        assert isinstance(build_client(settings=_settings()), OpenAiCompatibleLlmClient)

    def test_self_hosted_with_the_openai_format(self) -> None:
        """Ollama, vLLM, LM Studio: zero retention is satisfied by self-hosting."""
        client = build_client(
            settings=Settings(
                llm_provider="self_hosted",
                llm_api_format="openai",
                llm_base_url="http://host.docker.internal:11434/v1",
                llm_require_zero_retention=True,
            )
        )
        assert isinstance(client, OpenAiCompatibleLlmClient)

    def test_third_party_needs_a_base_url(self) -> None:
        with pytest.raises(LlmUnavailable, match="llm_base_url"):
            build_client(settings=_settings(llm_base_url=None))

    def test_third_party_is_refused_while_zero_retention_is_required(self) -> None:
        """Another provider's retention cannot be checked from here (§8.3)."""
        with pytest.raises(LlmUnavailable, match="retention cannot be checked"):
            build_client(settings=_settings(llm_require_zero_retention=True))

    def test_the_anthropic_provider_does_not_speak_openai(self) -> None:
        with pytest.raises(LlmUnavailable, match="third_party"):
            build_client(settings=Settings(llm_api_key="k", llm_api_format="openai"))

    @pytest.mark.parametrize(
        ("field", "value"), [("llm_provider", "acme"), ("llm_api_format", "grpc")]
    )
    def test_unknown_values_are_refused(self, field: str, value: str) -> None:
        with pytest.raises(LlmUnavailable, match="unknown"):
            build_client(settings=_settings(**{field: value}))


class TestDraft:
    @respx.mock
    def test_sends_chat_completions_and_returns_the_text(self) -> None:
        route = respx.post(URL).respond(json=_completion("  Upgrade to 7.4.3.  "))

        text = _client().draft(system="sys", payload=_payload(), instructions="i")

        assert text == "Upgrade to 7.4.3."
        sent = _sent(route)
        assert sent["model"] == "some-model"
        assert sent["max_tokens"] == 1000
        assert sent["messages"][0] == {"role": "system", "content": "sys"}
        assert "response_format" not in sent
        assert "output_config" not in sent  # Anthropic-only
        assert route.calls[0].request.headers["authorization"] == "Bearer test-key"

    @respx.mock
    def test_no_key_sends_no_authorization(self) -> None:
        """Local servers such as Ollama need none."""
        route = respx.post(URL).respond(json=_completion("ok"))
        _client(llm_api_key=None).draft(system="s", payload=_payload(), instructions="i")
        assert "authorization" not in route.calls[0].request.headers

    @respx.mock
    def test_the_guard_runs_before_anything_is_sent(self) -> None:
        route = respx.post(URL).respond(json=_completion("no"))
        client = OpenAiCompatibleLlmClient(
            settings=_settings(),
            guard=PrivacyGuard(TenantIdentifiers(hostnames=frozenset({"vpn.acme.example.com"}))),
            http=httpx.Client(),
        )
        with pytest.raises(PrivacyViolation):
            client.draft(
                system="s", payload=_payload("Patch vpn.acme.example.com"), instructions="i"
            )
        assert not route.called

    @respx.mock
    def test_reasoning_models_get_max_completion_tokens(self) -> None:
        route = respx.post(URL).mock(
            side_effect=[
                httpx.Response(
                    400,
                    json={
                        "error": {
                            "message": "Unsupported parameter: 'max_tokens'. "
                            "Use 'max_completion_tokens' instead."
                        }
                    },
                ),
                httpx.Response(200, json=_completion("ok")),
                httpx.Response(200, json=_completion("again")),
            ]
        )
        client = _client()
        assert client.draft(system="s", payload=_payload(), instructions="i") == "ok"
        assert client.draft(system="s", payload=_payload(), instructions="i") == "again"

        assert "max_tokens" not in _sent(route, 1)
        assert _sent(route, 1)["max_completion_tokens"] == 1000
        assert "max_tokens" not in _sent(route, 2)  # remembered


class TestExtract:
    @respx.mock
    def test_asks_for_a_json_schema_and_validates_the_reply(self) -> None:
        route = respx.post(URL).respond(json=_completion('{"verdict": "exploited"}'))

        result = _client().extract(
            system="s",
            payload=PublicPayload(kind="advisory_page", text="page body"),
            schema=Reply,
            instructions="i",
        )

        assert result == Reply(verdict="exploited")
        sent = _sent(route)
        assert sent["response_format"]["type"] == "json_schema"
        assert sent["response_format"]["json_schema"]["name"] == "Reply"
        assert "UNTRUSTED_PAGE_CONTENT" in sent["messages"][1]["content"]
        assert "page body" in sent["messages"][1]["content"]

    @respx.mock
    def test_falls_back_to_json_mode_then_to_the_prompt(self) -> None:
        """DeepSeek has JSON mode only; some local servers have neither."""
        route = respx.post(URL).mock(
            side_effect=[
                httpx.Response(400, json={"error": {"message": "json_schema not supported"}}),
                httpx.Response(400, json={"error": {"message": "response_format not supported"}}),
                httpx.Response(200, json=_completion('Sure:\n```json\n{"verdict": "x"}\n```')),
                httpx.Response(200, json=_completion('{"verdict": "y"}')),
            ]
        )
        client = _client()

        assert client.extract(
            system="s", payload=_payload(), schema=Reply, instructions="i"
        ) == Reply(verdict="x")
        assert _sent(route, 1)["response_format"] == {"type": "json_object"}
        assert "JSON Schema" in _sent(route, 1)["messages"][1]["content"]
        assert "response_format" not in _sent(route, 2)
        assert "JSON Schema" in _sent(route, 2)["messages"][1]["content"]

        # The working mode is remembered: no second round of 400s.
        assert client.structured_mode == "prompt"
        client.extract(system="s", payload=_payload(), schema=Reply, instructions="i")
        assert route.call_count == 4

    @respx.mock
    def test_a_400_in_the_last_mode_is_reported(self) -> None:
        respx.post(URL).respond(400, json={"error": {"message": "bad model"}})
        with pytest.raises(LlmError, match="400: bad model"):
            _client().extract(system="s", payload=_payload(), schema=Reply, instructions="i")

    @respx.mock
    def test_a_reply_that_does_not_fit_the_schema_is_an_error(self) -> None:
        respx.post(URL).respond(json=_completion('{"wrong": 1}'))
        with pytest.raises(LlmError, match="did not match the Reply schema"):
            _client().extract(system="s", payload=_payload(), schema=Reply, instructions="i")

    @respx.mock
    def test_a_reply_with_no_json_is_an_error(self) -> None:
        respx.post(URL).respond(json=_completion("I cannot tell."))
        with pytest.raises(LlmError, match="no JSON object"):
            _client().extract(system="s", payload=_payload(), schema=Reply, instructions="i")


class TestRefusalsAndErrors:
    @respx.mock
    def test_a_refusal_field_is_a_refusal(self) -> None:
        respx.post(URL).respond(json=_completion(None, refusal="cannot help with that"))
        with pytest.raises(LlmRefusal, match="cannot help"):
            _client().draft(system="s", payload=_payload(), instructions="i")

    @respx.mock
    def test_a_content_filter_stop_is_a_refusal(self) -> None:
        respx.post(URL).respond(json=_completion("", finish="content_filter"))
        with pytest.raises(LlmRefusal, match="content_filter"):
            _client().draft(system="s", payload=_payload(), instructions="i")

    @respx.mock
    def test_transient_failures_are_retried(self) -> None:
        route = respx.post(URL).mock(
            side_effect=[
                httpx.Response(503),
                httpx.Response(429, headers={"retry-after": "1"}),
                httpx.Response(200, json=_completion("ok")),
            ]
        )
        waits: list[float] = []
        client = OpenAiCompatibleLlmClient(
            settings=_settings(), http=httpx.Client(), sleep=waits.append
        )
        assert client.draft(system="s", payload=_payload(), instructions="i") == "ok"
        assert route.call_count == 3
        assert waits == [1.0, 1.0]

    @respx.mock
    def test_a_persistent_rate_limit_is_an_error_not_a_crash(self) -> None:
        route = respx.post(URL).respond(429, json={"error": {"message": "quota"}})
        with pytest.raises(LlmError, match="rate limited"):
            _client().draft(system="s", payload=_payload(), instructions="i")
        assert route.call_count == 3  # one try plus llm_max_retries

    @respx.mock
    def test_an_unreachable_endpoint_is_unavailable(self) -> None:
        respx.post(URL).mock(side_effect=httpx.ConnectError("refused"))
        with pytest.raises(LlmUnavailable, match="cannot reach"):
            _client().draft(system="s", payload=_payload(), instructions="i")

    @respx.mock
    def test_an_auth_failure_reports_the_code(self) -> None:
        respx.post(URL).respond(401, json={"error": {"message": "invalid api key"}})
        with pytest.raises(LlmError, match="401: invalid api key"):
            _client().draft(system="s", payload=_payload(), instructions="i")

    @respx.mock
    def test_no_choices_is_an_error(self) -> None:
        respx.post(URL).respond(json={"choices": []})
        with pytest.raises(LlmError, match="no choices"):
            _client().draft(system="s", payload=_payload(), instructions="i")
