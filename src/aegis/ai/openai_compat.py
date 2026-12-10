"""Model access through the OpenAI Chat Completions format.

Most providers other than Anthropic accept this format, as do the usual
local servers, so one client covers them all:

* hosted: OpenAI, Google Gemini (its OpenAI-compatible endpoint), Groq,
  OpenRouter, DeepSeek, Mistral, xAI, Together, Fireworks, ...
* self-hosted: Ollama, vLLM, LM Studio, llama.cpp ``llama-server``, LiteLLM.

They differ in what they support, so the client degrades step by step
rather than assuming:

* **Structured output.** It asks for ``response_format: json_schema``
  first.  If the endpoint rejects that with a 400, it falls back to
  ``json_object`` (JSON mode) with the schema in the prompt, and then to a
  plain request with the schema in the prompt.  The mode that worked is
  remembered for the life of the client.  Whatever the mode, the reply is
  validated against the pydantic schema here, so a provider that ignores
  the request still cannot hand Aegis a malformed object.
* **The token limit.** ``max_tokens`` is sent; OpenAI's reasoning models
  refuse it and want ``max_completion_tokens``, so a 400 naming that field
  switches to it.

The guardrails are the same as the Anthropic client's: the privacy guard
runs before anything is sent, and fetched page text is wrapped as
untrusted data (spec §8.3).  ``llm_effort`` is Anthropic-specific and is
not sent.

The client uses httpx directly rather than a vendor SDK: the request is
small, and the format is the point - no one provider's SDK is assumed.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any, TypeVar

import httpx
import structlog
from pydantic import BaseModel

from aegis import __version__
from aegis.ai.client import (
    LlmError,
    LlmRefusal,
    LlmUnavailable,
    parse_json_reply,
    schema_instructions,
    wrap_untrusted,
)
from aegis.ai.privacy import PrivacyGuard, PublicPayload
from aegis.config import Settings, get_settings

log = structlog.get_logger(__name__)

__all__ = ["STRUCTURED_MODES", "OpenAiCompatibleLlmClient"]

T = TypeVar("T", bound=BaseModel)

#: Ways of getting JSON out of the model, most reliable first.
STRUCTURED_MODES = ("json_schema", "json_object", "prompt")

#: Statuses worth retrying: timeouts, rate limits and server-side failures.
RETRYABLE_STATUSES = frozenset({408, 409, 425, 429, 500, 502, 503, 504})

#: Longest wait honoured from a Retry-After header, in seconds.
MAX_RETRY_AFTER = 30.0


class _BadRequest(LlmError):
    """A 400/422: the endpoint rejected something in the request body."""

    def __init__(self, status: int, detail: str) -> None:
        super().__init__(f"model provider returned {status}: {detail}")
        self.detail = detail


class OpenAiCompatibleLlmClient:
    """An :class:`~aegis.ai.client.LlmClient` for Chat Completions endpoints."""

    def __init__(
        self,
        *,
        settings: Settings | None = None,
        guard: PrivacyGuard | None = None,
        http: httpx.Client | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.settings = settings or get_settings()
        if not self.settings.llm_base_url:
            raise LlmUnavailable("the openai api format needs llm_base_url")
        self.guard = guard or PrivacyGuard()
        self._http = http or httpx.Client(timeout=self.settings.llm_timeout_seconds)
        self._sleep = sleep
        self._url = self.settings.llm_base_url.rstrip("/") + "/chat/completions"
        self._mode_index = 0
        self._token_field = "max_tokens"

    @property
    def structured_mode(self) -> str:
        """The structured-output mode the next ``extract`` will try first."""
        return STRUCTURED_MODES[self._mode_index]

    # -- public API --------------------------------------------------------

    def extract(
        self,
        *,
        system: str,
        payload: PublicPayload,
        schema: type[T],
        instructions: str,
    ) -> T:
        """Extract structured fields from a public page (spec §4.2)."""
        self.guard.check(payload, system, instructions)

        content = (
            f"{instructions}\n\n"
            f"{wrap_untrusted(payload.text, max_chars=self.settings.advisory_max_chars)}"
        )
        while True:
            mode = self.structured_mode
            body = self._body(system, content, schema, mode)
            try:
                message = self._complete(body)
            except _BadRequest as exc:
                if self._mode_index + 1 >= len(STRUCTURED_MODES):
                    raise
                self._mode_index += 1
                log.warning(
                    "ai.fallback",
                    model=self.settings.llm_model,
                    rejected=mode,
                    next=self.structured_mode,
                    detail=exc.detail[:200],
                )
                continue
            return parse_json_reply(message.get("content") or "", schema)

    def draft(self, *, system: str, payload: PublicPayload, instructions: str) -> str:
        """Draft advisory prose from the public intel record (spec §8.1)."""
        self.guard.check(payload, system, instructions)
        message = self._complete(
            self._body(system, f"{instructions}\n\n{payload.text}", None, None)
        )
        return str(message.get("content") or "").strip()

    # -- internals ---------------------------------------------------------

    def _body(
        self,
        system: str,
        content: str,
        schema: type[BaseModel] | None,
        mode: str | None,
    ) -> dict[str, Any]:
        if schema is not None and mode in ("json_object", "prompt"):
            content = f"{content}\n\n{schema_instructions(schema)}"
        body: dict[str, Any] = {
            "model": self.settings.llm_model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": content},
            ],
        }
        if schema is not None and mode == "json_schema":
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": schema.__name__,
                    "schema": schema.model_json_schema(),
                    # Strict mode needs every property required and no
                    # additional properties, which pydantic schemas with
                    # defaults do not satisfy. Validation happens here.
                    "strict": False,
                },
            }
        elif schema is not None and mode == "json_object":
            body["response_format"] = {"type": "json_object"}
        return body

    def _complete(self, body: dict[str, Any]) -> dict[str, Any]:
        """POST the request; return the first choice's message."""
        body = {**body, self._token_field: self.settings.llm_max_tokens}
        try:
            data = self._post(body)
        except _BadRequest as exc:
            if self._token_field == "max_tokens" and "max_completion_tokens" in exc.detail:
                self._token_field = "max_completion_tokens"
                body.pop("max_tokens")
                body["max_completion_tokens"] = self.settings.llm_max_tokens
                data = self._post(body)
            else:
                raise

        choices = data.get("choices") or []
        if not choices:
            raise LlmError("the model provider returned no choices")
        choice = choices[0]
        message = choice.get("message") or {}

        if message.get("refusal"):
            raise LlmRefusal(f"the model declined the request ({message['refusal']})")
        finish = choice.get("finish_reason")
        if finish == "content_filter":
            raise LlmRefusal("the model declined the request (content_filter)")
        if finish == "length":
            log.warning("ai.truncated", model=self.settings.llm_model)

        usage = data.get("usage") or {}
        log.info(
            "ai.call",
            model=self.settings.llm_model,
            input_tokens=usage.get("prompt_tokens", 0),
            output_tokens=usage.get("completion_tokens", 0),
        )
        return message

    def _post(self, body: dict[str, Any]) -> dict[str, Any]:
        """Send with retries on transient failures."""
        headers = {"User-Agent": f"aegis/{__version__}"}
        if self.settings.llm_api_key is not None:
            headers["Authorization"] = f"Bearer {self.settings.llm_api_key.get_secret_value()}"

        attempts = self.settings.llm_max_retries + 1
        for attempt in range(1, attempts + 1):
            last = attempt == attempts
            try:
                response = self._http.post(self._url, json=body, headers=headers)
            except httpx.TransportError as exc:
                if last:
                    raise LlmUnavailable(f"cannot reach the model provider: {exc}") from exc
                self._sleep(_backoff(attempt, None))
                continue

            status = response.status_code
            if status in RETRYABLE_STATUSES and not last:
                self._sleep(_backoff(attempt, response.headers.get("retry-after")))
                continue
            if status == 429:
                raise LlmError(f"rate limited by the model provider: {_detail(response)}")
            if status in (400, 422):
                raise _BadRequest(status, _detail(response))
            if status >= 400:
                raise LlmError(f"model provider returned {status}: {_detail(response)}")
            try:
                return response.json()  # type: ignore[no-any-return]
            except ValueError as exc:
                raise LlmError("the model provider returned a non-JSON response") from exc
        raise AssertionError("unreachable")  # pragma: no cover


def _backoff(attempt: int, retry_after: str | None) -> float:
    if retry_after is not None:
        try:
            return min(max(float(retry_after), 0.0), MAX_RETRY_AFTER)
        except ValueError:
            pass
    return float(min(2 ** (attempt - 1), 8))


def _detail(response: httpx.Response) -> str:
    """The provider's error message, without echoing anything long."""
    try:
        data = response.json()
    except ValueError:
        return response.text[:300]
    error = data.get("error") if isinstance(data, dict) else None
    if isinstance(error, dict):
        return str(error.get("message") or error)[:300]
    return str(error or response.text)[:300]
