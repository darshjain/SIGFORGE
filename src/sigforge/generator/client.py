from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import httpx
from ollama import Client as OllamaHttpClient
from ollama import ResponseError

from sigforge.config import settings
from sigforge.logging import get_logger

log = get_logger(__name__)


class LLMError(Exception):
    """Raised when the underlying LLM cannot produce a valid response."""


@dataclass(frozen=True)
class ChatMessage:
    role: str
    content: str

    def as_dict(self) -> dict[str, str]:
        return {"role": self.role, "content": self.content}


class OllamaClient:
    """Thin wrapper around the Ollama HTTP API with JSON-schema structured output."""

    def __init__(
        self,
        host: str | None = None,
        model: str | None = None,
        timeout: float | None = None,
    ) -> None:
        self.host = host or settings.ollama_host
        self.model = model or settings.ollama_model
        self.timeout = timeout or settings.ollama_request_timeout
        self._client = OllamaHttpClient(host=self.host, timeout=self.timeout)

    def health(self) -> bool:
        try:
            with httpx.Client(timeout=5.0) as http:
                response = http.get(f"{self.host.rstrip('/')}/api/tags")
                response.raise_for_status()
        except httpx.HTTPError:
            return False
        return True

    def chat_json(
        self,
        messages: list[ChatMessage],
        schema: dict[str, Any] | None = None,
        temperature: float | None = None,
    ) -> dict[str, Any]:
        """Call chat endpoint and parse the response as JSON.

        Prefers JSON-schema-constrained output when `schema` is provided;
        falls back to `format="json"` mode otherwise.
        """
        temp = settings.generation_temperature if temperature is None else temperature
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [m.as_dict() for m in messages],
            "stream": False,
            "options": {"temperature": temp, "num_predict": settings.generation_max_tokens},
            "format": schema if schema is not None else "json",
        }

        log.debug("llm.request", model=self.model, messages=len(messages), schema=bool(schema))
        try:
            response = self._client.chat(**payload)
        except ResponseError as exc:
            raise LLMError(f"ollama error: {exc}") from exc
        except httpx.HTTPError as exc:
            raise LLMError(f"ollama transport error: {exc}") from exc

        if isinstance(response, dict):
            raw = response["message"]["content"]
        else:
            raw = response.message.content
        if not isinstance(raw, str):
            raise LLMError("ollama returned non-string content")
        try:
            parsed: dict[str, Any] = json.loads(raw)
        except json.JSONDecodeError as exc:
            snippet = raw[:400].replace("\n", " ")
            raise LLMError(f"ollama did not return valid JSON: {exc}; got: {snippet}") from exc
        return parsed
