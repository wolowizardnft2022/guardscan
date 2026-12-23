"""LLM providers over plain httpx: local Ollama (default), OpenAI and Anthropic (explicit opt-in only)."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Protocol

import httpx

OLLAMA_URL = "http://127.0.0.1:11434"
PREFERRED_OLLAMA = ("qwen2.5-coder", "qwen3.5", "qwen3", "llama3.1", "gemma4", "gemma3", "mistral", "llama3")
ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"
ANTHROPIC_DEFAULT_MODEL = "claude-haiku-5-5"
OPENAI_URL = "https://api.openai.com/v1/chat/completions"
REMOTE_PROVIDERS = frozenset({"openai", "anthropic"})


class ProviderError(Exception):
    """The provider is unreachable, misconfigured or returned an unusable response."""


class Provider(Protocol):
    name: str
    model: str
    remote: bool

    def complete(self, system: str, user: str, schema: dict[str, object]) -> str: ...


def is_cloud_model(name: str) -> bool:
    """Ollama ':cloud' / '-cloud' models run on Ollama's servers, not on this machine."""
    tag = name.split(":", 1)[1] if ":" in name else ""
    return tag == "cloud" or tag.endswith("-cloud")


def pick_ollama_model(models: list[dict[str, object]]) -> dict[str, object] | None:
    """Best local completion model: preferred families first, then the largest. Never cloud or embedding."""
    usable = []
    for m in models:
        name = str(m.get("name", ""))
        caps = m.get("capabilities")
        if is_cloud_model(name) or m.get("remote_host"):
            continue
        if isinstance(caps, list) and "completion" not in caps:
            continue
        usable.append(m)
    for prefix in PREFERRED_OLLAMA:
        for m in usable:
            if str(m["name"]).startswith(prefix):
                return m
    return max(usable, key=lambda m: int(m.get("size", 0) or 0), default=None)


@dataclass
class OllamaProvider:
    client: httpx.Client
    model: str
    base_url: str = OLLAMA_URL
    thinking: bool = False
    name: str = "ollama"
    remote: bool = False

    @classmethod
    def connect(cls, client: httpx.Client, model: str | None, base_url: str | None = None) -> OllamaProvider:
        base = (base_url or os.environ.get("OLLAMA_HOST") or OLLAMA_URL).rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = "http://" + base
        try:
            resp = client.get(f"{base}/api/tags", timeout=5.0)
            resp.raise_for_status()
            models = resp.json().get("models", [])
        except (httpx.HTTPError, ValueError) as exc:
            raise ProviderError(
                f"Ollama not reachable at {base} ({type(exc).__name__}); Layer 1 results stand"
            ) from exc
        if model is not None:
            chosen = next((m for m in models if m.get("name") == model or m.get("model") == model), None)
            if chosen is None:
                raise ProviderError(f"Ollama model {model!r} is not installed (ollama pull {model})")
        else:
            chosen = pick_ollama_model(models)
            if chosen is None:
                raise ProviderError("no local Ollama completion model installed (e.g. ollama pull qwen2.5-coder)")
        caps = chosen.get("capabilities")
        name = str(chosen["name"])
        return cls(
            client, name, base, thinking=isinstance(caps, list) and "thinking" in caps, remote=is_cloud_model(name)
        )

    def complete(self, system: str, user: str, schema: dict[str, object]) -> str:
        payload: dict[str, object] = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "stream": False,
            "format": schema,
            "options": {"temperature": 0},
        }
        if self.thinking:
            payload["think"] = False  # reasoning traces are slow and not needed for a schema answer
        data = _post(self.client, f"{self.base_url}/api/chat", payload, {}, timeout=180.0)
        try:
            return str(data["message"]["content"])
        except (KeyError, TypeError) as exc:
            raise ProviderError(f"unexpected Ollama response: {str(data)[:200]}") from exc


@dataclass
class AnthropicProvider:
    client: httpx.Client
    api_key: str
    model: str = ANTHROPIC_DEFAULT_MODEL
    name: str = "anthropic"
    remote: bool = True

    def complete(self, system: str, user: str, schema: dict[str, object]) -> str:
        headers = {"x-api-key": self.api_key, "anthropic-version": "2023-06-01"}
        payload = {
            "model": self.model,
            "max_tokens": 800,
            "temperature": 0,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        data = _post(self.client, ANTHROPIC_URL, payload, headers, timeout=60.0)
        try:
            return "".join(block["text"] for block in data["content"] if block.get("type") == "text")
        except (KeyError, TypeError) as exc:
            raise ProviderError(f"unexpected Anthropic response: {str(data)[:200]}") from exc


@dataclass
class OpenAIProvider:
    client: httpx.Client
    api_key: str
    model: str
    name: str = "openai"
    remote: bool = True

    def complete(self, system: str, user: str, schema: dict[str, object]) -> str:
        payload = {
            "model": self.model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        data = _post(self.client, OPENAI_URL, payload, {"Authorization": f"Bearer {self.api_key}"}, timeout=60.0)
        try:
            return str(data["choices"][0]["message"]["content"])
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError(f"unexpected OpenAI response: {str(data)[:200]}") from exc


@dataclass
class ProviderChoice:
    provider: Provider
    notices: list[str] = field(default_factory=list)


def make_provider(name: str, model: str | None, client: httpx.Client, ollama_url: str | None = None) -> ProviderChoice:
    if name == "ollama":
        provider = OllamaProvider.connect(client, model, ollama_url)
        notices = []
        if provider.remote:
            notices.append(
                f"Ollama model {provider.model} runs on Ollama's cloud: redacted excerpts leave this machine"
            )
        return ProviderChoice(provider, notices)
    if name == "anthropic":
        key = os.environ.get("ANTHROPIC_API_KEY")
        if not key:
            raise ProviderError("--provider anthropic needs ANTHROPIC_API_KEY")
        return ProviderChoice(
            AnthropicProvider(client, key, model or ANTHROPIC_DEFAULT_MODEL),
            ["AI provider anthropic is remote: redacted excerpts of flagged files leave this machine"],
        )
    if name == "openai":
        key = os.environ.get("OPENAI_API_KEY")
        if not key:
            raise ProviderError("--provider openai needs OPENAI_API_KEY")
        if not model:
            raise ProviderError("--provider openai needs --model")
        return ProviderChoice(
            OpenAIProvider(client, key, model),
            ["AI provider openai is remote: redacted excerpts of flagged files leave this machine"],
        )
    raise ProviderError(f"unknown provider {name!r} (use ollama, openai or anthropic)")


def _post(
    client: httpx.Client, url: str, payload: dict[str, object], headers: dict[str, str], timeout: float
) -> dict[str, object]:
    try:
        resp = client.post(url, json=payload, headers=headers, timeout=timeout)
    except httpx.HTTPError as exc:
        raise ProviderError(f"{type(exc).__name__} talking to {httpx.URL(url).host}") from exc
    if resp.status_code >= 400:
        raise ProviderError(f"HTTP {resp.status_code} from {httpx.URL(url).host}: {_short(resp.text)}")
    try:
        data = resp.json()
    except ValueError as exc:
        raise ProviderError("provider returned non-JSON") from exc
    if not isinstance(data, dict):
        raise ProviderError("provider returned an unexpected JSON shape")
    return data


def _short(text: str) -> str:
    return re.sub(r"\s+", " ", text)[:200]
