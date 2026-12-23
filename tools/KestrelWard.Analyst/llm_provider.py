"""Abstração de provedor de LLM (Etapa 15) — o `ILlmProvider` do projeto, em Python.

Objetivo: rodar 100% grátis (Ollama/Llama local), 100% pago (DeepSeek/Claude/Gemini) ou misto, trocando por config.
Nenhuma chave vem de arquivo versionado — SÓ de variável de ambiente. O import deste módulo não exige rede nem SDKs:
cada provedor importa o que precisa dentro do método, então os testes/evals usam o `StubProvider` offline.

Cada provedor declara `is_local` — a guarda de PII (`pii_guard`) usa isso para decidir o que pode sair da máquina.
"""
from __future__ import annotations

import os
from typing import Protocol, runtime_checkable

HTTP_TIMEOUT = 60


@runtime_checkable
class LlmProvider(Protocol):
    name: str
    model: str
    is_local: bool

    def complete(self, system: str, prompt: str) -> str:
        """Devolve o texto da resposta do modelo para (system, prompt)."""
        ...


class ProviderError(RuntimeError):
    pass


def _require_env(var: str, provider: str) -> str:
    val = os.environ.get(var, "").strip()
    if not val:
        raise ProviderError(f"{provider}: defina {var} no ambiente (a chave nunca vem de config versionada).")
    return val


def _http_post_json(url: str, headers: dict, payload: dict) -> dict:
    import json
    import urllib.request
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={**headers, "Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:  # noqa: S310 (URL vem da config do operador)
        return json.loads(resp.read().decode("utf-8"))


class StubProvider:
    """Provedor determinístico, sem rede: para testes, evals e demonstração offline.

    Não é um modelo de verdade — ele resume a entrada de forma previsível, deixando claro que é um stub. Trata-se
    como LOCAL (não sai nada da máquina)."""
    name = "stub"
    is_local = True

    def __init__(self, model: str = "stub-1", canned: str | None = None):
        self.model = model
        self._canned = canned

    def complete(self, system: str, prompt: str) -> str:
        if self._canned is not None:
            return self._canned
        # Resposta determinística e auditável: ecoa o número de itens de contexto e a pergunta.
        n_ctx = prompt.count("[DOC ")
        first_line = next((ln for ln in prompt.splitlines() if ln.startswith("PERGUNTA:")), "PERGUNTA: (n/d)")
        return (f"[STUB] Análise baseada em {n_ctx} trecho(s) de contexto. {first_line}\n"
                "Proposta (NÃO executada): revisar os eventos citados e, se confirmado, propor regra ao humano.")


class OllamaProvider:
    """Modelo local via Ollama (http://localhost:11434). Grátis e on-prem — é o padrão seguro."""
    is_local = True

    def __init__(self, model: str = "llama3.1", host: str | None = None):
        self.name = "ollama"
        self.model = model
        self.host = (host or os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")).rstrip("/")

    def complete(self, system: str, prompt: str) -> str:
        try:
            out = _http_post_json(f"{self.host}/api/chat", {}, {
                "model": self.model, "stream": False,
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}],
            })
        except Exception as ex:  # noqa: BLE001
            raise ProviderError(f"ollama indisponível em {self.host}: {ex}") from ex
        return (out.get("message") or {}).get("content", "")


class AnthropicProvider:
    """Claude via API Anthropic. Chave em ANTHROPIC_API_KEY. EXTERNO (sujeito à guarda de PII)."""
    is_local = False

    def __init__(self, model: str = "claude-opus-4-8"):
        self.name = "anthropic"
        self.model = model

    def complete(self, system: str, prompt: str) -> str:
        key = _require_env("ANTHROPIC_API_KEY", "anthropic")
        out = _http_post_json("https://api.anthropic.com/v1/messages",
                              {"x-api-key": key, "anthropic-version": "2023-06-01"},
                              {"model": self.model, "max_tokens": 1024, "system": system,
                               "messages": [{"role": "user", "content": prompt}]})
        parts = out.get("content") or []
        return "".join(p.get("text", "") for p in parts if isinstance(p, dict))


class OpenAICompatProvider:
    """Provedor compatível com a API OpenAI (DeepSeek e afins). base_url + chave por env. EXTERNO."""
    is_local = False

    def __init__(self, model: str = "deepseek-chat", name: str = "deepseek",
                 base_url: str = "https://api.deepseek.com/v1", api_key_env: str = "DEEPSEEK_API_KEY"):
        self.name = name
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key_env = api_key_env

    def complete(self, system: str, prompt: str) -> str:
        key = _require_env(self.api_key_env, self.name)
        out = _http_post_json(f"{self.base_url}/chat/completions", {"Authorization": f"Bearer {key}"},
                              {"model": self.model, "messages": [
                                  {"role": "system", "content": system}, {"role": "user", "content": prompt}]})
        choices = out.get("choices") or []
        return (choices[0].get("message", {}).get("content", "") if choices else "")


class GeminiProvider:
    """Google Gemini via API. Chave em GEMINI_API_KEY. EXTERNO."""
    is_local = False

    def __init__(self, model: str = "gemini-1.5-pro"):
        self.name = "gemini"
        self.model = model

    def complete(self, system: str, prompt: str) -> str:
        key = _require_env("GEMINI_API_KEY", "gemini")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent?key={key}"
        out = _http_post_json(url, {}, {
            "system_instruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": prompt}]}]})
        cands = out.get("candidates") or []
        if not cands:
            return ""
        parts = (cands[0].get("content") or {}).get("parts") or []
        return "".join(p.get("text", "") for p in parts if isinstance(p, dict))


# Fábrica por nome. 'stub' e 'ollama' são locais; os demais são externos (chave por env).
_EXTERNAL = {
    "anthropic": lambda model: AnthropicProvider(model or "claude-opus-4-8"),
    "deepseek": lambda model: OpenAICompatProvider(model or "deepseek-chat", "deepseek",
                                                   "https://api.deepseek.com/v1", "DEEPSEEK_API_KEY"),
    "gemini": lambda model: GeminiProvider(model or "gemini-1.5-pro"),
}


def make_provider(name: str, model: str = "") -> LlmProvider:
    key = (name or "stub").strip().lower()
    if key == "stub":
        return StubProvider(model or "stub-1")
    if key == "ollama":
        return OllamaProvider(model or "llama3.1")
    if key in _EXTERNAL:
        return _EXTERNAL[key](model)
    raise ProviderError(f"provedor desconhecido: {name!r} (use: stub, ollama, anthropic, deepseek, gemini)")


def available_providers() -> dict[str, bool]:
    """Mapa nome -> is_local, para listagem/diagnóstico."""
    return {"stub": True, "ollama": True, "anthropic": False, "deepseek": False, "gemini": False}
