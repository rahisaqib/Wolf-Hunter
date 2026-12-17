#!/usr/bin/env python3
"""Wolf Hunter platform — provider-agnostic LLM client.

Supports Anthropic Messages API, OpenAI-compatible Chat Completions (OpenAI,
gateways, vLLM, etc.) and Ollama's OpenAI-compatible endpoint. Usage is recorded
to the store's llm_usage table and rolled up into the task's token/turn counters.
"""

import json
import re
from dataclasses import dataclass

import requests


@dataclass
class LLMResult:
    text: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    model: str = ""
    provider: str = ""
    error: str = ""


class LLMParseError(ValueError):
    """Raised when the model's reply does not contain a usable JSON object."""


def estimate_tokens(value):
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    return max(1, len(text) // 4)


def parse_json_object(text):
    """Extract a JSON object from a model reply (handles ```json fences / prose)."""
    if not text or not str(text).strip():
        raise LLMParseError("empty LLM response")
    cleaned = str(text).strip()

    fence = re.search(r"```(?:json)?\s*(.*?)```", cleaned, re.DOTALL | re.IGNORECASE)
    if fence:
        cleaned = fence.group(1).strip()

    try:
        obj = json.loads(cleaned)
        if isinstance(obj, dict):
            return obj
    except ValueError:
        pass

    # Fallback: scan for the outermost {...} block.
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        candidate = cleaned[start:end + 1]
        try:
            obj = json.loads(candidate)
            if isinstance(obj, dict):
                return obj
        except ValueError:
            pass
    raise LLMParseError("reply did not contain a valid JSON object")


class LLMClient:
    """Thin multi-provider chat client. Safe to call from worker threads."""

    def __init__(self, settings, store=None):
        self.settings = settings
        self.store = store

    def available(self):
        return bool(self.settings.resolve_llm().get("configured"))

    def status(self):
        resolved = self.settings.resolve_llm()
        return {
            "configured": resolved["configured"],
            "provider": resolved["provider"],
            "model": resolved["model"],
            "base_url": resolved["base_url"],
        }

    def complete(self, messages, system=None, *, task_id=None, role="worker",
                 max_tokens=2048, temperature=0.2):
        """Send one chat completion request. Never raises; errors are returned."""
        resolved = self.settings.resolve_llm()
        provider = resolved["provider"]
        model = resolved["model"]
        api_key = resolved["api_key"]
        base_url = resolved["base_url"]

        if not resolved["configured"]:
            return LLMResult(model=model, provider=provider,
                             error="no LLM configured (set WH_LLM_API_KEY or ANTHROPIC_API_KEY / OPENAI_API_KEY)")

        try:
            timeout = int(getattr(self.settings, "llm_timeout", 60) or 60)
            if provider == "anthropic":
                text, prompt_tokens, completion_tokens = self._call_anthropic(
                    messages, system, model, api_key, base_url, max_tokens, temperature, timeout)
            else:
                text, prompt_tokens, completion_tokens = self._call_openai(
                    messages, system, model, api_key, base_url, max_tokens, temperature, timeout)
        except requests.RequestException as e:
            return LLMResult(model=model, provider=provider, error=f"request failed: {e}")
        except Exception as e:  # malformed provider response
            return LLMResult(model=model, provider=provider, error=str(e))

        if prompt_tokens <= 0:
            prompt_tokens = estimate_tokens(system or "") + sum(
                estimate_tokens(m.get("content", "")) for m in messages)
        if completion_tokens <= 0:
            completion_tokens = estimate_tokens(text)

        if self.store is not None:
            try:
                self.store.add_usage(task_id, role, model, prompt_tokens, completion_tokens)
            except Exception:
                pass

        return LLMResult(text=text, prompt_tokens=prompt_tokens,
                         completion_tokens=completion_tokens, model=model, provider=provider)

    # ── providers ───────────────────────────────────────────────
    @staticmethod
    def _call_anthropic(messages, system, model, api_key, base_url, max_tokens, temperature, timeout=60):
        url = f"{base_url}/v1/messages"
        headers = {
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        payload = {
            "model": model,
            "max_tokens": int(max_tokens),
            "messages": [
                {"role": "assistant" if m.get("role") == "assistant" else "user",
                 "content": str(m.get("content", ""))}
                for m in messages
            ],
            "temperature": temperature,
        }
        if system:
            payload["system"] = system
        resp = requests.post(url, headers=headers, json=payload, timeout=timeout)
        if resp.status_code >= 400:
            raise ValueError(f"Anthropic HTTP {resp.status_code}: {resp.text[:300]}")
        data = resp.json()
        text = "".join(part.get("text", "") for part in (data.get("content") or [])
                       if isinstance(part, dict) and part.get("type") == "text")
        usage = data.get("usage") or {}
        return text, int(usage.get("input_tokens") or 0), int(usage.get("output_tokens") or 0)

    @staticmethod
    def _call_openai(messages, system, model, api_key, base_url, max_tokens, temperature, timeout=60):
        url = f"{base_url}/chat/completions"
        headers = {"content-type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        chat = []
        if system:
            chat.append({"role": "system", "content": system})
        chat.extend({"role": m.get("role") or "user", "content": str(m.get("content", ""))}
                    for m in messages)
        payload = {
            "model": model,
            "messages": chat,
            "max_tokens": int(max_tokens),
            "temperature": temperature,
        }
        resp = requests.post(url, headers=headers, json=payload, timeout=timeout)
        if resp.status_code >= 400:
            raise ValueError(f"OpenAI-compatible HTTP {resp.status_code}: {resp.text[:300]}")
        data = resp.json()
        choices = data.get("choices") or []
        message = (choices[0].get("message") if choices else {}) or {}
        content = message.get("content", "")
        if isinstance(content, list):
            content = "".join(
                str(p.get("text", "")) for p in content if isinstance(p, dict))
        usage = data.get("usage") or {}
        return (content or "", int(usage.get("prompt_tokens") or 0),
                int(usage.get("completion_tokens") or 0))
