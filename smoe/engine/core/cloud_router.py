"""Module C: streaming cloud fallback via Anthropic or OpenAI."""
from __future__ import annotations

import logging
import os
from typing import AsyncIterator, Optional

import httpx

from smoe.engine.core.types import CloudProvider

logger = logging.getLogger("smoe.cloud_router")

_ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"
_OPENAI_URL = "https://api.openai.com/v1/chat/completions"


class CloudRouter:
    """Routes a prompt to the configured cloud provider and streams the
    response back as text chunks."""

    def __init__(
        self,
        provider: CloudProvider = CloudProvider.ANTHROPIC,
        anthropic_api_key: Optional[str] = None,
        openai_api_key: Optional[str] = None,
        anthropic_model: str = "claude-sonnet-4-6",
        openai_model: str = "gpt-4o-mini",
    ) -> None:
        self.provider = provider
        self.anthropic_api_key = anthropic_api_key or os.environ.get("ANTHROPIC_API_KEY")
        self.openai_api_key = openai_api_key or os.environ.get("OPENAI_API_KEY")
        self.anthropic_model = anthropic_model
        self.openai_model = openai_model

    def is_configured(self) -> bool:
        if self.provider == CloudProvider.ANTHROPIC:
            return bool(self.anthropic_api_key)
        return bool(self.openai_api_key)

    async def stream_generate(self, prompt: str, timeout: float = 60.0) -> AsyncIterator[str]:
        if self.provider == CloudProvider.ANTHROPIC:
            async for chunk in self._stream_anthropic(prompt, timeout):
                yield chunk
        else:
            async for chunk in self._stream_openai(prompt, timeout):
                yield chunk

    async def _stream_anthropic(self, prompt: str, timeout: float) -> AsyncIterator[str]:
        if not self.anthropic_api_key:
            raise RuntimeError("ANTHROPIC_API_KEY is not configured")
        headers = {
            "x-api-key": self.anthropic_api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        body = {
            "model": self.anthropic_model,
            "max_tokens": 1024,
            "stream": True,
            "messages": [{"role": "user", "content": prompt}],
        }
        async with httpx.AsyncClient(timeout=timeout) as client:
            async with client.stream("POST", _ANTHROPIC_URL, headers=headers, json=body) as resp:
                resp.raise_for_status()
                async for line in resp.aiter_lines():
                    if line.startswith("data: "):
                        yield line[len("data: "):]

    async def _stream_openai(self, prompt: str, timeout: float) -> AsyncIterator[str]:
        if not self.openai_api_key:
            raise RuntimeError("OPENAI_API_KEY is not configured")
        headers = {
            "Authorization": f"Bearer {self.openai_api_key}",
            "content-type": "application/json",
        }
        body = {
            "model": self.openai_model,
            "stream": True,
            "messages": [{"role": "user", "content": prompt}],
        }
        async with httpx.AsyncClient(timeout=timeout) as client:
            async with client.stream("POST", _OPENAI_URL, headers=headers, json=body) as resp:
                resp.raise_for_status()
                async for line in resp.aiter_lines():
                    if line.startswith("data: "):
                        yield line[len("data: "):]
