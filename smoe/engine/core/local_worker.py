"""Module B: Ollama-backed intent triage and local generation."""
from __future__ import annotations

import logging
import re
from typing import AsyncIterator, Optional

import httpx

from smoe.engine.core.types import DEFAULT_OLLAMA_HOST, IntentType

logger = logging.getLogger("smoe.local_worker")

_CODE_PATTERN = re.compile(
    r"\b(def |class |import |function|```|SELECT |console\.log|fn main)\b", re.IGNORECASE
)
_CREATIVE_PATTERN = re.compile(
    r"\b(poem|story|write a|imagine|haiku|lyrics)\b", re.IGNORECASE
)
_COMPLEX_PATTERN = re.compile(
    r"\b(analyze|architecture|design|compare|evaluate|strategy|trade-?off)\b", re.IGNORECASE
)


class LocalWorker:
    """Performs cheap intent triage and, for simple intents, generation
    using a locally running Ollama model."""

    def __init__(self, host: str = DEFAULT_OLLAMA_HOST, model: Optional[str] = None) -> None:
        self.host = host.rstrip("/")
        self.model = model

    def set_model(self, model: str) -> None:
        self.model = model

    def classify_intent(self, prompt: str) -> IntentType:
        if _CODE_PATTERN.search(prompt):
            return IntentType.CODE
        if _CREATIVE_PATTERN.search(prompt):
            return IntentType.CREATIVE
        if _COMPLEX_PATTERN.search(prompt) or len(prompt) > 400:
            return IntentType.COMPLEX
        if len(prompt.split()) <= 40:
            return IntentType.SIMPLE
        return IntentType.UNKNOWN

    async def generate(self, prompt: str, timeout: float = 30.0) -> str:
        if not self.model:
            raise RuntimeError("LocalWorker has no active model configured")
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(
                f"{self.host}/api/generate",
                json={"model": self.model, "prompt": prompt, "stream": False},
            )
            resp.raise_for_status()
            data = resp.json()
            return data.get("response", "")

    async def stream_generate(self, prompt: str, timeout: float = 60.0) -> AsyncIterator[str]:
        if not self.model:
            raise RuntimeError("LocalWorker has no active model configured")
        async with httpx.AsyncClient(timeout=timeout) as client:
            async with client.stream(
                "POST",
                f"{self.host}/api/generate",
                json={"model": self.model, "prompt": prompt, "stream": True},
            ) as resp:
                resp.raise_for_status()
                async for line in resp.aiter_lines():
                    if not line:
                        continue
                    yield line

    async def is_available(self) -> bool:
        try:
            async with httpx.AsyncClient(timeout=3.0) as client:
                resp = await client.get(f"{self.host}/api/tags")
                return resp.status_code == 200
        except Exception:
            return False
