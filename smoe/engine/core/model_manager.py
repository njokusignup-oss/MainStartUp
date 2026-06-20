"""ModelManager: startup quantization selection and model lifecycle for Ollama.

Selects the right local model for the host's available RAM, ensures it is
pulled, and starts Ollama if it isn't already running. Wired into
Gateway.startup() so the server never accepts requests without a usable
local model configured.
"""
from __future__ import annotations

import asyncio
import logging
import os
import shutil
import subprocess
import time
from typing import AsyncIterator, Optional

import httpx
import psutil

from smoe.engine.core.types import DEFAULT_OLLAMA_HOST, MODEL_QUANT_TABLE, ModelHealth, ModelStatus

logger = logging.getLogger("smoe.model_manager")


def select_model_for_ram(available_gb: float) -> dict:
    """Pick the quantization tier for the given amount of available RAM,
    per MODEL_QUANT_TABLE (ascending max_gb, last entry has no ceiling)."""
    for tier in MODEL_QUANT_TABLE:
        if tier["max_gb"] is None or available_gb < tier["max_gb"]:
            return tier
    return MODEL_QUANT_TABLE[-1]


class ModelManager:
    def __init__(
        self,
        host: str = DEFAULT_OLLAMA_HOST,
        ram_override_gb: Optional[float] = None,
        http_client: Optional[httpx.AsyncClient] = None,
    ) -> None:
        self.host = host.rstrip("/")
        self.ram_override_gb = ram_override_gb or _env_ram_override()
        self._http_client = http_client
        self._active_model: Optional[str] = None
        self._status: ModelStatus = ModelStatus.NOT_PULLED
        self._selected_tier: Optional[dict] = None

    # -- RAM / selection -----------------------------------------------

    def get_available_ram_gb(self) -> float:
        if self.ram_override_gb is not None:
            return self.ram_override_gb
        return psutil.virtual_memory().available / (1024**3)

    def select_model(self) -> str:
        available_gb = self.get_available_ram_gb()
        tier = select_model_for_ram(available_gb)
        self._selected_tier = tier
        headroom = available_gb - tier["footprint_gb"]
        logger.info(
            "ModelManager: %.2fGB RAM available -> selected %s "
            "(footprint=%.1fGB, headroom=%.2fGB, reason='matched RAM tier max_gb=%s')",
            available_gb,
            tier["model"],
            tier["footprint_gb"],
            headroom,
            tier["max_gb"],
        )
        self._active_model = tier["model"]
        return tier["model"]

    # -- Ollama lifecycle ------------------------------------------------

    def _client(self) -> httpx.AsyncClient:
        return self._http_client or httpx.AsyncClient(timeout=10.0)

    async def is_ollama_running(self) -> bool:
        try:
            async with self._client() as client:
                resp = await client.get(f"{self.host}/api/tags")
                return resp.status_code == 200
        except Exception:
            return False

    async def start_ollama(self) -> bool:
        if shutil.which("ollama") is None:
            logger.error("ModelManager: ollama binary not found on PATH; cannot start")
            return False
        logger.info("ModelManager: Ollama not running, starting `ollama serve`")
        subprocess.Popen(
            ["ollama", "serve"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        for _ in range(20):
            if await self.is_ollama_running():
                return True
            await asyncio.sleep(0.5)
        return False

    async def is_model_pulled(self, model: str) -> bool:
        try:
            async with self._client() as client:
                resp = await client.get(f"{self.host}/api/tags")
                resp.raise_for_status()
                data = resp.json()
                return any(m.get("name") == model for m in data.get("models", []))
        except Exception as exc:
            logger.warning("ModelManager: failed to check pulled models (%s)", exc)
            return False

    async def pull_model(self, model: str) -> bool:
        logger.info("ModelManager: pulling model %s", model)
        try:
            async with self._client() as client:
                async with client.stream(
                    "POST", f"{self.host}/api/pull", json={"name": model}, timeout=None
                ) as resp:
                    resp.raise_for_status()
                    async for line in resp.aiter_lines():
                        if line:
                            self._log_pull_progress(model, line)
            return True
        except Exception as exc:
            logger.error("ModelManager: failed to pull %s (%s)", model, exc)
            return False

    def _log_pull_progress(self, model: str, line: str) -> None:
        import json

        try:
            payload = json.loads(line)
            status = payload.get("status", "")
            logger.info("ModelManager: [pull %s] %s", model, status)
        except Exception:
            logger.debug("ModelManager: [pull %s] %s", model, line)

    # -- Orchestration -----------------------------------------------------

    async def startup_check(self) -> str:
        """Run the full startup flow: select model, ensure Ollama is up,
        ensure the model is pulled. Returns the active model id."""
        model = self.select_model()

        if not await self.is_ollama_running():
            started = await self.start_ollama()
            if not started:
                self._status = ModelStatus.ERROR
                logger.error("ModelManager: could not reach or start Ollama")
                return model

        if await self.is_model_pulled(model):
            logger.info("ModelManager: %s already pulled", model)
            self._status = ModelStatus.READY
            return model

        self._status = ModelStatus.PULLING
        success = await self.pull_model(model)
        self._status = ModelStatus.READY if success else ModelStatus.ERROR
        return model

    def get_active_model(self) -> str:
        if self._active_model is None:
            return self.select_model()
        return self._active_model

    async def health_check(self) -> ModelHealth:
        available_gb = self.get_available_ram_gb()
        tier = self._selected_tier or select_model_for_ram(available_gb)
        ollama_running = await self.is_ollama_running()
        return {
            "active_model": self.get_active_model(),
            "status": self._status.value,
            "available_ram_gb": round(available_gb, 2),
            "ram_headroom_gb": round(available_gb - tier["footprint_gb"], 2),
            "ollama_running": ollama_running,
        }


def _env_ram_override() -> Optional[float]:
    value = os.environ.get("SMOE_MAX_RAM_GB")
    if value:
        try:
            return float(value)
        except ValueError:
            return None
    return None
