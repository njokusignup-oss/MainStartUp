"""IGC (Intent-Gated-Cache) orchestrator: ties the cache, local worker and
cloud router together behind a circuit breaker, and exposes engine metrics.
"""
from __future__ import annotations

import logging
import time
from typing import Optional

from smoe.engine.core.cache_engine import CacheEngine
from smoe.engine.core.cloud_router import CloudRouter
from smoe.engine.core.local_worker import LocalWorker
from smoe.engine.core.model_manager import ModelManager
from smoe.engine.core.types import (
    CIRCUIT_BREAKER_FAILURE_THRESHOLD,
    CIRCUIT_BREAKER_RESET_SECONDS,
    CircuitState,
    EngineMetrics,
    IntentType,
    RequestContext,
    RouteDecision,
)

logger = logging.getLogger("smoe.gateway")


class CircuitBreaker:
    """Simple circuit breaker guarding the local worker. Trips to OPEN
    after too many consecutive failures, then probes again after a cooldown."""

    def __init__(
        self,
        failure_threshold: int = CIRCUIT_BREAKER_FAILURE_THRESHOLD,
        reset_seconds: float = CIRCUIT_BREAKER_RESET_SECONDS,
    ) -> None:
        self.failure_threshold = failure_threshold
        self.reset_seconds = reset_seconds
        self.state = CircuitState.CLOSED
        self._failures = 0
        self._opened_at: Optional[float] = None

    def allow_request(self) -> bool:
        if self.state == CircuitState.OPEN:
            if self._opened_at and (time.time() - self._opened_at) >= self.reset_seconds:
                self.state = CircuitState.HALF_OPEN
                return True
            return False
        return True

    def record_success(self) -> None:
        self._failures = 0
        self.state = CircuitState.CLOSED
        self._opened_at = None

    def record_failure(self) -> None:
        self._failures += 1
        if self._failures >= self.failure_threshold:
            self.state = CircuitState.OPEN
            self._opened_at = time.time()
            logger.warning("CircuitBreaker: tripped OPEN after %d failures", self._failures)


class Gateway:
    """Top-level orchestrator: cache -> local worker -> cloud fallback."""

    def __init__(
        self,
        cache_engine: Optional[CacheEngine] = None,
        local_worker: Optional[LocalWorker] = None,
        cloud_router: Optional[CloudRouter] = None,
        model_manager: Optional[ModelManager] = None,
    ) -> None:
        self.cache_engine = cache_engine or CacheEngine()
        self.local_worker = local_worker or LocalWorker()
        self.cloud_router = cloud_router or CloudRouter()
        self.model_manager = model_manager or ModelManager()
        self.circuit_breaker = CircuitBreaker()
        self.metrics: EngineMetrics = {
            "cache_hits": 0,
            "cache_misses": 0,
            "local_requests": 0,
            "cloud_requests": 0,
            "circuit_breaker_trips": 0,
            "total_requests": 0,
        }

    async def startup(self) -> None:
        """Run before the server accepts requests: select/pull the model
        and wire it into the local worker."""
        await self.model_manager.startup_check()
        self.local_worker.set_model(self.model_manager.get_active_model())
        logger.info("Gateway: startup complete, active model=%s", self.model_manager.get_active_model())

    async def handle_request(self, prompt: str) -> RequestContext:
        start = time.time()
        self.metrics["total_requests"] += 1

        cached_response, similarity = self.cache_engine.lookup(prompt)
        if cached_response is not None:
            self.metrics["cache_hits"] += 1
            return {
                "prompt": prompt,
                "intent": IntentType.UNKNOWN,
                "route": RouteDecision.CACHE_HIT,
                "provider": None,
                "model": None,
                "latency_ms": (time.time() - start) * 1000,
                "cache_similarity": similarity,
            }
        self.metrics["cache_misses"] += 1

        intent = self.local_worker.classify_intent(prompt)

        if intent in (IntentType.SIMPLE, IntentType.CODE) and self.circuit_breaker.allow_request():
            try:
                response = await self.local_worker.generate(prompt)
                self.circuit_breaker.record_success()
                self.metrics["local_requests"] += 1
                self.cache_engine.insert(prompt, response, intent.value)
                return {
                    "prompt": prompt,
                    "intent": intent,
                    "route": RouteDecision.LOCAL,
                    "provider": None,
                    "model": self.local_worker.model,
                    "latency_ms": (time.time() - start) * 1000,
                    "cache_similarity": None,
                }
            except Exception as exc:
                logger.warning("Gateway: local worker failed (%s); falling back to cloud", exc)
                self.circuit_breaker.record_failure()
                if self.circuit_breaker.state == CircuitState.OPEN:
                    self.metrics["circuit_breaker_trips"] += 1

        chunks = []
        async for chunk in self.cloud_router.stream_generate(prompt):
            chunks.append(chunk)
        response = "".join(chunks)
        self.metrics["cloud_requests"] += 1
        self.cache_engine.insert(prompt, response, intent.value)
        return {
            "prompt": prompt,
            "intent": intent,
            "route": RouteDecision.CLOUD,
            "provider": self.cloud_router.provider,
            "model": None,
            "latency_ms": (time.time() - start) * 1000,
            "cache_similarity": None,
        }

    def get_metrics(self) -> EngineMetrics:
        return dict(self.metrics)  # type: ignore[return-value]
