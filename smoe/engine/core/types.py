"""Shared enums, TypedDicts, and constants for the SMOE engine."""
from __future__ import annotations

from enum import Enum
from typing import Any, Optional, TypedDict


class IntentType(str, Enum):
    SIMPLE = "simple"
    CODE = "code"
    COMPLEX = "complex"
    CREATIVE = "creative"
    UNKNOWN = "unknown"


class CloudProvider(str, Enum):
    ANTHROPIC = "anthropic"
    OPENAI = "openai"


class RouteDecision(str, Enum):
    CACHE_HIT = "cache_hit"
    LOCAL = "local"
    CLOUD = "cloud"


class CircuitState(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class ModelStatus(str, Enum):
    NOT_PULLED = "not_pulled"
    PULLING = "pulling"
    READY = "ready"
    ERROR = "error"


class CacheEntry(TypedDict):
    prompt: str
    response: str
    embedding: list[float]
    intent: str
    created_at: float


class RequestContext(TypedDict, total=False):
    prompt: str
    intent: IntentType
    route: RouteDecision
    provider: Optional[CloudProvider]
    model: Optional[str]
    latency_ms: float
    cache_similarity: Optional[float]


class EngineMetrics(TypedDict):
    cache_hits: int
    cache_misses: int
    local_requests: int
    cloud_requests: int
    circuit_breaker_trips: int
    total_requests: int


class ModelHealth(TypedDict):
    active_model: str
    status: str
    available_ram_gb: float
    ram_headroom_gb: float
    ollama_running: bool


# --- Constants -------------------------------------------------------------

DEFAULT_CACHE_URI = "/data/smoe_cache.lance"
DEFAULT_OLLAMA_HOST = "http://localhost:11434"
SEMANTIC_CACHE_SIMILARITY_THRESHOLD = 0.92
CIRCUIT_BREAKER_FAILURE_THRESHOLD = 5
CIRCUIT_BREAKER_RESET_SECONDS = 30

# RAM tier (min_gb_available, model_id, footprint_gb), ordered ascending.
MODEL_QUANT_TABLE: list[dict[str, Any]] = [
    {"max_gb": 6, "model": "phi3:mini-4k-instruct-q4", "footprint_gb": 2.2},
    {"max_gb": 9, "model": "llama3:8b-instruct-q4_K_M", "footprint_gb": 4.5},
    {"max_gb": 14, "model": "gemma2:9b-it-q4_0", "footprint_gb": 5.4},
    {"max_gb": None, "model": "llama3:8b-instruct-q8_0", "footprint_gb": 8.5},
]
