"""Module A: LanceDB-backed semantic cache.

Caches (prompt, response) pairs keyed by embedding similarity so that
semantically equivalent prompts can be served without hitting the local
worker or cloud router.
"""
from __future__ import annotations

import hashlib
import logging
import time
from typing import Optional

from smoe.engine.core.types import (
    DEFAULT_CACHE_URI,
    SEMANTIC_CACHE_SIMILARITY_THRESHOLD,
    CacheEntry,
)

logger = logging.getLogger("smoe.cache_engine")


def _hash_embedding(text: str, dim: int = 64) -> list[float]:
    """Deterministic lightweight embedding fallback (no model download).

    Used when no real embedding backend is configured; production
    deployments should inject a real embedder via `embed_fn`.
    """
    digest = hashlib.sha256(text.lower().encode("utf-8")).digest()
    return [b / 255.0 for b in digest[:dim]]


def _cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    norm_a = sum(x * x for x in a) ** 0.5
    norm_b = sum(y * y for y in b) ** 0.5
    if norm_a == 0 or norm_b == 0:
        return 0.0
    return dot / (norm_a * norm_b)


class CacheEngine:
    """Semantic cache backed by LanceDB, with an in-memory fallback.

    If `lancedb` is not installed or the table cannot be opened, the
    engine degrades to an in-memory list so the rest of the gateway can
    keep functioning (e.g. in test environments).
    """

    def __init__(
        self,
        uri: str = DEFAULT_CACHE_URI,
        table_name: str = "smoe_cache",
        embed_fn=None,
        similarity_threshold: float = SEMANTIC_CACHE_SIMILARITY_THRESHOLD,
    ) -> None:
        self.uri = uri
        self.table_name = table_name
        self.embed_fn = embed_fn or _hash_embedding
        self.similarity_threshold = similarity_threshold
        self._memory_store: list[CacheEntry] = []
        self._db = None
        self._table = None
        self._init_backend()

    def _init_backend(self) -> None:
        if self.uri.startswith("memory://"):
            logger.info("CacheEngine: using in-memory cache backend")
            self._db = None
            self._table = None
            return
        try:
            import lancedb  # type: ignore

            self._db = lancedb.connect(self.uri)
            if self.table_name in self._db.table_names():
                self._table = self._db.open_table(self.table_name)
            else:
                self._table = None
            logger.info("CacheEngine: connected to LanceDB at %s", self.uri)
        except Exception as exc:  # pragma: no cover - exercised when lancedb absent
            logger.warning(
                "CacheEngine: LanceDB unavailable (%s); falling back to in-memory cache",
                exc,
            )
            self._db = None
            self._table = None

    def _all_entries(self) -> list[CacheEntry]:
        if self._table is not None:
            try:
                return self._table.to_pandas().to_dict("records")  # type: ignore
            except Exception:  # pragma: no cover
                return self._memory_store
        return self._memory_store

    def lookup(self, prompt: str) -> tuple[Optional[str], Optional[float]]:
        """Return (response, similarity) for the closest cached prompt, if
        it exceeds the similarity threshold."""
        query_embedding = self.embed_fn(prompt)
        best_response, best_score = None, 0.0
        for entry in self._all_entries():
            score = _cosine_similarity(query_embedding, entry["embedding"])
            if score > best_score:
                best_score, best_response = score, entry["response"]
        if best_score >= self.similarity_threshold:
            logger.info("CacheEngine: cache hit (similarity=%.3f)", best_score)
            return best_response, best_score
        return None, None

    def insert(self, prompt: str, response: str, intent: str = "unknown") -> None:
        entry: CacheEntry = {
            "prompt": prompt,
            "response": response,
            "embedding": self.embed_fn(prompt),
            "intent": intent,
            "created_at": time.time(),
        }
        if self._db is not None:
            try:
                if self._table is None:
                    self._table = self._db.create_table(self.table_name, data=[entry])
                else:
                    self._table.add([entry])
                return
            except Exception as exc:  # pragma: no cover
                logger.warning("CacheEngine: failed to write to LanceDB (%s)", exc)
        self._memory_store.append(entry)

    def size(self) -> int:
        return len(self._all_entries())
