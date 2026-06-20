import pytest

from smoe.engine.core.cache_engine import CacheEngine
from smoe.engine.core.local_worker import LocalWorker
from smoe.engine.core.model_manager import ModelManager, select_model_for_ram
from smoe.engine.core.types import IntentType, ModelStatus


# --- CacheEngine -------------------------------------------------------

def test_cache_engine_miss_then_hit():
    cache = CacheEngine(uri="memory://test")
    response, similarity = cache.lookup("hello there")
    assert response is None
    assert similarity is None

    cache.insert("hello there", "hi!")
    response, similarity = cache.lookup("hello there")
    assert response == "hi!"
    assert similarity == pytest.approx(1.0, abs=1e-6)


def test_cache_engine_dissimilar_prompt_is_miss():
    cache = CacheEngine(uri="memory://test2")
    cache.insert("what is the capital of France", "Paris")
    response, _ = cache.lookup("write me a haiku about the ocean")
    assert response is None


# --- LocalWorker intent triage ------------------------------------------

@pytest.mark.parametrize(
    "prompt,expected",
    [
        ("def foo():\n    return 1", IntentType.CODE),
        ("write a poem about the moon", IntentType.CREATIVE),
        ("analyze the trade-offs of microservice architecture", IntentType.COMPLEX),
        ("hi", IntentType.SIMPLE),
    ],
)
def test_local_worker_classify_intent(prompt, expected):
    worker = LocalWorker()
    assert worker.classify_intent(prompt) == expected


# --- ModelManager (Task 1) ----------------------------------------------

@pytest.mark.parametrize(
    "ram_gb,expected_model",
    [
        (4.0, "phi3:mini-4k-instruct-q4"),
        (7.5, "llama3:8b-instruct-q4_K_M"),
        (12.0, "gemma2:9b-it-q4_0"),
        (20.0, "llama3:8b-instruct-q8_0"),
    ],
)
def test_select_model_for_ram_tiers(ram_gb, expected_model):
    tier = select_model_for_ram(ram_gb)
    assert tier["model"] == expected_model


def test_model_manager_selects_model_from_ram_override():
    manager = ModelManager(ram_override_gb=5.0)
    model = manager.select_model()
    assert model == "phi3:mini-4k-instruct-q4"
    assert manager.get_active_model() == model


@pytest.mark.asyncio
async def test_model_manager_health_check_reports_headroom():
    manager = ModelManager(ram_override_gb=10.0)
    manager.select_model()
    health = await manager.health_check()
    assert health["active_model"] == "gemma2:9b-it-q4_0"
    assert health["available_ram_gb"] == 10.0
    assert health["ram_headroom_gb"] == pytest.approx(10.0 - 5.4, abs=1e-6)
    assert "ollama_running" in health


@pytest.mark.asyncio
async def test_model_manager_startup_check_handles_unreachable_ollama(monkeypatch):
    manager = ModelManager(ram_override_gb=3.0, host="http://localhost:1")

    async def fake_is_running():
        return False

    async def fake_start_ollama():
        return False

    monkeypatch.setattr(manager, "is_ollama_running", fake_is_running)
    monkeypatch.setattr(manager, "start_ollama", fake_start_ollama)

    model = await manager.startup_check()
    assert model == "phi3:mini-4k-instruct-q4"
    health = await manager.health_check()
    assert health["status"] == ModelStatus.ERROR.value
