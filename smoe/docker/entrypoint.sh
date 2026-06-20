#!/usr/bin/env bash
set -euo pipefail

ollama serve >/var/log/ollama.log 2>&1 &

echo "[entrypoint] waiting for Ollama..."
for i in $(seq 1 30); do
    if curl -fsS http://localhost:11434/api/tags >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

echo "[entrypoint] running ModelManager startup check"
python -c "
import asyncio
from smoe.engine.core.model_manager import ModelManager

async def main():
    manager = ModelManager()
    model = await manager.startup_check()
    print(f'[entrypoint] active model: {model}')

asyncio.run(main())
"

echo "[entrypoint] starting SMOE API server"
exec uvicorn smoe.engine.api.server:app --host 0.0.0.0 --port 8080
