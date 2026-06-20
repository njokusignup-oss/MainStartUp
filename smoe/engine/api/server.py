"""FastAPI app exposing REST, SSE, and WebSocket interfaces to the gateway."""
from __future__ import annotations

import json
import logging

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from smoe.engine.core.gateway import Gateway

logger = logging.getLogger("smoe.api")

app = FastAPI(title="SMOE Engine")
gateway = Gateway()


class ChatRequest(BaseModel):
    prompt: str


@app.on_event("startup")
async def on_startup() -> None:
    await gateway.startup()


@app.get("/health")
async def health():
    model_health = await gateway.model_manager.health_check()
    return {
        **model_health,
        "metrics": gateway.get_metrics(),
    }


@app.post("/v1/chat")
async def chat(request: ChatRequest):
    result = await gateway.handle_request(request.prompt)
    return result


@app.get("/v1/chat/stream")
async def chat_stream(prompt: str):
    async def event_stream():
        result = await gateway.handle_request(prompt)
        yield f"data: {json.dumps(result, default=str)}\n\n"

    return StreamingResponse(event_stream(), media_type="text/event-stream")


@app.websocket("/v1/ws")
async def chat_ws(websocket: WebSocket):
    await websocket.accept()
    try:
        while True:
            prompt = await websocket.receive_text()
            result = await gateway.handle_request(prompt)
            await websocket.send_json(json.loads(json.dumps(result, default=str)))
    except WebSocketDisconnect:
        logger.info("WebSocket client disconnected")
