"""FastAPI server — runs all 5 agents in parallel, then generates a report."""

from __future__ import annotations

import asyncio
import json
import logging
import queue
import uuid
from typing import AsyncGenerator

from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from google.adk.agents.run_config import RunConfig, StreamingMode
from google.adk.runners import Runner
from google.adk.sessions.in_memory_session_service import InMemorySessionService
from google.genai import types
from pydantic import BaseModel
from sse_starlette.sse import EventSourceResponse

from .agent import (
    recon_agent,
    sqli_agent,
    xss_agent,
    auth_agent,
    ssrf_agent,
    report_agent,
)

load_dotenv()

logger = logging.getLogger(__name__)

# ── Agent registry ──────────────────────────────────────────────────────────

AGENTS = [
    {"agent": recon_agent, "frontend_id": "recon", "name": "Recon Scanner"},
    {"agent": sqli_agent, "frontend_id": "sqli", "name": "SQL Injection Probe"},
    {"agent": xss_agent, "frontend_id": "xss", "name": "XSS Scanner"},
    {"agent": auth_agent, "frontend_id": "auth", "name": "Auth Auditor"},
    {"agent": ssrf_agent, "frontend_id": "ssrf", "name": "SSRF Detector"},
]

# ── FastAPI app ─────────────────────────────────────────────────────────────

app = FastAPI(title="Siege API")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class ScanRequest(BaseModel):
    url: str


class QueueLogHandler(logging.Handler):
    """Captures siege.tools log messages into a queue for SSE streaming."""

    def __init__(self, q: asyncio.Queue):
        super().__init__()
        self.q = q

    def emit(self, record: logging.LogRecord):
        try:
            self.q.put_nowait(record.getMessage())
        except asyncio.QueueFull:
            pass


def _extract_text(content: types.Content | None) -> str:
    if not content or not content.parts:
        return ""
    return "".join(p.text or "" for p in content.parts if hasattr(p, "text"))


# ── Per-agent runner ────────────────────────────────────────────────────────

async def _run_single_agent(
    agent_def: dict,
    event_queue: asyncio.Queue,
    log_queue: asyncio.Queue,
) -> str:
    """Run one sub-agent to completion, pushing SSE events into event_queue.

    Returns the agent's final text output (findings).
    """
    fe_id = agent_def["frontend_id"]
    agent = agent_def["agent"]

    session_service = InMemorySessionService()
    runner = Runner(agent=agent, app_name="siege", session_service=session_service)

    user_id = f"user-{uuid.uuid4().hex[:8]}"
    session_id = f"session-{uuid.uuid4().hex[:8]}"
    await session_service.create_session(
        app_name="siege", user_id=user_id, session_id=session_id,
    )

    # Signal agent start
    await event_queue.put(json.dumps({
        "type": "agent_start",
        "agent_id": fe_id,
        "name": agent_def["name"],
    }))

    message = types.Content(
        role="user",
        parts=[types.Part.from_text(text="Run your security scan now.")],
    )

    final_text = ""

    try:
        async for event in runner.run_async(
            user_id=user_id,
            session_id=session_id,
            new_message=message,
            run_config=RunConfig(streaming_mode=StreamingMode.NONE),
        ):
            # Drain Daytona tool logs
            while not log_queue.empty():
                try:
                    msg = log_queue.get_nowait()
                    await event_queue.put(json.dumps({
                        "type": "log",
                        "agent_id": fe_id,
                        "message": f"[daytona] {msg}",
                    }))
                except asyncio.QueueEmpty:
                    break

            # Tool calls
            for fc in event.get_function_calls():
                if fc.name == "create_sandbox":
                    await event_queue.put(json.dumps({
                        "type": "log",
                        "agent_id": fe_id,
                        "message": "Creating isolated sandbox...",
                    }))
                elif fc.name == "run_command":
                    cmd = (fc.args or {}).get("command", "")
                    display = cmd if len(cmd) < 120 else cmd[:117] + "..."
                    await event_queue.put(json.dumps({
                        "type": "log",
                        "agent_id": fe_id,
                        "message": f"$ {display}",
                    }))
                elif fc.name == "destroy_sandbox":
                    await event_queue.put(json.dumps({
                        "type": "log",
                        "agent_id": fe_id,
                        "message": "Destroying sandbox...",
                    }))

            # Tool responses
            for fr in event.get_function_responses():
                # Drain logs accumulated during tool execution
                while not log_queue.empty():
                    try:
                        msg = log_queue.get_nowait()
                        await event_queue.put(json.dumps({
                            "type": "log",
                            "agent_id": fe_id,
                            "message": f"[daytona] {msg}",
                        }))
                    except asyncio.QueueEmpty:
                        break

                resp = fr.response or {}
                if isinstance(resp, dict):
                    if fr.name == "create_sandbox" and resp.get("status") == "ready":
                        await event_queue.put(json.dumps({
                            "type": "log",
                            "agent_id": fe_id,
                            "message": f"Sandbox ready ({resp.get('sandbox_id', 'unknown')[:8]}...)",
                        }))
                    elif fr.name == "run_command":
                        output = resp.get("output", "")
                        if output:
                            for line in output.strip().split("\n")[:10]:
                                line = line.strip()
                                if line:
                                    await event_queue.put(json.dumps({
                                        "type": "log",
                                        "agent_id": fe_id,
                                        "message": line[:200],
                                    }))
                    elif fr.name == "destroy_sandbox":
                        await event_queue.put(json.dumps({
                            "type": "log",
                            "agent_id": fe_id,
                            "message": "Sandbox destroyed",
                        }))

            # Agent text output
            if event.content and not event.partial:
                text = _extract_text(event.content)
                if text:
                    final_text = text
                    for line in text.strip().split("\n"):
                        line = line.strip()
                        if line:
                            await event_queue.put(json.dumps({
                                "type": "log",
                                "agent_id": fe_id,
                                "message": line[:300],
                            }))

    except Exception as e:
        logger.error(f"Agent {fe_id} failed: {e}", exc_info=True)
        await event_queue.put(json.dumps({
            "type": "log",
            "agent_id": fe_id,
            "message": f"Error: {e}",
        }))

    # Mark agent complete
    has_vuln = any(
        kw in final_text.lower()
        for kw in ["vulnerability", "vuln", "critical", "high", "missing", "exposed", "weak"]
    ) if final_text else False

    await event_queue.put(json.dumps({
        "type": "agent_complete",
        "agent_id": fe_id,
        "found_vulnerability": has_vuln,
    }))

    return final_text


# ── Report generation ───────────────────────────────────────────────────────

async def _generate_report(findings: dict[str, str]) -> str:
    """Use the report agent to compile a final report from all agent findings."""
    session_service = InMemorySessionService()
    runner = Runner(
        agent=report_agent, app_name="siege", session_service=session_service,
    )

    user_id = f"user-{uuid.uuid4().hex[:8]}"
    session_id = f"session-{uuid.uuid4().hex[:8]}"
    await session_service.create_session(
        app_name="siege", user_id=user_id, session_id=session_id,
    )

    findings_text = "\n\n".join(
        f"=== {name} ===\n{text}" for name, text in findings.items() if text
    )

    message = types.Content(
        role="user",
        parts=[types.Part.from_text(
            text=f"Compile a security report from these agent findings:\n\n{findings_text}"
        )],
    )

    final_text = ""
    async for event in runner.run_async(
        user_id=user_id,
        session_id=session_id,
        new_message=message,
        run_config=RunConfig(streaming_mode=StreamingMode.NONE),
    ):
        if event.content and not event.partial:
            text = _extract_text(event.content)
            if text:
                final_text = text

    return final_text


# ── Main scan orchestrator ──────────────────────────────────────────────────

async def _run_scan(target_url: str) -> AsyncGenerator[str, None]:
    """Run all 5 agents in parallel, then generate a final report."""
    event_queue: asyncio.Queue = asyncio.Queue()
    log_queue: asyncio.Queue = asyncio.Queue()

    # Attach log handler for Daytona tool logs
    tools_logger = logging.getLogger("siege.tools")
    log_handler = QueueLogHandler(log_queue)
    log_handler.setLevel(logging.INFO)
    tools_logger.addHandler(log_handler)

    # Launch all agents concurrently
    tasks = [
        asyncio.create_task(_run_single_agent(agent_def, event_queue, log_queue))
        for agent_def in AGENTS
    ]

    # Yield events as they come in while agents are running
    try:
        while True:
            # Check if all tasks are done
            all_done = all(t.done() for t in tasks)

            # Drain all available events
            while not event_queue.empty():
                try:
                    data = event_queue.get_nowait()
                    yield data
                except asyncio.QueueEmpty:
                    break

            if all_done:
                # Final drain
                while not event_queue.empty():
                    try:
                        data = event_queue.get_nowait()
                        yield data
                    except asyncio.QueueEmpty:
                        break
                break

            # Wait briefly for more events
            try:
                data = await asyncio.wait_for(event_queue.get(), timeout=0.5)
                yield data
            except asyncio.TimeoutError:
                continue

    finally:
        tools_logger.removeHandler(log_handler)

    # Collect findings from all agents
    findings: dict[str, str] = {}
    for agent_def, task in zip(AGENTS, tasks):
        try:
            findings[agent_def["name"]] = task.result()
        except Exception as e:
            findings[agent_def["name"]] = f"Agent failed: {e}"

    # Generate consolidated report
    yield json.dumps({
        "type": "log",
        "agent_id": "recon",
        "message": "Generating final report...",
    })

    try:
        report = await _generate_report(findings)
    except Exception as e:
        logger.error(f"Report generation failed: {e}", exc_info=True)
        # Fallback: concatenate findings
        report = "\n\n".join(
            f"## {name}\n{text}" for name, text in findings.items() if text
        )

    yield json.dumps({"type": "final_report", "content": report})
    yield json.dumps({"type": "scan_complete"})


# ── Endpoints ───────────────────────────────────────────────────────────────

@app.post("/api/scan")
async def start_scan(request: ScanRequest):
    """Start a scan and return SSE stream of events."""

    async def event_generator():
        try:
            async for data in _run_scan(request.url):
                yield {"data": data}
        except Exception as e:
            logger.error(f"Scan error: {e}", exc_info=True)
            yield {"data": json.dumps({"type": "error", "message": str(e)})}

    return EventSourceResponse(event_generator())


@app.get("/api/health")
async def health():
    return {"status": "ok"}
