"""FastAPI server — phased orchestration: Recon → Attack → Validate → Report."""

from __future__ import annotations

import asyncio
import json
import logging
import re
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

from .agents.executors import EXECUTOR_AGENTS, RECON_AGENTS
from .agents.validator import validator_agent
from .agents.reporter import reporter_agent
from .findings import Finding, ScanReport, Severity

load_dotenv()

logger = logging.getLogger(__name__)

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


# ── Single agent runner ────────────────────────────────────────────────────

async def _run_single_agent(
    agent_def: dict,
    event_queue: asyncio.Queue,
    log_queue: asyncio.Queue,
    phase: str = "attack",
) -> str:
    """Run one agent to completion, pushing SSE events. Returns final text output."""
    fe_id = agent_def["frontend_id"]
    agent = agent_def["agent"]

    session_service = InMemorySessionService()
    runner = Runner(agent=agent, app_name="siege", session_service=session_service)

    user_id = f"user-{uuid.uuid4().hex[:8]}"
    session_id = f"session-{uuid.uuid4().hex[:8]}"
    await session_service.create_session(
        app_name="siege", user_id=user_id, session_id=session_id,
    )

    await event_queue.put(json.dumps({
        "type": "agent_start",
        "agent_id": fe_id,
        "name": agent_def["name"],
        "phase": phase,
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

    has_vuln = any(
        kw in final_text.lower()
        for kw in ["vulnerability", "vuln", "critical", "high", "missing", "exposed", "weak"]
    ) if final_text else False

    await event_queue.put(json.dumps({
        "type": "agent_complete",
        "agent_id": fe_id,
        "found_vulnerability": has_vuln,
        "phase": phase,
    }))

    return final_text


def _extract_json_findings(text: str) -> list[dict]:
    """Extract JSON findings array from agent output."""
    # Look for ```json ... ``` blocks
    match = re.search(r'```json\s*([\s\S]*?)```', text)
    if match:
        try:
            data = json.loads(match.group(1).strip())
            if isinstance(data, list):
                return data
        except json.JSONDecodeError:
            pass
    # Try parsing the whole text as JSON
    try:
        data = json.loads(text.strip())
        if isinstance(data, list):
            return data
    except json.JSONDecodeError:
        pass
    return []


def _parse_findings(raw_findings: list[dict], agent_id: str) -> list[Finding]:
    """Convert raw JSON findings into Finding objects."""
    findings = []
    for raw in raw_findings:
        try:
            findings.append(Finding(
                title=raw.get("title", "Unknown Finding"),
                severity=Severity(raw.get("severity", "Info")),
                vuln_type=raw.get("vuln_type", "info_disclosure"),
                description=raw.get("description", ""),
                evidence=raw.get("evidence", ""),
                remediation=raw.get("remediation", ""),
                endpoint=raw.get("endpoint", ""),
                parameter=raw.get("parameter", ""),
                payload=raw.get("payload", ""),
                agent_id=agent_id,
            ))
        except (ValueError, KeyError) as e:
            logger.warning(f"Skipping malformed finding from {agent_id}: {e}")
    return findings


# ── LLM-based validation ──────────────────────────────────────────────────

async def _run_validator(all_findings: list[Finding], event_queue: asyncio.Queue) -> tuple[list[Finding], list[Finding]]:
    """Run the validator agent to cross-check findings."""
    await event_queue.put(json.dumps({
        "type": "phase_start",
        "phase": "validation",
        "message": "Validating findings...",
    }))

    findings_text = json.dumps([f.to_dict() for f in all_findings], indent=2)

    session_service = InMemorySessionService()
    runner = Runner(agent=validator_agent, app_name="siege", session_service=session_service)
    user_id = f"user-{uuid.uuid4().hex[:8]}"
    session_id = f"session-{uuid.uuid4().hex[:8]}"
    await session_service.create_session(app_name="siege", user_id=user_id, session_id=session_id)

    message = types.Content(
        role="user",
        parts=[types.Part.from_text(
            text=f"Validate these {len(all_findings)} security findings:\n\n{findings_text}"
        )],
    )

    final_text = ""
    async for event in runner.run_async(
        user_id=user_id, session_id=session_id, new_message=message,
        run_config=RunConfig(streaming_mode=StreamingMode.NONE),
    ):
        if event.content and not event.partial:
            text = _extract_text(event.content)
            if text:
                final_text = text

    # Parse validator output
    validated = []
    rejected = []
    match = re.search(r'```json\s*([\s\S]*?)```', final_text)
    if match:
        try:
            result = json.loads(match.group(1).strip())
            validated = _parse_findings(result.get("validated", []), "validator")
            rejected_raw = result.get("rejected", [])
            for r in rejected_raw:
                try:
                    rejected.append(Finding(
                        title=r.get("title", "Unknown"),
                        severity=Severity(r.get("severity", "Info")),
                        vuln_type=r.get("vuln_type", "info_disclosure"),
                        description=r.get("reason", "Rejected during validation"),
                        evidence="",
                        remediation="",
                    ))
                except (ValueError, KeyError):
                    pass
        except json.JSONDecodeError:
            logger.warning("Validator output not parseable, passing all findings through")
            validated = all_findings

    if not validated and all_findings:
        # Fallback: if validator fails, pass all findings through
        validated = all_findings

    await event_queue.put(json.dumps({
        "type": "phase_complete",
        "phase": "validation",
        "validated_count": len(validated),
        "rejected_count": len(rejected),
    }))

    return validated, rejected


# ── Report generation ──────────────────────────────────────────────────────

async def _generate_report(report: ScanReport, event_queue: asyncio.Queue) -> str:
    """Use the reporter agent to compile a professional report."""
    await event_queue.put(json.dumps({
        "type": "phase_start",
        "phase": "reporting",
        "message": "Generating report...",
    }))

    findings_text = json.dumps(report.to_dict(), indent=2)

    session_service = InMemorySessionService()
    runner = Runner(agent=reporter_agent, app_name="siege", session_service=session_service)
    user_id = f"user-{uuid.uuid4().hex[:8]}"
    session_id = f"session-{uuid.uuid4().hex[:8]}"
    await session_service.create_session(app_name="siege", user_id=user_id, session_id=session_id)

    message = types.Content(
        role="user",
        parts=[types.Part.from_text(
            text=f"Generate a professional security report from these validated findings:\n\n{findings_text}"
        )],
    )

    final_text = ""
    async for event in runner.run_async(
        user_id=user_id, session_id=session_id, new_message=message,
        run_config=RunConfig(streaming_mode=StreamingMode.NONE),
    ):
        if event.content and not event.partial:
            text = _extract_text(event.content)
            if text:
                final_text = text

    await event_queue.put(json.dumps({
        "type": "phase_complete",
        "phase": "reporting",
    }))

    return final_text if final_text else report.to_markdown()


# ── Drain helper ───────────────────────────────────────────────────────────

async def _drain_queue(queue: asyncio.Queue) -> list[str]:
    """Drain all items from a queue."""
    items = []
    while not queue.empty():
        try:
            items.append(queue.get_nowait())
        except asyncio.QueueEmpty:
            break
    return items


# ── Main scan orchestrator ─────────────────────────────────────────────────

async def _run_scan(target_url: str) -> AsyncGenerator[str, None]:
    """Phased orchestration: Recon → Attack → Validate → Report."""
    event_queue: asyncio.Queue = asyncio.Queue()
    log_queue: asyncio.Queue = asyncio.Queue()

    tools_logger = logging.getLogger("siege.tools")
    log_handler = QueueLogHandler(log_queue)
    log_handler.setLevel(logging.INFO)
    tools_logger.addHandler(log_handler)

    all_findings: list[Finding] = []

    try:
        # ── Phase 1: Reconnaissance ────────────────────────────────────
        yield json.dumps({
            "type": "phase_start",
            "phase": "recon",
            "message": "Phase 1: Reconnaissance — mapping attack surface",
        })

        recon_tasks = [
            asyncio.create_task(
                _run_single_agent(agent_def, event_queue, log_queue, phase="recon")
            )
            for agent_def in RECON_AGENTS
        ]

        while not all(t.done() for t in recon_tasks):
            for data in await _drain_queue(event_queue):
                yield data
            try:
                data = await asyncio.wait_for(event_queue.get(), timeout=0.5)
                yield data
            except asyncio.TimeoutError:
                continue

        for data in await _drain_queue(event_queue):
            yield data

        # Parse recon findings
        for agent_def, task in zip(RECON_AGENTS, recon_tasks):
            try:
                text = task.result()
                raw = _extract_json_findings(text)
                findings = _parse_findings(raw, agent_def["frontend_id"])
                all_findings.extend(findings)
            except Exception as e:
                logger.error(f"Recon agent failed: {e}")

        yield json.dumps({
            "type": "phase_complete",
            "phase": "recon",
            "findings_count": len(all_findings),
        })

        # ── Phase 2: Attack (executors in parallel) ────────────────────
        yield json.dumps({
            "type": "phase_start",
            "phase": "attack",
            "message": f"Phase 2: Attack — launching {len(EXECUTOR_AGENTS)} executors in parallel",
        })

        attack_tasks = [
            asyncio.create_task(
                _run_single_agent(agent_def, event_queue, log_queue, phase="attack")
            )
            for agent_def in EXECUTOR_AGENTS
        ]

        while not all(t.done() for t in attack_tasks):
            for data in await _drain_queue(event_queue):
                yield data
            try:
                data = await asyncio.wait_for(event_queue.get(), timeout=0.5)
                yield data
            except asyncio.TimeoutError:
                continue

        for data in await _drain_queue(event_queue):
            yield data

        # Parse attack findings
        for agent_def, task in zip(EXECUTOR_AGENTS, attack_tasks):
            try:
                text = task.result()
                raw = _extract_json_findings(text)
                findings = _parse_findings(raw, agent_def["frontend_id"])
                all_findings.extend(findings)
            except Exception as e:
                logger.error(f"Executor {agent_def['frontend_id']} failed: {e}")

        yield json.dumps({
            "type": "phase_complete",
            "phase": "attack",
            "findings_count": len(all_findings),
        })

        # ── Phase 3: Validation ────────────────────────────────────────
        yield json.dumps({
            "type": "phase_start",
            "phase": "validation",
            "message": f"Phase 3: Validation — cross-checking {len(all_findings)} findings",
        })

        validated, rejected = await _run_validator(all_findings, event_queue)

        for data in await _drain_queue(event_queue):
            yield data

        # ── Phase 4: Reporting ─────────────────────────────────────────
        report = ScanReport(
            target_url=target_url,
            findings=all_findings,
            validated_findings=validated,
            rejected_findings=rejected,
        )

        yield json.dumps({
            "type": "phase_start",
            "phase": "reporting",
            "message": f"Phase 4: Report — compiling {len(validated)} validated findings",
        })

        report_text = await _generate_report(report, event_queue)

        for data in await _drain_queue(event_queue):
            yield data

        # ── Emit final results ─────────────────────────────────────────
        yield json.dumps({
            "type": "final_report",
            "content": report_text,
            "structured": report.to_dict(),
        })
        yield json.dumps({"type": "scan_complete"})

    finally:
        tools_logger.removeHandler(log_handler)


# ── Endpoints ──────────────────────────────────────────────────────────────

@app.post("/api/scan")
async def start_scan(request: ScanRequest):
    """Start a phased scan and return SSE stream."""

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
