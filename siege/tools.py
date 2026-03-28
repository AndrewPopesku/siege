"""Daytona sandbox tools for security agents.

Each sub-agent gets tools to:
1. Create an isolated sandbox with a vulnerable target app running on localhost
2. Execute shell commands inside the sandbox to scan the target
3. Tear down the sandbox when done
"""

from __future__ import annotations

import logging
import time

from google.adk.tools import ToolContext

from .vuln_server import SERVER_CODE

logger = logging.getLogger(__name__)

_daytona_client = None

TARGET_PORT = 3000
TARGET_URL = f"http://localhost:{TARGET_PORT}"


def _get_daytona():
    """Lazy-init the Daytona client (reads from env vars)."""
    global _daytona_client
    if _daytona_client is None:
        from daytona_sdk import Daytona
        _daytona_client = Daytona()
    return _daytona_client


def create_sandbox(tool_context: ToolContext) -> dict:
    """Create an isolated Daytona sandbox with a vulnerable test target running on localhost:3000.

    The sandbox contains a deliberately vulnerable web application for security testing.
    Use run_command with curl to scan http://localhost:3000.

    Returns:
        A dict with sandbox_id, target_url, and available endpoints.
    """
    existing_id = tool_context.state.get("sandbox_id")
    if existing_id:
        return {"sandbox_id": existing_id, "target_url": TARGET_URL, "status": "already_exists"}

    import uuid as _uuid
    from daytona_sdk import CreateSandboxFromSnapshotParams
    daytona = _get_daytona()
    # Use a unique suffix to avoid name collisions
    short_id = _uuid.uuid4().hex[:8]
    agent_name = tool_context.agent_name or "agent"

    params = CreateSandboxFromSnapshotParams(
        language="python",
        name=f"siege-{short_id}",
        labels={"siege-agent": agent_name},
        auto_stop_interval=30,
        ephemeral=True,
    )

    try:
        logger.info(f"[{agent_name}] Creating Daytona sandbox...")
        sandbox = daytona.create(params, timeout=120)
        tool_context.state["sandbox_id"] = sandbox.id
        logger.info(f"[{agent_name}] Sandbox created: {sandbox.id[:8]}...")

        # Deploy the vulnerable web app
        logger.info(f"[{agent_name}] Uploading vulnerable target app...")
        sandbox.fs.upload_file(SERVER_CODE.encode(), "/tmp/vuln_server.py")
        logger.info(f"[{agent_name}] Starting target on port {TARGET_PORT}...")
        sandbox.process.exec(
            "nohup python3 /tmp/vuln_server.py > /tmp/vuln_server.log 2>&1 &",
            timeout=10,
        )
        time.sleep(2)

        # Verify it's running
        check = sandbox.process.exec(
            f"curl -s -o /dev/null -w '%{{http_code}}' {TARGET_URL}/",
            timeout=10,
        )
        status = "ready" if check.result.strip() == "200" else "server_issue"
        logger.info(f"[{agent_name}] Target status: {status} (HTTP {check.result.strip()})")

        return {
            "sandbox_id": sandbox.id,
            "target_url": TARGET_URL,
            "status": status,
            "http_check": check.result.strip(),
            "endpoints": [
                "/ - Homepage with navigation",
                "/search?q=TERM - Search (test XSS here)",
                "/product?id=NUM - Product page (test SQLi here)",
                "/login - Login form (test auth here, try admin:admin)",
                "/admin - Admin panel (no auth check!)",
                "/dashboard?role=user - Dashboard (test parameter tampering)",
                "/api/users - User API (no auth, info disclosure)",
                "/api/config - App configuration (info disclosure)",
                "/fetch?url=URL - URL fetcher (test SSRF here)",
                "/ping?host=HOST - Ping tool (test command injection)",
                "/download?file=FILE - File download (test path traversal)",
                "/redirect?url=URL - Redirector (test open redirect)",
                "/robots.txt - Robots file",
                "/.env - Exposed environment file",
                "/.git/config - Exposed git config",
                "/server-status - Server status page",
                "/phpinfo.php - PHP info (simulated)",
                "/debug - Debug endpoint (info disclosure)",
                "/backup - Backup info (info disclosure)",
            ],
        }
    except Exception as e:
        logger.error(f"Failed to create sandbox: {e}")
        return {"error": str(e)}


def run_command(command: str, tool_context: ToolContext) -> dict:
    """Execute a shell command inside the sandbox.

    Args:
        command: The shell command to run (e.g. 'curl -sI http://localhost:3000').

    Returns:
        A dict with the command output or error.
    """
    sandbox_id = tool_context.state.get("sandbox_id")
    if not sandbox_id:
        return {"error": "No sandbox created yet. Call create_sandbox first."}

    daytona = _get_daytona()
    try:
        sandbox = daytona.get(sandbox_id)
        response = sandbox.process.exec(command, timeout=60)
        return {"exit_code": response.exit_code, "output": response.result}
    except Exception as e:
        logger.error(f"Command failed: {e}")
        return {"error": str(e)}


def destroy_sandbox(tool_context: ToolContext) -> dict:
    """Destroy the sandbox and clean up resources.

    Returns:
        A dict confirming deletion.
    """
    sandbox_id = tool_context.state.get("sandbox_id")
    if not sandbox_id:
        return {"status": "no_sandbox"}

    daytona = _get_daytona()
    try:
        sandbox = daytona.get(sandbox_id)
        daytona.delete(sandbox)
        tool_context.state["sandbox_id"] = ""
        return {"status": "deleted", "sandbox_id": sandbox_id}
    except Exception as e:
        logger.error(f"Failed to delete sandbox {sandbox_id}: {e}")
        return {"error": str(e)}
