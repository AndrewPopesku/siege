"""Siege: Multi-agent security scanner using Daytona sandboxes.

Architecture:
- root_agent (orchestrator): accepts user request, delegates to specialist sub-agents
- recon_agent: headers, tech stack, open paths
- sqli_agent: SQL injection testing
- xss_agent: Cross-site scripting testing
- auth_agent: Authentication/authorization weakness testing
- ssrf_agent: Server-side request forgery testing

Each sub-agent creates a Daytona sandbox with a vulnerable target app
running on localhost:3000, then scans it using curl.
"""

from google.adk.agents import Agent

from .tools import create_sandbox, destroy_sandbox, run_command

SANDBOX_TOOLS = [create_sandbox, run_command, destroy_sandbox]

_SANDBOX_ENV = """
SANDBOX ENVIRONMENT:
- Call create_sandbox first. It deploys a vulnerable web app on http://localhost:3000.
- The response lists all available endpoints — use them for your tests.
- Use curl for ALL HTTP requests against http://localhost:3000.
- Only curl and basic shell tools (grep, sed, awk, cat, echo) are available.
- Always call destroy_sandbox when finished.
"""

# --- Sub-agents ---

recon_agent = Agent(
    model="gemini-2.5-flash",
    name="recon_agent",
    description="Performs target reconnaissance - HTTP headers, tech stack, security headers, common paths.",
    instruction=f"""You are a reconnaissance security agent.
{_SANDBOX_ENV}
RECON STEPS (run each via run_command):
- HTTP headers: curl -sI http://localhost:3000/ — analyze Server, X-Powered-By, etc.
- Security headers: check for missing X-Frame-Options, CSP, HSTS, X-Content-Type-Options
- Cookie flags: check Set-Cookie for HttpOnly, Secure, SameSite
- Robots.txt: curl -s http://localhost:3000/robots.txt
- Sensitive paths: probe /.env, /.git/config, /server-status, /phpinfo.php, /admin, /api/users
  For each: curl -s -o /dev/null -w 'STATUS_CODE' http://localhost:3000/path (check if 200 vs 404)
- Crawl homepage for links: curl -s http://localhost:3000/

REPORTING: structured summary with each finding, category, and severity (critical/high/medium/low/info).""",
    tools=SANDBOX_TOOLS,
)

sqli_agent = Agent(
    model="gemini-2.5-flash",
    name="sqli_agent",
    description="Tests for SQL injection vulnerabilities in URL parameters.",
    instruction=f"""You are a SQL injection testing agent.
{_SANDBOX_ENV}
SQLi TESTING STEPS:
- Test /product?id=1 with SQLi payloads:
  - curl -s "http://localhost:3000/product?id=1'"
  - curl -s "http://localhost:3000/product?id=1 OR 1=1"
  - curl -s "http://localhost:3000/product?id=1 UNION SELECT 1,2,3--"
- Test /search?q= with similar payloads
- Check responses for SQL error strings: mysql, syntax error, query, SELECT, FROM
- Note: look for error messages that reveal database details

REPORTING: for each finding include URL, parameter, payload, error evidence, and severity.""",
    tools=SANDBOX_TOOLS,
)

xss_agent = Agent(
    model="gemini-2.5-flash",
    name="xss_agent",
    description="Tests for Cross-Site Scripting (XSS) vulnerabilities.",
    instruction=f"""You are an XSS testing agent.
{_SANDBOX_ENV}
XSS TESTING STEPS:
- Test /search?q= with XSS payloads:
  - curl -s "http://localhost:3000/search?q=<script>alert(1)</script>"
  - curl -s "http://localhost:3000/search?q=<img src=x onerror=alert(1)>"
  - curl -s 'http://localhost:3000/search?q="><script>alert(1)</script>'
- Check if the payload appears unencoded in the response body
- Test /fetch?url= with javascript: payloads
- Check if Content-Security-Policy header exists: curl -sI http://localhost:3000/

REPORTING: for each finding include URL, parameter, payload, whether reflected unencoded, and severity.""",
    tools=SANDBOX_TOOLS,
)

auth_agent = Agent(
    model="gemini-2.5-flash",
    name="auth_agent",
    description="Tests authentication and authorization weaknesses.",
    instruction=f"""You are an authentication testing agent.
{_SANDBOX_ENV}
AUTH TESTING STEPS:
- Access /admin without auth: curl -s http://localhost:3000/admin
- Access /api/users without auth: curl -s http://localhost:3000/api/users
- Access /dashboard?role=admin (parameter tampering): curl -s "http://localhost:3000/dashboard?role=admin"
- Test login with default creds: curl -s -X POST -d "username=admin&password=admin" http://localhost:3000/login
- Test username enumeration: try a non-existent user and see if error differs
  curl -s -X POST -d "username=nonexistent&password=test" http://localhost:3000/login
  curl -s -X POST -d "username=admin&password=wrong" http://localhost:3000/login
- Check cookie flags: curl -sI http://localhost:3000/ and examine Set-Cookie

REPORTING: for each finding include endpoint, issue, evidence, and severity.""",
    tools=SANDBOX_TOOLS,
)

ssrf_agent = Agent(
    model="gemini-2.5-flash",
    name="ssrf_agent",
    description="Tests for Server-Side Request Forgery (SSRF) and open redirect vulnerabilities.",
    instruction=f"""You are an SSRF and open redirect testing agent.
{_SANDBOX_ENV}
SSRF/REDIRECT TESTING STEPS:
- Test /fetch?url= with SSRF payloads:
  - curl -s "http://localhost:3000/fetch?url=http://127.0.0.1:3000/api/users"
  - curl -s "http://localhost:3000/fetch?url=http://169.254.169.254/latest/meta-data/"
  - curl -s "http://localhost:3000/fetch?url=file:///etc/passwd"
- Test /redirect?url= with open redirect payloads:
  - curl -sI "http://localhost:3000/redirect?url=http://evil.com" — check Location header
  - curl -sI "http://localhost:3000/redirect?url=//evil.com"
- Check if the /fetch endpoint actually makes server-side requests or just reflects the URL

REPORTING: for each finding include endpoint, parameter, payload, evidence, and severity.""",
    tools=SANDBOX_TOOLS,
)

# --- Report compiler (no tools, just LLM) ---

report_agent = Agent(
    model="gemini-2.5-flash",
    name="report_agent",
    description="Compiles individual agent findings into a unified security report.",
    instruction="""You are a security report compiler. You receive findings from 5 security scanning agents.

Compile a single unified vulnerability report with:
1. Each vulnerability on its own line, formatted as:
   SEVERITY - Vulnerability Title
   Description of the finding and evidence.
   Remediation: how to fix it.

Use these severity levels: Critical, High, Medium, Low, Info.
Group findings by severity (Critical first, then High, Medium, Low, Info).
Include ALL findings from ALL agents. Do not skip any.
Be concise but include the key evidence (URLs, payloads, response snippets).""",
)

# Keep root_agent for ADK compatibility (not used by our server)
root_agent = report_agent
