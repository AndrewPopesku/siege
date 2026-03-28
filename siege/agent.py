"""Siege agent definitions — backward compatibility shim for Google ADK.

The actual agent architecture is in siege/agents/.
ADK requires a root_agent at the module level for discovery.
"""

from .agents.reporter import reporter_agent

# ADK compatibility — the server uses the phased orchestrator directly
root_agent = reporter_agent
