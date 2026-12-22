"""CanaryCell — local pre-install review and Skill Guard for AI agent skills and MCP servers."""

__version__ = "1.2.0"

from .sandbox import audit, audit_text, scan_skills  # noqa: E402

__all__ = ["__version__", "audit", "audit_text", "scan_skills"]
