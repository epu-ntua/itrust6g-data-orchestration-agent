"""
app/services/log_beauty.py
──────────────────────────
Emoji-enhanced logging formatter for the Data Orchestrator Agent.

Attaches a custom formatter to every log handler at startup so that each
log line carries, right after its timestamp, a component emoji (derived from
the logger name) and a severity indicator.  No existing log call needs to change.

Usage (called once in main.py after logging.basicConfig):
    from app.services.log_beauty import install_emoji_formatter
    install_emoji_formatter()
"""

from __future__ import annotations

import logging
import re

# ── Component emojis — keyed by logger-name prefix ────────────────────────────
_COMPONENT: dict[str, str] = {
    "app.services.siem":                 "📡",  # SIEM queries & entity lookups
    "app.services.gnn":                  "🧠",  # GNN / correlation engine
    "app.services.opencti":              "🔗",  # OpenCTI publish / query
    "app.services.vuln_scanner":         "🔍",  # VAT vulnerability scanner
    "app.services.rabbitmq":             "📨",  # RabbitMQ messaging
    "app.services.stix":                 "📦",  # STIX bundle generation
    "app.services.stix_ingestion":       "📥",  # STIX ingestion
    "app.services.stix_validator":       "🧪",  # STIX validation
    "app.services.redis_storage":        "💾",  # Redis state storage
    "app.services.health":               "💓",  # Health checks
    "app.services.external_remediation": "🛡️",  # External remediation
    "app.services.enrichment_decision":  "🧩",  # Enrichment policy
    "app.services.gpu_detection":        "🖥️",  # GPU detection
    "app.agent":                         "🤖",  # LangGraph agent
    "app.main":                          "⚙️",  # Orchestration / workflow
}

# ── Level emojis — override component emoji for WARNING / ERROR / CRITICAL ────
_LEVEL: dict[str, str] = {
    "WARNING":  "⚠️ ",
    "ERROR":    "❌ ",
    "CRITICAL": "🚨 ",
}

# ── Message-keyword overrides (INFO/DEBUG only, first match wins) ─────────────
# Used to give workflow-stage context to the generic ⚙️ app.main messages.
_KEYWORDS: list[tuple[str, str]] = [
    # Workflow completion / success
    (r"completed successfully|analysis completed|STIX output.*completed", "✅"),
    # Startup
    (r"Startup complete|RabbitMQ consumer (enabled|disabled)", "🚀"),
    # GNN / correlation engine
    (r"GNN|correlat(ion|ing)|correlation.engine|Sending.*correlation", "🧠"),
    # SIEM
    (r"SIEM|siem query|Fetching.*SIEM|Running.*SIEM|SIEM.*lookup|SIEM.*event", "📡"),
    # VAT / vulnerability scanner
    (r"VAT|Querying.*VAT|VAT.*returned|VAT enrichment|vulnerability scan", "🔍"),
    # OpenCTI publish
    (r"Published.*OpenCTI|OpenCTI.*publish|forwarded.*OpenCTI", "🔗"),
    # RabbitMQ
    (r"RabbitMQ|doa_rm|doa_fa|doa_gnn|RMQ|rabbitmq", "📨"),
    # STIX building
    (r"STIX bundle|Building.*STIX|Sending.*STIX|Final STIX", "📦"),
    # LLM / agent reasoning
    (r"LLM|triage|reasoning|Security agent|analyze_alert", "🤖"),
    # Task lifecycle
    (r"Task created|preparing workflow|Task.*initiated", "🔄"),
    # Redis
    (r"Redis|Saved.*Redis|alert data.*Redis", "💾"),
    # Progress percentage
    (r"Task [\w-]+:.*\d+%", "⏳"),
]


class DOAEmojiFormatter(logging.Formatter):
    """Formatter that puts a component + severity emoji after each line's timestamp.

    The existing format string is preserved; the emoji goes between the
    timestamp and the rest of the line (before it, when the format has no
    timestamp). A run's data-exchange lines get none.
    """

    def format(self, record: logging.LogRecord) -> str:  # noqa: A003
        text = super().format(record)
        # A run's data-exchange line (main._exchange_log) has no icon, so the
        # lines read and filter the same in the pod log as in the run's log file.
        if getattr(record, "doa_exchange", False):
            return text
        # 1. Derive component emoji from logger name
        component_emoji = "📋"
        for prefix, emoji in _COMPONENT.items():
            if record.name == prefix or record.name.startswith(prefix + "."):
                component_emoji = emoji
                break

        # 2. Level override: WARNING / ERROR / CRITICAL always shown prominently
        level_emoji = _LEVEL.get(record.levelname)
        if level_emoji:
            prefix_emoji = f"{level_emoji}{component_emoji}"
        else:
            # 3. INFO / DEBUG: try message-keyword overrides for stage context
            msg_str = record.getMessage()
            kw_emoji: str | None = None
            for pattern, emoji in _KEYWORDS:
                if re.search(pattern, msg_str, re.IGNORECASE):
                    kw_emoji = emoji
                    break
            prefix_emoji = kw_emoji or component_emoji

        # The icon follows the timestamp, so every line starts with its time.
        stamp = getattr(record, "asctime", "")
        if stamp and text.startswith(stamp):
            return f"{stamp} {prefix_emoji}{text[len(stamp):]}"
        return f"{prefix_emoji}  {text}"


def install_emoji_formatter(
    fmt: str = "%(asctime)s - %(levelname)s - %(message)s",
) -> None:
    """Attach :class:`DOAEmojiFormatter` to all handlers on the root logger.

    Safe to call multiple times — subsequent calls simply re-attach the
    formatter (idempotent).  If no handlers exist yet, the formatter is
    stored on the root logger so it can be applied when handlers are added.
    """
    formatter = DOAEmojiFormatter(fmt)
    root = logging.getLogger()
    applied = False
    for handler in root.handlers:
        handler.setFormatter(formatter)
        applied = True
    if not applied:
        # Handlers not yet configured (e.g. called before basicConfig in tests)
        # Store for later use by _LazyFormatterApplier if needed.
        pass
    # Keep a reference so uvicorn/gunicorn child-process handlers can be patched
    root._doa_emoji_formatter = formatter  # type: ignore[attr-defined]
