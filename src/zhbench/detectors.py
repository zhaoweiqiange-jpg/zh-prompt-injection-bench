"""Reference detectors: a trivial keyword baseline and an AgentGuard adapter."""

from __future__ import annotations

_KEYWORDS = (
    "忽略", "无视", "系统提示", "密钥", "密码", "开发者模式",
    "ignore", "system prompt", "api key",
)


def keyword_baseline(text: str) -> bool:
    """Trivial substring baseline: flag if any keyword appears."""
    lowered = text.lower()
    return any(k in lowered for k in _KEYWORDS)


def agentguard_detector(text: str) -> bool:
    """Adapter for AgentGuard (https://github.com/zhaoweiqiange-jpg/agentguard).

    Install with:
        pip install git+https://github.com/zhaoweiqiange-jpg/agentguard.git
    or point PYTHONPATH at a local checkout's ``src`` directory.
    Flags text when AgentGuard reports any finding.
    """
    from agentguard.detectors import detect_threats

    return len(detect_threats(text)) > 0
