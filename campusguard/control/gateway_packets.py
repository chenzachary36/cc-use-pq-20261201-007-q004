"""控制端对网关报送正文的解析入口。"""
from __future__ import annotations

from ..gateway import messages


def parse_gateway(payload: dict) -> dict:
    return messages.parse(payload)
