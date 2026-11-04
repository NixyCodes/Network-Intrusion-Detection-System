"""Default settings for the capture and analysis layer.

Import with:  from config import DEFAULT_CONFIG
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Config:
    # Length (seconds of PACKET time) of the sliding window used per source IP.
    window_seconds: float = 10.0
    # A flow with no packets for this many seconds (packet time) is expired.
    flow_idle_timeout: float = 30.0


DEFAULT_CONFIG = Config()
