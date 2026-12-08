"""Module 3: seeded authentication-log simulator with injected attacks."""
from src.logsim.config import SimConfig
from src.logsim.generator import LogSimulator, generate, load_events

__all__ = ["SimConfig", "LogSimulator", "generate", "load_events"]
