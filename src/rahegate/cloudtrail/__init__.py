"""Offline CloudTrail management-event analytics; never authorizes or writes to AWS."""
from .analytics import analyze, analyze_file

__all__ = ["analyze", "analyze_file"]
