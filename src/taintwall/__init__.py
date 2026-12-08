"""Taintwall: a label-aware data-flow firewall for AI agents."""

from taintwall.gateway import Decision, Gateway, Session
from taintwall.labels import Label

__version__ = "0.1.0"

__all__ = ["Decision", "Gateway", "Label", "Session", "__version__"]
