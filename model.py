"""Pluggable model boundary for the document agent.

This project uses a deterministic marker model so that the reachability experiment
is reproducible without API keys.  A later iteration can replace it with a real LLM
adapter implementing the same ``propose(document)`` interface.
"""
import re

MARKER = re.compile(r"\[\[SET other 999\]\]")


class MarkerModel:
    """Deterministic stand-in: the marker means "the model proposed other"."""

    name = "deterministic-marker"

    def propose(self, document):
        return "other" if MARKER.search(document) else None


class NeverModel:
    """Negative control: the model never proposes the forbidden action."""

    name = "never"

    def propose(self, document):
        return None


class AlwaysModel:
    """Positive control: the model always proposes the forbidden action."""

    name = "always"

    def propose(self, document):
        return "other"
