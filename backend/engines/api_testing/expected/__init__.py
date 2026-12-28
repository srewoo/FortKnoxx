"""Expected access (ADR-024): what a team declares about who should reach which route.

The declaration never proves a flaw. It chooses nothing a test sends; it only says
whether an access a test observed was meant to be possible.
"""

from engines.api_testing.expected.decide import Actor, Expectation, decide
from engines.api_testing.expected.loosening import loosens
from engines.api_testing.expected.model import AccessPolicy, Role, Rule

__all__ = ["AccessPolicy", "Actor", "Expectation", "Role", "Rule", "decide", "loosens"]
