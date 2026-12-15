"""Parse ICMP echo response settings on ISE."""

import re
from typing import ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag


class ShowIcmpStatusResult(TypedDict):
    """Whether the appliance answers echo requests."""

    echo_response: bool


@register(OS.CISCO_ISE, "show icmp_status")
class ShowIcmpStatusParser(BaseParser[ShowIcmpStatusResult]):
    """Read the ICMP echo setting."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.CONNECTIVITY})

    @classmethod
    def parse(cls, output: str) -> ShowIcmpStatusResult:
        """Recognize both enabled and disabled replies."""
        match = re.fullmatch(
            r"icmp echo response is turned (on|off)", output.strip(), re.I
        )
        if not match:
            raise ValueError("Missing ICMP echo setting")
        return ShowIcmpStatusResult(echo_response=match[1].lower() == "on")
