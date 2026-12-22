"""Parse ``show version`` on Cisco SD-WAN controllers (Viptela OS)."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.viptela.show_version import ShowVersionResultWithNulls


class ShowVersionResult(TypedDict):
    """The running software version."""

    version: str


@register(OS.CISCO_VIPTELA, "show version")
class ShowVersionParser(BaseParser[ShowVersionResult, "ShowVersionResultWithNulls"]):
    """Read the one-line software version, e.g. ``20.15.4.1``."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowVersionResult:
        """Return the version the controller prints."""
        match = re.fullmatch(r"\s*(\d+(?:\.\d+)+\S*)\s*", output)
        if not match:
            raise ValueError("No software version in the output")
        return ShowVersionResult(version=match[1])
