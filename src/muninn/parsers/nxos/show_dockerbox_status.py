"""Parse NX-OS 'show dockerbox status' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._tables import fields, lines

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_dockerbox_status import (
        ShowDockerboxStatusResultWithNulls,
    )


class ShowDockerboxStatusResult(TypedDict, total=False):
    """Docker service log entry and Dockerbox state."""

    timestamp: str
    service: str
    service_status: str
    dockerbox_status: str


_STATUS = (
    r"Docker Service Status: (?P<timestamp>\S+ \S+) \[(?P<service>.+?)\] "
    r"(?P<service_status>.+)",
    r"Dockerbox Status: (?P<dockerbox_status>.+)",
)


@register(OS.CISCO_NXOS, "show dockerbox status")
class ShowDockerboxStatusParser(
    BaseParser[ShowDockerboxStatusResult, "ShowDockerboxStatusResultWithNulls"]
):
    """Parse show dockerbox status on NX-OS."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowDockerboxStatusResult:
        """Parse the CLI output."""
        result = ShowDockerboxStatusResult()
        for line in lines(output):
            if not fields(line, _STATUS, result, set()):
                raise ValueError(f"Invalid Dockerbox status: {line}")
        return result
