"""Parse Linux pveversion output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._shell_output import command_lines

if TYPE_CHECKING:
    from muninn.nulls.linux.pveversion import PveversionResultWithNulls


class PveversionResult(TypedDict):
    """Proxmox manager build and running kernel."""

    package: str
    version: str
    build: str
    running_kernel: str


@register(OS.LINUX, "pveversion")
class PveversionParser(BaseParser[PveversionResult, "PveversionResultWithNulls"]):
    """Parse pveversion on Linux."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> PveversionResult:
        """Read the CLI output."""
        rows = command_lines(output, "pveversion")
        if len(rows) != 1 or not (
            m := re.fullmatch(
                r"([^/ ]+)/([^/ ]+)/(\S+) \(running kernel: (\S+)\)", rows[0]
            )
        ):
            raise ValueError(f"Invalid version: {output}")
        return {"package": m[1], "version": m[2], "build": m[3], "running_kernel": m[4]}
