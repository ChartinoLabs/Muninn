"""Parse ``show orchestrator valid-vsmarts`` on a Cisco SD-WAN Validator."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.viptela._common import tables
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.viptela.show_orchestrator_valid_vsmarts import (
        ShowOrchestratorValidVsmartsResultWithNulls,
    )

SerialNumber = Annotated[str, SchemaDoc("Controller certificate serial number.")]


class ValidVsmart(TypedDict):
    """One authorized Controller or Manager certificate."""

    org: str


class ShowOrchestratorValidVsmartsResult(TypedDict):
    """Certificate serial numbers the Validator accepts for controllers."""

    vsmarts: dict[SerialNumber, ValidVsmart]


@register(OS.CISCO_VIPTELA, "show orchestrator valid-vsmarts")
class ShowOrchestratorValidVsmartsParser(
    BaseParser[
        ShowOrchestratorValidVsmartsResult,
        "ShowOrchestratorValidVsmartsResultWithNulls",
    ]
):
    """Read each authorized controller serial number and its organization."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowOrchestratorValidVsmartsResult:
        """Read the SERIAL NUMBER / ORG table."""
        vsmarts = {
            row[0]: ValidVsmart(org=" ".join(row[1:]))
            for header, rows in tables(output)
            if "SERIAL NUMBER" in header
            for row in rows
            if len(row) >= 2
        }
        if not vsmarts:
            raise ValueError("No valid controllers in the output")
        return ShowOrchestratorValidVsmartsResult(vsmarts=vsmarts)
