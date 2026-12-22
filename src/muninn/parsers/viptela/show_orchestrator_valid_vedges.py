"""Parse ``show orchestrator valid-vedges`` on a Cisco SD-WAN Validator."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.viptela._common import EMPTY
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.viptela.show_orchestrator_valid_vedges import (
        ShowOrchestratorValidVedgesResultWithNulls,
    )

ChassisNumber = Annotated[str, SchemaDoc("WAN edge chassis number.")]


class ValidVedge(TypedDict):
    """One authorized WAN edge, keyed by chassis number."""

    serial_number: NotRequired[str]
    validity: NotRequired[str]
    org: NotRequired[str]
    hardware_installed_serial_number: NotRequired[str]
    subject_serial_number: NotRequired[str]


class ShowOrchestratorValidVedgesResult(TypedDict):
    """The WAN edges the Validator accepts, keyed by chassis number."""

    vedges: dict[ChassisNumber, ValidVedge]


_FIELDS = frozenset(ValidVedge.__annotations__)


@register(OS.CISCO_VIPTELA, "show orchestrator valid-vedges")
class ShowOrchestratorValidVedgesParser(
    BaseParser[
        ShowOrchestratorValidVedgesResult, "ShowOrchestratorValidVedgesResultWithNulls"
    ]
):
    """Read each authorized WAN edge and its serial number, validity and org."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowOrchestratorValidVedgesResult:
        """Start a record at each ``orchestrator valid-vedges <chassis>`` line."""
        vedges: dict[str, dict[str, str]] = {}
        current: dict[str, str] | None = None
        for line in output.splitlines():
            if match := re.match(r"^orchestrator valid-vedges (\S+)\s*$", line):
                current = vedges.setdefault(match[1], {})
            elif current is not None and (
                match := re.match(r"^\s+([\w-]+)\s+(\S.*?)\s*$", line)
            ):
                name = match[1].replace("-", "_")
                if name in _FIELDS and match[2] not in EMPTY:
                    current[name] = match[2]
        if not vedges:
            raise ValueError("No valid WAN edges in the output")
        return ShowOrchestratorValidVedgesResult(
            vedges={chassis: cast("ValidVedge", v) for chassis, v in vedges.items()}
        )
