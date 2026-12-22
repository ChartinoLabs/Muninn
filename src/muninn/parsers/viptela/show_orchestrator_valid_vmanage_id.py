"""Parse ``show orchestrator valid-vmanage-id`` on a Cisco SD-WAN Validator."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.viptela._common import tables
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.viptela.show_orchestrator_valid_vmanage_id import (
        ShowOrchestratorValidVmanageIdResultWithNulls,
    )


class ShowOrchestratorValidVmanageIdResult(TypedDict):
    """Chassis numbers of the Managers the Validator accepts."""

    chassis_numbers: list[str]


@register(OS.CISCO_VIPTELA, "show orchestrator valid-vmanage-id")
class ShowOrchestratorValidVmanageIdParser(
    BaseParser[
        ShowOrchestratorValidVmanageIdResult,
        "ShowOrchestratorValidVmanageIdResultWithNulls",
    ]
):
    """Read the chassis number of each authorized Manager."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowOrchestratorValidVmanageIdResult:
        """Take the one column under ``CHASSIS NUMBER``."""
        found = [
            row[0]
            for header, rows in tables(output)
            if "CHASSIS NUMBER" in header
            for row in rows
            if len(row) == 1
        ]
        if not found:
            raise ValueError("No valid Manager in the output")
        return ShowOrchestratorValidVmanageIdResult(chassis_numbers=found)
