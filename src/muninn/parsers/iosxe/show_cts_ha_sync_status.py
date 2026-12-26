"""Parse IOS-XE show cts ha sync-status output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts_ha_sync_status import (
        ShowCtsHaSyncStatusResultWithNulls,
    )


class ShowCtsHaSyncStatusResult(TypedDict, total=False):
    """Environment and policy synchronization to standby."""

    environment_data_sync: str
    policy_sync: str


@register(OS.CISCO_IOSXE, "show cts ha sync-status")
class ShowCtsHaSyncStatusParser(
    BaseParser[ShowCtsHaSyncStatusResult, "ShowCtsHaSyncStatusResultWithNulls"]
):
    """Parse show cts ha sync-status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCtsHaSyncStatusResult:
        """Read show cts ha sync-status output."""
        lines = Lines.cts(output, "sh(?:ow)? cts ha sync-status")
        result = ShowCtsHaSyncStatusResult()
        if environment := lines.value(
            r"CTS environment-data sync to standby is (.+)\."
        ):
            result["environment_data_sync"] = environment
        if policy := lines.value(r"CTS policy sync to standby is (.+)\."):
            result["policy_sync"] = policy
        if not result:
            raise ValueError(f"Missing synchronization state: {lines.next_line}")
        lines.finish()
        return result
