"""Parse IOS-XE audit monitor status."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_audit_monitor_status import (
        ShowPlatformSoftwareAuditMonitorStatusResultWithNulls,
    )


RulesetName = Annotated[str, SchemaDoc("Audit ruleset name.")]


class RulesetEntry(TypedDict):
    """Reported monitoring state."""

    status: NotRequired[str]


class ShowPlatformSoftwareAuditMonitorStatusResult(TypedDict):
    """Monitor status by ruleset."""

    rulesets: dict[RulesetName, RulesetEntry]


@register(OS.CISCO_IOSXE, "show platform software audit monitor status")
class ShowPlatformSoftwareAuditMonitorStatusParser(
    BaseParser[
        ShowPlatformSoftwareAuditMonitorStatusResult,
        "ShowPlatformSoftwareAuditMonitorStatusResultWithNulls",
    ]
):
    """Read audit monitor status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareAuditMonitorStatusResult:
        """Parse audit monitor status."""
        lines = Lines(output, "show platform software audit monitor status")
        lines.expect(r"BRIEF STATUS DISPLAY\s*:-+")
        lines.expect(r"AUDIT RULE SET\s*:\s*STATUS")
        lines.expect(r"-+")
        rulesets: dict[str, RulesetEntry] = {}
        while lines.rows:
            row = lines.expect(r"([^\s:]+)\s*:\s*(.*)")
            entry = RulesetEntry()
            if not is_placeholder(row[2]):
                entry["status"] = row[2]
            add(rulesets, row[1], entry, row[0])
        if not rulesets:
            raise ValueError("Missing audit rulesets")
        return ShowPlatformSoftwareAuditMonitorStatusResult(rulesets=rulesets)
