"""Parse IOS-XE 'show xfsu status' output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, is_placeholder
from ._security import Lines

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_xfsu_status import ShowXfsuStatusResultWithNulls


ClientName = Annotated[str, SchemaDoc("Graceful reload client name.")]


class Client(TypedDict):
    """Graceful reload registration and stack status."""

    client_id: NotRequired[str]
    gr_stack: NotRequired[str]
    status: NotRequired[str]


class ShowXfsuStatusResult(TypedDict):
    """Fast reload platform status and optional graceful reload information."""

    platform_status: NotRequired[str]
    graceful_reload_infra_status: NotRequired[str]
    minimum_required_system_uptime_seconds: NotRequired[int]
    clients: NotRequired[dict[ClientName, Client]]


@register(OS.CISCO_IOSXE, "show xfsu status")
class ShowXfsuStatusParser(
    BaseParser[ShowXfsuStatusResult, "ShowXfsuStatusResultWithNulls"]
):
    """Parser for 'show xfsu status' on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowXfsuStatusResult:
        """Read both the platform-only and detailed reports."""
        lines = Lines(output, "show xfsu status")
        platform = lines.expect(r"(?:Reload Fast|xFSU) PLATFORM Status:\s*(.+)")
        result = ShowXfsuStatusResult()
        if not is_placeholder(platform[1]):
            result["platform_status"] = platform[1]
        if infra := lines.value(r"Graceful Reload Infra Status:\s*(.+)"):
            result["graceful_reload_infra_status"] = infra
        uptime = lines.number(
            r"Minimum required system uptime before fast reload "
            r"can be supported is (.+) seconds"
        )
        if uptime is not None:
            result["minimum_required_system_uptime_seconds"] = uptime
        while lines.rows:
            row = lines.expect(
                r"Client\s+(\S+)\s*:\s*\((\S+)\) Status: GR stack (.*?):\s*(.*)"
            )
            entry = Client()
            if not is_placeholder(row[2]):
                entry["client_id"] = row[2]
            if not is_placeholder(row[3]):
                entry["gr_stack"] = row[3]
            if not is_placeholder(row[4]):
                entry["status"] = row[4]
            add(result.setdefault("clients", {}), row[1], entry, row[0])
        if not result:
            raise ValueError(f"Missing platform status: {platform[0]}")
        return result
