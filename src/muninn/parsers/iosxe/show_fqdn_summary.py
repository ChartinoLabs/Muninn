"""Parse IOS-XE show fqdn summary output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_fqdn_summary import ShowFqdnSummaryResultWithNulls


FqdnName = Annotated[str, SchemaDoc("Registered fully qualified domain name.")]


class ShowFqdnSummaryResult(TypedDict):
    """TTL factor and registered module IDs by name and address family."""

    ttl_timeout_factor: NotRequired[int | str]
    registered_fqdns: dict[FqdnName, dict[AddressFamily, list[str]]]


@register(OS.CISCO_IOSXE, "show fqdn summary")
class ShowFqdnSummaryParser(
    BaseParser[ShowFqdnSummaryResult, "ShowFqdnSummaryResultWithNulls"]
):
    """Parse show fqdn summary on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowFqdnSummaryResult:
        """Read the CLI output."""
        lines = Lines(output, "show fqdn summary")
        result = ShowFqdnSummaryResult(registered_fqdns={})
        if factor := lines.value(r"FQDN ttl timeout factor:\s*(.+)"):
            result["ttl_timeout_factor"] = int(factor) if factor.isdecimal() else factor
        lines.expect("Registered FQDNs:")
        while lines.next_line:
            name = lines.expect(r"FQDN:\s+(\S+)")
            families: dict[str, list[str]] = {}
            while row := lines.take(r"Registered Module IDs for (\S+):\s*(.*)"):
                modules = [v.strip() for v in row[2].split(",") if has_value(v.strip())]
                add(families, row[1], modules, row[0])
            add(result["registered_fqdns"], name[1], families, name[0])
        return result
