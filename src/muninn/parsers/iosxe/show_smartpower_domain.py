"""Parse IOS-XE 'show smartpower domain' output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import output_lines
from muninn.parsers.iosxe._gdoi import fields
from muninn.parsers.iosxe._security import Lines
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_smartpower_domain import (
        ShowSmartpowerDomainResultWithNulls,
    )


class ShowSmartpowerDomainResult(TypedDict, total=False):
    """SmartPower name, domain, and transport settings."""

    name: str
    domain: str
    protocol: str
    ip: str
    port: int


_LABELS = {
    "Name": "name",
    "Domain": "domain",
    "Protocol": "protocol",
    "IP": "ip",
}


@register(OS.CISCO_IOSXE, "show smartpower domain")
class ShowSmartpowerDomainParser(
    BaseParser[ShowSmartpowerDomainResult, "ShowSmartpowerDomainResultWithNulls"]
):
    """Parse SmartPower domain settings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.ENVIRONMENT}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSmartpowerDomainResult:
        """Read the reported configuration fields."""
        lines = output_lines(output, "smartpower domain")
        report = Lines("\n".join(lines))
        values = fields(report, _LABELS, {"Port": "port"})
        report.finish()
        if not values:
            raise ValueError("Missing SmartPower domain settings")
        return cast(ShowSmartpowerDomainResult, values)
