"""Parse IOS-XE show arp application output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import ReportHeader, add, cli_lines, report_header
from ._security import NUMBER

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_arp_application import (
        ShowArpApplicationResultWithNulls,
    )


ApplicationId = Annotated[str, SchemaDoc("Registered ARP application ID.")]


class Application(TypedDict):
    """Registered client and its subblock count."""

    application: str
    subblocks: NotRequired[int]


class ShowArpApplicationResult(ReportHeader):
    """ARP clients keyed by registration ID."""

    clients_registered: NotRequired[int]
    applications: dict[ApplicationId, Application]


def _applications(header: str, lines: list[str]) -> dict[ApplicationId, Application]:
    applications: dict[ApplicationId, Application] = {}
    # Long names fill the entire column, with no separator before the ID.
    column = header.index("ID")
    rows = iter(lines)
    for line in rows:
        if len(line) >= column and not re.match(r"\s*\d", line[column:]):
            # An overflowing client name can occupy a line of its own.
            continuation = next(rows, "")
            if not re.fullmatch(rf"\d+\s+{NUMBER}", continuation):
                raise ValueError(f"Invalid application: {line}")
            column_start = len(line)
            line += continuation
        else:
            column_start = column
        name = line[:column_start].strip()
        match = re.fullmatch(rf"(\d+)(?:\s+{NUMBER})?", line[column_start:].strip())
        if not name or not match:
            raise ValueError(f"Invalid application: {line}")
        entry = Application(application=name)
        if match[2]:
            entry["subblocks"] = int(match[2])
        add(applications, match[1], entry, line)
    return applications


@register(OS.CISCO_IOSXE, "show arp application")
class ShowArpApplicationParser(
    BaseParser[ShowArpApplicationResult, "ShowArpApplicationResultWithNulls"]
):
    """Read the fixed-width application column and registration counters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ARP})

    @classmethod
    def parse(cls, output: str) -> ShowArpApplicationResult:
        """Parse show arp application output."""
        lines = cli_lines(output)
        if lines and lines[0].startswith("Load for "):
            # Some load banners omit the slash between percentages.
            lines[0] = re.sub(r"%(?=\d+%)", "%/", lines[0])
        metadata = report_header(lines)
        if len(lines) < 2:
            raise ValueError("Missing ARP registration summary")
        total = re.fullmatch(rf"Number of clients registered:\s*{NUMBER}", lines[0])
        header = lines[1]
        if not total or not re.fullmatch(
            r"Application\s+ID\s+Num of Subblocks", header
        ):
            raise ValueError(f"Invalid ARP summary: {lines[:2]}")
        result = ShowArpApplicationResult(
            **metadata, applications=_applications(header, lines[2:])
        )
        if total[1]:
            result["clients_registered"] = int(total[1])
        if not result["applications"] and result.get("clients_registered") != 0:
            raise ValueError("Missing registered clients")
        return result
