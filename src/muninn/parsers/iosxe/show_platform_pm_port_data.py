"""Parse IOS-XE platform PM port data."""

import re
from collections import deque
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import is_unset
from muninn.parsers.iosxe._security import Lines, report_rows
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_pm_port_data import (
        ShowPlatformPmPortDataResultWithNulls,
    )


FieldName = Annotated[str, SchemaDoc("Port manager field label, such as Access Mode.")]


class PortField(TypedDict):
    """Administrative and operational values at the printed column offsets."""

    admin: NotRequired[str | int]
    oper: NotRequired[str | int]


class ShowPlatformPmPortDataResult(TypedDict):
    """Port settings, forwarding VLANs, and link events."""

    fields: dict[FieldName, PortField]
    forwarding_vlans: NotRequired[str]
    current_pruned_vlans: NotRequired[str]
    previous_pruned_vlans: NotRequired[str]
    sw_link_neg_state: NotRequired[str]
    link_down_events: NotRequired[int]
    xgxs_reset_on_link_down_10ge: NotRequired[str]
    last_link_flapped_u: NotRequired[str]
    last_link_down_duration_seconds: NotRequired[int | str]
    last_link_up_duration_seconds: NotRequired[int | str]


_DETAILS = (
    (r"Forwarding Vlans\s*:\s*(.+)", "forwarding_vlans"),
    (r"Current Pruned Vlans\s*:\s*(.+)", "current_pruned_vlans"),
    (r"Previous Pruned Vlans\s*:\s*(.+)", "previous_pruned_vlans"),
    (r"Sw LinkNeg State\s*:\s*(.+)", "sw_link_neg_state"),
    (r"No\.of LinkDownEvents\s*:\s*(.+)", "link_down_events"),
    (r"XgxsResetOnLinkDown\(10GE\):\s*(.*)", "xgxs_reset_on_link_down_10ge"),
    (r"Time Stamp Last Link Flapped\(U\)\s*:\s*(.+)", "last_link_flapped_u"),
    (r"LastLinkDownDuration\(sec\)\s+(.+)", "last_link_down_duration_seconds"),
    (r"LastLinkUpDuration\(sec\):\s*(.+)", "last_link_up_duration_seconds"),
)


def _details(result: ShowPlatformPmPortDataResult, lines: Lines) -> None:
    for pattern, field in _DETAILS:
        if not (row := lines.take(pattern)) or is_unset(row[1]):
            continue
        value = row[1]
        if field == "link_down_events" and not value.isdecimal():
            raise ValueError(f"Invalid event count: {row[0]}")
        numeric = field.endswith(("_seconds", "_events"))
        cast(dict, result)[field] = (
            int(value) if numeric and value.isdecimal() else value
        )
    lines.finish()


def _values(row: str, admin: int, oper: int) -> tuple[tuple[str, str], ...]:
    # A long administrative value can push the operational column to the right.
    if len(row) > oper and not row[oper - 1].isspace():
        while oper < len(row) and not row[oper].isspace():
            oper += 1
    return (("admin", row[admin:oper].strip()), ("oper", row[oper:].strip()))


def _port_fields(rows: deque[str]) -> dict[str, PortField]:
    header = rows.popleft()
    if not re.fullmatch(r"\s*Field\s+AdminFields\s+OperFields\s*", header):
        raise ValueError(f"Invalid PM heading: {header}")
    admin, oper = header.index("AdminFields"), header.index("OperFields")
    if not rows or not re.fullmatch(r"=+", rows[0].strip()):
        raise ValueError(f"Missing PM divider before {next(iter(rows), '')}")
    rows.popleft()
    fields: dict[str, PortField] = {}
    seen: set[str] = set()
    while rows and ":" not in rows[0]:
        row = rows.popleft()
        name = row[:admin].strip()
        if (
            not name
            or name in seen
            or len(row) <= admin
            or not row[admin - 1].isspace()
        ):
            raise ValueError(f"Invalid or repeated PM field: {row}")
        seen.add(name)
        entry = PortField()
        for key, value in _values(row, admin, oper):
            if not is_unset(value):
                cast(dict, entry)[key] = int(value) if value.isdecimal() else value
        if entry:
            fields[name] = entry
    if not fields:
        raise ValueError("Missing port settings")
    return fields


@register(
    OS.CISCO_IOSXE,
    rf"show platform pm port-data (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show platform pm port-data <interface>",
)
class ShowPlatformPmPortDataParser(
    BaseParser[ShowPlatformPmPortDataResult, "ShowPlatformPmPortDataResultWithNulls"]
):
    """Parse platform PM port data."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformPmPortDataResult:
        """Read PM port data from the CLI output."""
        rows = report_rows(
            output, rf"sh(?:ow)? platform pm port-data {INTERFACE_ARGUMENT}"
        )
        result = ShowPlatformPmPortDataResult(fields=_port_fields(rows))
        _details(result, Lines("\n".join(rows)))
        return result
