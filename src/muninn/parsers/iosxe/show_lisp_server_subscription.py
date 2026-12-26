"""Parse IOS-XE LISP server subscription output."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import CELL, add, blocks, counter_value, is_placeholder
from ._lisp_reports import (
    AGE,
    IP_AF,
    IP_PREFIX,
    MS_HEADER,
    SCOPED,
    SCOPED_DOC,
    SERVICE,
    TABLE,
    TABLE_DOC,
    EntryCount,
    aligned,
    entry_count,
    heading,
    lines,
    match_row,
    table_rows,
)
from ._lisp_tables import Eid, InstanceId, RouterId

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_server_subscription import (
        ShowLispServerSubscriptionResultWithNulls,
    )


class Registration(TypedDict, total=False):
    """Registration and number of subscribers for an EID."""

    registration: str
    created: str
    last_update: str
    subscribers: int


class SubscriptionTable(EntryCount):
    """Map-server subscriptions in one instance."""

    prefixes: dict[Eid, Registration]


class ShowLispServerSubscriptionResult(TypedDict):
    """Subscriptions by LISP router and IID."""

    routers: dict[RouterId, dict[InstanceId, SubscriptionTable]]


_PREFIX = rf"(?:{IP_PREFIX}|{MAC_ADDRESS}/\d+)"
_PATTERN = rf"(\S+) ({CELL}) ({AGE}) ({AGE}) ({CELL})"


def _rows(rows: list[str], header: str) -> Iterator[str]:
    if rows and "/" not in rows[0].split()[0]:
        yield from table_rows(
            rows,
            header,
            "Registration",
            "Created",
            "Last Update",
            "Subscribers",
            name_columns=2,
        )
        return
    for row in aligned(rows, header, _PATTERN):
        if re.fullmatch(_PATTERN, row + " -"):
            row += " -"
        yield row


def _registration(line: str) -> tuple[str, Registration]:
    prefix, registration, created, updated, count = match_row(
        _PATTERN, " ".join(line.split())
    ).groups()
    if "/" in registration or "/" in prefix:
        match_row(rf"{_PREFIX} .+", " ".join(line.split()))
    entry = Registration()
    if not is_placeholder(registration):
        entry["registration"] = registration
    if not is_placeholder(created):
        entry["created"] = created
    if not is_placeholder(updated):
        entry["last_update"] = updated
    if (number := counter_value(count, line)) is not None:
        entry["subscribers"] = number
    return prefix, entry


@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} {SERVICE} server subscription",
    doc_template=f"{SCOPED_DOC} <service> server subscription",
)
@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} {IP_AF} server subscription",
    doc_template=f"{TABLE_DOC} <address-family> server subscription",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp eid-table vlan (?P<vlan>\d+) ethernet server subscription",
    doc_template="show lisp eid-table vlan <vlan> ethernet server subscription",
)
@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} ethernet server subscription address-resolution",
    doc_template=f"{SCOPED_DOC} ethernet server subscription address-resolution",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp eid-table vlan (?P<vlan>\d+) ethernet server subscription "
    r"address-resolution",
    doc_template="show lisp eid-table vlan <vlan> ethernet server subscription "
    "address-resolution",
)
class ShowLispServerSubscriptionParser(
    BaseParser[
        ShowLispServerSubscriptionResult, "ShowLispServerSubscriptionResultWithNulls"
    ]
):
    """Parse LISP server subscription reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispServerSubscriptionResult:
        """Keep the printed total independent of the rows."""
        result = ShowLispServerSubscriptionResult(routers={})
        for title, rows in blocks(lines(output, aligned=True), MS_HEADER):
            router, iid, count = title.groups()
            if not rows and count == "0":
                add(
                    result["routers"].setdefault(router, {}),
                    iid,
                    SubscriptionTable(prefixes={}, entries=0),
                    title[0],
                )
                continue
            header = heading(
                rows, "Prefix Registration Created Last Update Subscribers"
            )
            prefixes: dict[str, Registration] = {}
            for line in _rows(rows, header):
                key, entry = _registration(line)
                add(prefixes, key, entry, line)
            report = SubscriptionTable(
                prefixes=prefixes, **entry_count(count, title[0], rows)
            )
            add(result["routers"].setdefault(router, {}), iid, report, title[0])
        return result
