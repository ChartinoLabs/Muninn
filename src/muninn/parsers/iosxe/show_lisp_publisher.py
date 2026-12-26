"""Parse IOS-XE LISP publisher output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag

from ._fields import add
from ._lisp_reports import (
    IP_AF,
    NAME,
    SCOPED,
    SCOPED_DOC,
    TABLE,
    TABLE_DOC,
    Endpoint,
    heading,
    labeled_rows,
    match_row,
    present,
    sections,
)
from ._lisp_tables import InstanceId, RouterId
from ._security import IP_ADDRESS

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_publisher import ShowLispPublisherResultWithNulls


class Publisher(TypedDict, total=False):
    """Reachability, session and subscription state."""

    state: str
    session: str
    type: str
    pubsub_state: str


class ShowLispPublisherResult(TypedDict, total=False):
    """Publishers with optional router and instance headings."""

    publishers: dict[Endpoint, Publisher]
    routers: dict[RouterId, dict[InstanceId, dict[Endpoint, Publisher]]]


def _publishers(rows: list[str]) -> dict[str, Publisher]:
    heading(rows, "LISP Publisher Information")
    if [line.strip() for line in rows[:2]] == [
        "Type: L = Local CP, T = Transit CP, S = Service CP",
        "I = IID PubSub, P = Policy/EID PubSub",
    ]:
        rows = rows[2:]
    if len(rows) < 2:
        raise ValueError(f"Missing publisher table: {rows}")
    columns = " ".join(rows[0].split())
    match_row("Publisher State Session (?:Type )?PubSub State", columns)
    names = ["state", "session", "pubsub_state"]
    if " Type " in columns:
        names.insert(2, "type")
    publishers: dict[str, Publisher] = {}
    for line, (address, *values) in labeled_rows(rows[0], rows[1:]):
        if len(line.split()) == 1:
            raise ValueError(f"Incomplete publisher row: {line}")
        if not re.fullmatch(IP_ADDRESS, address) or not any(values):
            raise ValueError(f"Invalid publisher row: {line}")
        fields = dict(zip(names, values, strict=True))
        entry = cast(Publisher, {k: v for k, v in fields.items() if present(v)})
        add(publishers, address, entry, line)
    return publishers


@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} (?P<service>ipv4|ethernet|named-services) publisher",
    doc_template=f"{SCOPED_DOC} <service> publisher",
)
@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} {IP_AF} publisher",
    doc_template=f"{TABLE_DOC} <address-family> publisher",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp eid-table vlan (?P<vlan>\d+) ethernet publisher",
    doc_template="show lisp eid-table vlan <vlan> ethernet publisher",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp(?: (?P<lisp_id>\d+)| locator-table (?P<locator_table>{NAME}))? "
    rf"instance-id (?P<instance_id>\d+) ipv6 publisher",
    doc_template=f"{SCOPED_DOC} ipv6 publisher",
)
@register(OS.CISCO_IOSXE, "show lisp instance-id * ipv6 publisher")
@register(OS.CISCO_IOSXE, "show lisp all instance-id * ipv6 publisher")
class ShowLispPublisherParser(
    BaseParser[ShowLispPublisherResult, "ShowLispPublisherResultWithNulls"]
):
    """Parse LISP publisher reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispPublisherResult:
        """Read each reported publisher section."""
        result = ShowLispPublisherResult()
        for router, iid, rows in sections(output):
            publishers = _publishers(rows)
            if router is None:
                result["publishers"] = publishers
            elif iid is not None:
                add(
                    result.setdefault("routers", {}).setdefault(router, {}),
                    iid,
                    publishers,
                    f"router {router} IID {iid}",
                )
            else:
                raise ValueError("Missing publisher instance ID")
        return result
