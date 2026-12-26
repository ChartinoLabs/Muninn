"""Parse IOS-XE LISP IPv4 publisher output."""

import re
from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._lisp_ipv4 import (
    ADDRESS,
    INSTANCE,
    LOCATOR,
    TABLE,
    Endpoint,
    Instance,
    Router,
    expect,
    present,
    reports,
    table_rows,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv4_publisher import (
        ShowLispIpv4PublisherResultWithNulls,
    )


class Publisher(TypedDict, total=False):
    """Reachability, session and subscription state."""

    state: str
    session: str
    type: str
    pubsub_state: str


class ShowLispIpv4PublisherResult(TypedDict, total=False):
    """Publishers with optional router and instance headings."""

    publishers: dict[Endpoint, Publisher]
    routers: dict[Router, dict[Instance, dict[Endpoint, Publisher]]]


def _publishers(rows: list[str]) -> dict[str, Publisher]:
    expect("LISP Publisher Information", rows[0])
    rows = rows[1:]
    if [line.strip() for line in rows[:2]] == [
        "Type: L = Local CP, T = Transit CP, S = Service CP",
        "I = IID PubSub, P = Policy/EID PubSub",
    ]:
        rows = rows[2:]
    if len(rows) < 2:
        raise ValueError(f"Missing publisher table: {rows}")
    heading = " ".join(rows[0].split())
    expect("Publisher State Session (?:Type )?PubSub State", heading)
    names = ["state", "session", "pubsub_state"]
    if " Type " in heading:
        names.insert(2, "type")
    publishers: dict[str, Publisher] = {}
    for line, (address, *values) in table_rows(rows[0], rows[1:]):
        if not re.fullmatch(ADDRESS, address) or not any(values):
            raise ValueError(f"Invalid publisher row: {line}")
        fields = dict(zip(names, values, strict=True))
        entry = cast(Publisher, {k: v for k, v in fields.items() if present(v)})
        add(publishers, address, entry, line)
    return publishers


@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} publisher",
    doc_template="show lisp eid-table [vrf] <eid-table> ipv4 publisher",
)
@register(
    OS.CISCO_IOSXE,
    rf"{LOCATOR} publisher",
    doc_template="show lisp locator-table <locator-table> instance-id <instance-id> "
    "ipv4 publisher",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} publisher",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ipv4 publisher",
)
class ShowLispIpv4PublisherParser(
    BaseParser[ShowLispIpv4PublisherResult, "ShowLispIpv4PublisherResultWithNulls"]
):
    """Parse LISP IPv4 publisher reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv4PublisherResult:
        """Read each reported publisher section."""
        result = ShowLispIpv4PublisherResult()
        for router, iid, rows in reports(output, aligned=True):
            publishers = _publishers(rows)
            if router is None:
                result["publishers"] = publishers
            elif iid is not None:
                add(
                    result.setdefault("routers", {}).setdefault(router, {}),
                    iid,
                    publishers,
                    rows[0],
                )
            else:
                raise ValueError("Missing publisher instance ID")
        return result
