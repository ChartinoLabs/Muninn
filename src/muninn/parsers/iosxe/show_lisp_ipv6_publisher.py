"""Parse IOS-XE LISP IPv6 publisher output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._lisp_eid import (
    ADDRESS,
    EID,
    EID_DOC,
    INSTANCE,
    INSTANCE_DOC,
    InstanceId,
    PublisherAddress,
    RouterId,
    match_row,
    sections,
    table,
    values,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv6_publisher import (
        ShowLispIpv6PublisherResultWithNulls,
    )


class Publisher(TypedDict):
    """Reachability and session information for one publisher."""

    state: NotRequired[str]
    session: NotRequired[str]
    type: NotRequired[str]
    pubsub_state: NotRequired[str]


class ShowLispIpv6PublisherResult(TypedDict):
    """Publishers with or without router and instance banners."""

    publishers: NotRequired[dict[PublisherAddress, Publisher]]
    routers: NotRequired[
        dict[RouterId, dict[InstanceId, dict[PublisherAddress, Publisher]]]
    ]


def _publishers(rows: list[str]) -> dict[str, Publisher]:
    if len(rows) < 2 or rows[0] != "LISP Publisher Information":
        raise ValueError(f"Invalid publisher table: {rows[:2]}")
    heading = "Publisher State Session"
    pattern = rf"({ADDRESS}) (?P<state>.+) (?P<session>\S+)"
    if " Type " in rows[1]:
        heading += " Type"
        pattern += r" (?P<type>\S+)"
    pattern += r" (?P<pubsub_state>\S+)"
    publishers: dict[str, Publisher] = {}
    for row in table(rows[1:], heading + " PubSub State"):
        match = match_row(pattern, row)
        add(publishers, match[1], cast(Publisher, values(match)), row)
    return publishers


@register(OS.CISCO_IOSXE, "show lisp instance-id * ipv6 publisher")
@register(OS.CISCO_IOSXE, "show lisp all instance-id * ipv6 publisher")
@register(
    OS.CISCO_IOSXE, EID + " ipv6 publisher", doc_template=EID_DOC + " ipv6 publisher"
)
@register(
    OS.CISCO_IOSXE,
    INSTANCE + " ipv6 publisher",
    doc_template=INSTANCE_DOC + " ipv6 publisher",
)
class ShowLispIpv6PublisherParser(
    BaseParser[ShowLispIpv6PublisherResult, "ShowLispIpv6PublisherResultWithNulls"]
):
    """Read LISP IPv6 publisher reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv6PublisherResult:
        """Keep multiword states and the optional session type."""
        routers: dict[str, dict[str, dict[str, Publisher]]] = {}
        for router, iid, rows in sections(output):
            publishers = _publishers(rows)
            if router is None or iid is None:
                return {"publishers": publishers}
            add(routers.setdefault(router, {}), iid, publishers, rows[0])
        return {"routers": routers}
