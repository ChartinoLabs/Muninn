"""Parse IOS-XE LISP IPv6 publication output."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, counter_value
from muninn.parsers.iosxe._lisp_eid import (
    ADDRESS,
    EID,
    EID_DOC,
    INSTANCE,
    INSTANCE_DOC,
    PREFIX,
    SCOPE,
    InstanceId,
    PublisherAddress,
    RouterId,
    match_row,
    scoped,
    values,
)
from muninn.registry import register
from muninn.schema import Prefix, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv6_publication import (
        ShowLispIpv6PublicationResultWithNulls,
    )


class Publication(TypedDict):
    """Last publication and any reported locator or encapsulation IID."""

    last_published: NotRequired[str]
    locators: NotRequired[list[str]]
    encap_iid: NotRequired[str]


class PublicationTable(TypedDict):
    """Publications keyed by EID prefix and publisher."""

    entries_total: NotRequired[int]
    prefixes: dict[Prefix, dict[PublisherAddress, Publication]]


class ShowLispIpv6PublicationResult(TypedDict):
    """Publication summaries by router, instance, and EID table VRF."""

    routers: dict[RouterId, dict[InstanceId, dict[VrfName, PublicationTable]]]


_COLUMNS = {
    "Publisher Last EID Prefix Locators Encap-IID": (
        rf"({ADDRESS}) (?P<last_published>\S+) ({PREFIX}) "
        r"(?P<locators>\S+) (?P<encap_iid>\S+)"
    ),
    "EID Prefix Last Publisher Encap-IID": (
        rf"({PREFIX}) (?P<last_published>\S+) ({ADDRESS}) (?P<encap_iid>\S+)"
    ),
}


def _publications(rows: list[str]) -> PublicationTable:
    if not rows:
        raise ValueError("Missing publication total")
    count = counter_value(match_row(r"Entries total (.+)", rows[0])[1], rows[0])
    result = PublicationTable(prefixes={})
    if count is not None:
        result["entries_total"] = count
    if len(rows) == 1 and count == 0:
        return result
    if len(rows) < 3 or rows[1] not in _COLUMNS or rows[2] != "Published":
        raise ValueError(f"Invalid publication table: {rows[:3]}")
    if len(rows) == 3 and count != 0:
        raise ValueError(f"Missing publications: {rows[0]}")
    for row in rows[3:]:
        match = match_row(_COLUMNS[rows[1]], row)
        prefix, publisher = (
            (match[1], match[3]) if rows[1].startswith("EID") else (match[3], match[1])
        )
        entry = cast(Publication, values(match, lists=("locators",)))
        add(result["prefixes"].setdefault(prefix, {}), publisher, entry, row)
    return result


@register(OS.CISCO_IOSXE, "show lisp all instance-id * ipv6 publication")
@register(
    OS.CISCO_IOSXE,
    EID + " ipv6 publication",
    doc_template=EID_DOC + " ipv6 publication",
)
@register(
    OS.CISCO_IOSXE,
    INSTANCE + " ipv6 publication",
    doc_template=INSTANCE_DOC + " ipv6 publication",
)
class ShowLispIpv6PublicationParser(
    BaseParser[ShowLispIpv6PublicationResult, "ShowLispIpv6PublicationResultWithNulls"]
):
    """Read LISP IPv6 publication reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv6PublicationResult:
        """Group the reported prefixes by LISP router, instance ID, and VRF."""
        routers: dict[str, dict[str, dict[str, PublicationTable]]] = {}
        for header, rows in scoped(output, rf"Publication Information for {SCOPE}"):
            vrfs = routers.setdefault(header["router"], {}).setdefault(
                header["iid"], {}
            )
            add(vrfs, header["vrf"], _publications(rows), header[0])
        return {"routers": routers}
