"""Parse IOS-XE LISP IPv4 publication detail output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._columns import NUMBER
from muninn.parsers.iosxe._fields import add, blocks, read_fields
from muninn.parsers.iosxe._lisp_ipv4 import (
    ADDRESS,
    EID,
    ENDPOINT,
    IDENTIFIERS,
    INSTANCE,
    LOCATOR,
    PRIORITY_WEIGHT,
    PUBLISH_MODE,
    Endpoint,
    Identifiers,
    Instance,
    Locator,
    PublishedLocator,
    Router,
    attributes,
    expect,
    publication_tables,
    published_locators,
    split_at,
)
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, SourceAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv4_publication_detail import (
        ShowLispIpv4PublicationDetailResultWithNulls,
    )


class Publisher(Identifiers, total=False):
    """Per-publisher timers, epochs and forwarding attributes."""

    last_published: str
    ttl: str
    expires: str
    publisher_epoch: int
    entry_epoch: int
    entry_state: str
    sgt: int
    routing_table_tag: int
    publish_mode: str
    publish_instance_id: str
    extranet_iid: str
    locators: dict[Locator, PublishedLocator]


class MergedLocator(TypedDict, total=False):
    """Merged locator path from one publisher address."""

    priority: int
    weight: int
    state: str
    encap_iid: str
    rdp_length: int
    selected: bool


class Publication(TypedDict, total=False):
    """Publication status and contributing publishers."""

    first_published: str
    last_published: str
    state: str
    exported_to: list[str]
    publishers: dict[Endpoint, Publisher]
    merged_locators: dict[Locator, dict[SourceAddress, MergedLocator]]


class ShowLispIpv4PublicationDetailResult(TypedDict):
    """Published prefixes by process, instance and VRF."""

    routers: dict[Router, dict[Instance, dict[VrfName, dict[Prefix, Publication]]]]


_ATTRIBUTES = (
    r"last published (?P<last_published>\S+), TTL (?P<ttl>[^, ]+)(?:, Expires: "
    r"(?P<expires>\S+))?",
    rf"publisher epoch (?P<publisher_epoch>{NUMBER}), "
    rf"entry epoch (?P<entry_epoch>{NUMBER})",
    r"entry-state (?P<entry_state>.+)",
    rf"SGT (?P<sgt>{NUMBER})",
    rf"routing table tag (?P<routing_table_tag>{NUMBER})",
    r"Extranet-IID (?P<extranet_iid>\S+)",
    PUBLISH_MODE,
    *IDENTIFIERS,
)


def _publisher(rows: list[str]) -> Publisher:
    fields, locators = split_at(rows, "Locator ")
    entry = cast(
        Publisher,
        attributes(
            fields,
            _ATTRIBUTES,
            {"publisher_epoch", "entry_epoch", "sgt", "routing_table_tag"},
        ),
    )
    if locators:
        entry["locators"] = published_locators(locators)
    return entry


def _merged(rows: list[str]) -> dict[str, dict[str, MergedLocator]]:
    if len(rows) < 3 or rows[0] != "Merge Locator Information":
        raise ValueError(f"Invalid merged locator table: {rows}")
    expect("Locator Pri/Wgt State Encap-IID RDP-Len Src-Address", rows[1])
    paths: dict[str, dict[str, MergedLocator]] = {}
    pattern = (
        rf"({ADDRESS})(\*?) {PRIORITY_WEIGHT} (?P<state>\S+) (?P<encap_iid>\S+) "
        rf"(?P<rdp_length>{NUMBER}) (?P<source>{ADDRESS})"
    )
    for line in rows[2:]:
        row = expect(pattern, line)
        values = attributes([line], (pattern,), {"priority", "weight", "rdp_length"})
        source = str(values.pop("source"))
        entry = cast(MergedLocator, values)
        if row[2]:
            entry["selected"] = True
        add(paths.setdefault(row[1], {}), source, entry, line)
    return paths


def _publication(rows: list[str]) -> Publication:
    body, merged = split_at(rows, "Merge Locator Information")
    fields, publishers = split_at(body, "Publisher ")
    status = read_fields(
        fields,
        {
            "First published": "first_published",
            "Last published": "last_published",
            "State": "state",
            "Exported to": "exported_to",
        },
        set(),
        strict=True,
    )
    destinations = status.pop("exported_to", None)
    entry = cast(Publication, status)
    if isinstance(destinations, str):
        entry["exported_to"] = destinations.split(", ")
    for header, details in blocks(publishers, rf"Publisher ({ENDPOINT})(?:, (.+))?"):
        if header[2]:
            details.insert(0, header[2])
        add(
            entry.setdefault("publishers", {}),
            header[1],
            _publisher(details),
            header[0],
        )
    if merged:
        entry["merged_locators"] = _merged(merged)
    return entry


@register(
    OS.CISCO_IOSXE, "show lisp all instance-id * ipv4 publication config-propagation"
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp instance-id (?P<instance_id>\d+) ipv4 publication config-propagation "
    r"detail",
    doc_template="show lisp instance-id <instance-id> ipv4 publication "
    "config-propagation detail",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} publication config-propagation (?P<prefix>{EID})",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ipv4 publication "
    "config-propagation <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} publication detail",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ipv4 publication "
    "detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp locator-table vrf (?P<vrf>[^\s|]+) instance-id (?P<instance_id>\d+) "
    rf"ipv4 publication (?P<prefix>{EID})",
    doc_template="show lisp locator-table vrf <vrf> instance-id <instance-id> ipv4 "
    "publication <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp (?P<lisp_id>\d+) eid-table vrf (?P<vrf>[^\s|]+) ipv4 publication "
    rf"(?P<prefix>{EID})",
    doc_template="show lisp <lisp-id> eid-table vrf <vrf> ipv4 publication <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp eid-table (?P<eid_table>[^\s|]+) ipv4 publication (?P<prefix>{EID})",
    doc_template="show lisp eid-table <eid-table> ipv4 publication <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{LOCATOR} publication (?P<prefix>{EID})",
    doc_template="show lisp locator-table <locator-table> instance-id <instance-id> "
    "ipv4 publication <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} publication (?P<prefix>{EID})",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ipv4 publication "
    "<prefix>",
)
class ShowLispIpv4PublicationDetailParser(
    BaseParser[
        ShowLispIpv4PublicationDetailResult,
        "ShowLispIpv4PublicationDetailResultWithNulls",
    ]
):
    """Parse LISP IPv4 publication detail reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv4PublicationDetailResult:
        """Read each reported publication detail section."""
        result = ShowLispIpv4PublicationDetailResult(routers={})
        for router, iid, vrf, rows in publication_tables(output):
            if rows[0] == "* Indicates the selected rlocs used by consumers":
                rows = rows[1:]
            prefixes: dict[str, Publication] = {}
            for header, details in blocks(rows, rf"EID-prefix: ({IPV4_PREFIX})"):
                add(prefixes, header[1], _publication(details), header[0])
            if not prefixes:
                raise ValueError("Missing publication prefixes")
            add(
                result["routers"].setdefault(router, {}).setdefault(iid, {}),
                vrf,
                prefixes,
                rows[0],
            )
        return result
