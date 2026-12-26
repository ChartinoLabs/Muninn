"""Parse IOS-XE LISP IPv6 publication detail output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._lisp_eid import (
    ADDRESS,
    INSTANCE,
    INSTANCE_DOC,
    PREFIX,
    PREFIX_ARGUMENT,
    SCOPE,
    InstanceId,
    LocatorAddress,
    RouterId,
    fields,
    match_row,
    sections,
    table,
    values,
)
from muninn.parsers.iosxe._lisp_publication import HEADING, LOCATION, Locator, locators
from muninn.parsers.iosxe._routing import blocks
from muninn.parsers.iosxe.show_lisp_session import PeerEndpoint
from muninn.registry import register
from muninn.schema import Prefix, SourceAddress, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv6_publication_detail import (
        ShowLispIpv6PublicationDetailResultWithNulls,
    )


class Publisher(TypedDict):
    """Publication timers, epochs, identifiers, and advertised locators."""

    last_published: NotRequired[str]
    ttl: NotRequired[str]
    expires: NotRequired[str]
    publisher_epoch: NotRequired[int]
    entry_epoch: NotRequired[int]
    entry_state: NotRequired[str]
    sgt: NotRequired[int]
    xtr_id: NotRequired[str]
    site_id: NotRequired[str]
    domain_id: NotRequired[str]
    multihoming_id: NotRequired[str]
    extranet_iid: NotRequired[str]
    locators: NotRequired[dict[LocatorAddress, Locator]]


class MergedLocator(TypedDict):
    """One source's contribution to a merged locator."""

    selected: NotRequired[bool]
    priority: NotRequired[int]
    weight: NotRequired[int]
    state: NotRequired[str]
    encap_iid: NotRequired[str]
    rdp_len: NotRequired[int]


class Publication(TypedDict):
    """Publication details for one EID prefix."""

    first_published: NotRequired[str]
    last_published: NotRequired[str]
    state: NotRequired[str]
    exported_to: NotRequired[list[str]]
    publishers: NotRequired[dict[PeerEndpoint, Publisher]]
    merged_locators: NotRequired[
        dict[LocatorAddress, dict[SourceAddress, MergedLocator]]
    ]


class ShowLispIpv6PublicationDetailResult(TypedDict):
    """Published EIDs by router, instance, and VRF."""

    routers: dict[RouterId, dict[InstanceId, dict[VrfName, dict[Prefix, Publication]]]]


_HEADER = rf"Publication Information for {SCOPE}"
_LEGEND = "* Indicates the selected rlocs used by consumers"
_PREFIX = re.compile(rf"EID-prefix: ({PREFIX})")
_PREFIX_FIELDS = (
    r"First published: (?P<first_published>\S+)",
    r"Last published: (?P<last_published>\S+)",
    r"State: (?P<state>.+)",
    r"Exported to: (?P<exported_to>.+)",
)
_MERGE = "Merge Locator Information"
_PUBLISHER = re.compile(rf"Publisher ({ADDRESS})(?:, (.+))?|{_MERGE}")
_PUBLISHER_FIELDS = (
    r"last published (?P<last_published>\S+), TTL (?P<ttl>[^,]+)"
    r"(?:, Expires: (?P<expires>\S+))?",
    r"publisher epoch (?P<publisher_epoch>\S+), entry epoch (?P<entry_epoch>\S+)",
    r"entry-state (?P<entry_state>.+)",
    r"SGT (?P<sgt>\S+)",
    r"xTR-ID (?P<xtr_id>\S+)",
    r"site-ID (?P<site_id>\S+)",
    r"Domain-ID (?P<domain_id>\S+)",
    r"Multihoming-ID (?P<multihoming_id>\S+)",
    r"Extranet-IID (?P<extranet_iid>\S+)",
)


def _merged(rows: list[str]) -> dict[str, dict[str, MergedLocator]]:
    merged: dict[str, dict[str, MergedLocator]] = {}
    pattern = rf"({ADDRESS})(\*?) {LOCATION} (?P<rdp_len>\S+) (?P<source>{ADDRESS})"
    for row in table(rows, HEADING + " RDP-Len Src-Address"):
        match = match_row(pattern, row)
        data = values(match, numbers=("priority", "weight", "rdp_len"))
        source = str(data.pop("source"))
        if match[2]:
            data["selected"] = True
        add(merged.setdefault(match[1], {}), source, cast(MergedLocator, data), row)
    return merged


def _publisher(header: re.Match[str], rows: list[str]) -> Publisher:
    if header[2]:
        rows.insert(0, header[2])
    index = next(
        (i for i, row in enumerate(rows) if row.startswith("Locator ")), len(rows)
    )
    data = fields(
        rows[:index],
        _PUBLISHER_FIELDS,
        numbers=("publisher_epoch", "entry_epoch", "sgt"),
    )
    if index < len(rows):
        data["locators"] = locators(rows[index:])
    return cast(Publisher, data)


def _publication(rows: list[str]) -> Publication:
    index = next(
        (i for i, row in enumerate(rows) if _PUBLISHER.fullmatch(row)), len(rows)
    )
    data = fields(rows[:index], _PREFIX_FIELDS, lists=("exported_to",))
    entry = cast(Publication, data)
    if index < len(rows):
        for match, body in blocks(rows[index:], _PUBLISHER):
            if match[1]:
                add(
                    entry.setdefault("publishers", {}),
                    match[1],
                    _publisher(match, body),
                    match[0],
                )
            elif "merged_locators" in entry:
                raise ValueError(f"Duplicate heading: {match[0]}")
            else:
                entry["merged_locators"] = _merged(body)
    return entry


def _prefixes(rows: list[str]) -> dict[str, Publication]:
    if rows[:1] == [_LEGEND]:
        rows = rows[1:]
    result: dict[str, Publication] = {}
    for match, body in blocks(rows, _PREFIX):
        add(result, match[1], _publication(body), match[0])
    return result


@register(
    OS.CISCO_IOSXE,
    r"show lisp instance-id (?P<instance_id>\d+) "
    r"ipv6 publication config-propagation detail",
    doc_template="show lisp instance-id <instance-id> ipv6 publication "
    "config-propagation detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp(?: (?P<lisp_id>\d+))? instance-id (?P<instance_id>\d+) "
    r"ipv6 publication detail",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> "
    "ipv6 publication detail",
)
@register(
    OS.CISCO_IOSXE, "show lisp all instance-id * ipv6 publication config-propagation"
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp(?: (?P<lisp_id>\d+))? instance-id (?P<instance_id>\d+) "
    r"ipv6 publication config-propagation " + PREFIX_ARGUMENT,
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> "
    "ipv6 publication config-propagation <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp(?: (?P<lisp_id>\d+))? eid-table vrf (?P<vrf>\S+) "
    r"ipv6 publication " + PREFIX_ARGUMENT,
    doc_template="show lisp [<lisp-id>] eid-table vrf <vrf> ipv6 publication <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp eid-table (?P<eid_table>\S+) ipv6 publication " + PREFIX_ARGUMENT,
    doc_template="show lisp eid-table <eid-table> ipv6 publication <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    r"show lis locator-table (?P<locator_table>\S+) instance-id (?P<instance_id>\d+) "
    r"ipv6 publication " + PREFIX_ARGUMENT,
    doc_template="show lis locator-table <locator-table> instance-id <instance-id> "
    "ipv6 publication <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp locator-table vrf (?P<vrf>\S+) instance-id (?P<instance_id>\d+) "
    r"ipv6 publication " + PREFIX_ARGUMENT,
    doc_template="show lisp locator-table vrf <vrf> instance-id <instance-id> "
    "ipv6 publication <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    INSTANCE + r" ipv6 publication " + PREFIX_ARGUMENT,
    doc_template=INSTANCE_DOC + " ipv6 publication <prefix>",
)
class ShowLispIpv6PublicationDetailParser(
    BaseParser[
        ShowLispIpv6PublicationDetailResult,
        "ShowLispIpv6PublicationDetailResultWithNulls",
    ]
):
    """Read LISP IPv6 publication detail reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv6PublicationDetailResult:
        """Group the reported prefixes by LISP router, instance ID, and VRF."""
        result = ShowLispIpv6PublicationDetailResult(routers={})
        for router, iid, rows in sections(output, _HEADER):
            if not rows and router and iid:
                add(
                    result["routers"].setdefault(router, {}),
                    iid,
                    {},
                    f"{router} IID {iid}",
                )
                continue
            header = match_row(_HEADER, rows[0])
            if router and (router, iid) != (header["router"], header["iid"]):
                raise ValueError(f"Conflicting LISP instance: {header[0]}")
            instances = result["routers"].setdefault(header["router"], {})
            vrfs = instances.setdefault(header["iid"], {})
            add(vrfs, header["vrf"], _prefixes(rows[1:]), header[0])
        return result
