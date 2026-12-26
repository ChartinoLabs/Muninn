"""Parse IOS-XE LISP named service publications."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fields import add, blocks, named_blocks
from muninn.parsers.iosxe._lisp_eid import (
    ENDPOINT,
    IDENTIFIERS,
    PRIORITY_WEIGHT,
    SCOPED,
    SCOPED_DOC,
    SERVICE_HEADER,
    Endpoint,
    InstanceId,
    Locator,
    RouterId,
    Service,
    aligned,
    expect,
    fields,
    optional_count,
    present,
    split_at,
    tables,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_named_services_publication import (
        ShowLispNamedServicesPublicationResultWithNulls,
    )


class PublicationLocator(TypedDict, total=False):
    """Publisher locator or merged locator with its selection marker and source."""

    priority: int
    weight: int
    state: str
    encap_iid: str
    rdp: str
    rdp_len: int
    src_address: str
    selected: bool


class Publisher(TypedDict, total=False):
    """Publication from one publisher endpoint."""

    last_published: str
    ttl: str
    expires: str
    publisher_epoch: int
    entry_epoch: int
    entry_state: str
    xtr_id: str
    site_id: str
    domain_id: str
    multihoming_id: str
    locators: dict[Locator, PublicationLocator]


class Publication(TypedDict, total=False):
    """Publication summary or details for a named EID."""

    first_published: str
    last_published: str
    last_publisher: str
    encap_iid: str
    state: str
    exported_to: list[str]
    publishers: dict[Endpoint, Publisher]
    merged_locators: dict[Locator, PublicationLocator]


class PublicationTable(TypedDict):
    """Publications with the reported total when present."""

    eid_table: NotRequired[str]
    entries_total: NotRequired[int]
    publications: dict[Service, Publication]


class ShowLispNamedServicesPublicationResult(TypedDict):
    """Publications by router and instance."""

    routers: dict[RouterId, dict[InstanceId, PublicationTable]]


_SUMMARY = (
    r"(?!- )\S+ (?P<last_published>\S+) "
    rf"(?P<last_publisher>{IPV4_ADDRESS}|{PLACEHOLDER}) "
    r"(?P<encap_iid>\S+)"
)
_PUBLICATION = (
    r"First published: (?P<first_published>\S+)",
    r"Last published: (?P<last_published>\S+)",
    r"State: (?P<state>.+)",
    r"Exported to: (?P<exported_to>.+)",
)
_PUBLISHER = (
    r"last published (?P<last_published>[^,]+), TTL (?P<ttl>[^,]+), "
    r"Expires: (?P<expires>\S+)",
    rf"publisher epoch (?P<publisher_epoch>{NUMBER}), "
    rf"entry epoch (?P<entry_epoch>{NUMBER})",
    r"entry-state (?P<entry_state>.+)",
    *IDENTIFIERS,
)


def _locators(rows: list[str], *, merged: bool) -> dict[str, PublicationLocator]:
    heading = "Locator Pri/Wgt State Encap-IID "
    pattern = rf"{IPV4_ADDRESS}\*? {PRIORITY_WEIGHT} (?P<state>\S+) (?P<encap_iid>\S+) "
    header = rows[0] if rows else ""
    if merged:
        expect(rows, heading + "RDP-Len Src-Address")
        pattern += r"(?P<rdp_len>\S+) (?P<src_address>\S+)"
    else:
        expect(rows, heading + "RDP")
        pattern += r"(?P<rdp>\S+)"
    locators: dict[str, PublicationLocator] = {}
    for row in aligned(rows, header, pattern):
        address = row.split()[0]
        values = fields([row], (pattern,), counters=("priority", "weight", "rdp_len"))
        entry = cast(PublicationLocator, values)
        if address.endswith("*"):
            entry["selected"] = True
        add(locators, address.removesuffix("*"), entry, row)
    if not locators:
        raise ValueError("Missing publication locators")
    return locators


def _publisher(rows: list[str]) -> Publisher:
    details, locators = split_at(rows, "Locator ")
    values = fields(details, _PUBLISHER, counters=("publisher_epoch", "entry_epoch"))
    publisher = cast(Publisher, values)
    if locators:
        publisher["locators"] = _locators(locators, merged=False)
    return publisher


def _publication(rows: list[str]) -> Publication:
    body, merged = split_at(rows, "Merge Locator Information")
    details, publishers = split_at(body, "Publisher ")
    values = fields(details, _PUBLICATION)
    if "exported_to" in values:
        values["exported_to"] = re.split(r",\s*", str(values["exported_to"]))
    entry = cast(Publication, values)
    for header, data in blocks(publishers, rf"\s*Publisher\s+({ENDPOINT})"):
        add(entry.setdefault("publishers", {}), header[1], _publisher(data), header[0])
    if merged:
        expect(merged, "Merge Locator Information")
        entry["merged_locators"] = _locators(merged, merged=True)
    return entry


def _table(rows: list[str]) -> PublicationTable:
    result = PublicationTable(publications={})
    if (total := optional_count(rows, "Entries total")) is not None:
        result["entries_total"] = total
    if rows and " ".join(rows[0].split()).startswith("EID Prefix"):
        header = rows[0]
        expect(rows, "EID Prefix Last Last Encap-IID")
        expect(rows, "Published Publisher")
        for row in aligned(rows, header, _SUMMARY):
            values = fields([row], (_SUMMARY,))
            add(result["publications"], row.split()[0], cast(Publication, values), row)
    else:
        if rows and rows[0].strip().startswith("*"):
            expect(rows, r"\* Indicates the selected rlocs used by consumers")
        for name, body in named_blocks(
            rows, re.compile(r"EID-prefix:\s+(\S+)"), keep_spacing=True
        ).items():
            result["publications"][name] = _publication(body)
    if not result["publications"]:
        raise ValueError("Missing named service publications")
    return result


@register(
    OS.CISCO_IOSXE,
    r"show lisp locator-table vrf (?P<vrf>[^\s|]+) instance-id (?P<instance_id>\d+|\*)"
    r" named-services publication (?P<eid_prefix>[^\s|]+)",
    doc_template="show lisp locator-table vrf <vrf> instance-id <instance-id> "
    "named-services publication <eid-prefix>",
)
@register(
    OS.CISCO_IOSXE,
    SCOPED + r" named-services publication(?: (?P<eid_prefix>[^\s|]+))?",
    doc_template=SCOPED_DOC + " named-services publication [<eid-prefix>]",
)
class ShowLispNamedServicesPublicationParser(
    BaseParser[
        ShowLispNamedServicesPublicationResult,
        "ShowLispNamedServicesPublicationResultWithNulls",
    ]
):
    """Parse LISP named service publications."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispNamedServicesPublicationResult:
        """Read the summary table or publisher details for an EID prefix."""
        result = ShowLispNamedServicesPublicationResult(routers={})
        for header, rows in tables(output, "Publication Information " + SERVICE_HEADER):
            router, eid_table, iid = header.groups()
            entry = _table(rows)
            if present(eid_table):
                entry["eid_table"] = eid_table
            add(result["routers"].setdefault(router, {}), iid, entry, header[0])
        return result
