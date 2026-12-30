"""Parse IOS-XE LISP publication output."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import (
    SourceAddress,
    VrfName,
)
from muninn.tags import ParserTag

from ._cli import NUMBER
from ._fields import add, blocks, read_fields
from ._lisp_publication import (
    PRIORITY_WEIGHT,
    PublishedLocator,
    detail_rows,
    published_locators,
)
from ._lisp_reports import (
    ENDPOINT,
    INSTANCE,
    INSTANCE_DOC,
    IP_AF,
    IP_EID,
    MAC_EID,
    NAME,
    SCOPED,
    SCOPED_DOC,
    SERVICE,
    TABLE,
    TABLE_DOC,
    Endpoint,
    check_scope,
    expect,
    fields,
    labeled_rows,
    match_row,
    optional_count,
    present,
    sections,
    split_at,
    values,
)
from ._lisp_tables import Eid, InstanceId, Locator, RouterId
from ._security import IP_ADDRESS

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_publication import (
        ShowLispPublicationResultWithNulls,
    )
IDENTIFIERS = (
    r"xTR-ID (?P<xtr_id>\S+)",
    r"site-ID (?P<site_id>\S+)",
    r"Domain-ID (?P<domain_id>\S+)",
    r"Multihoming-ID (?P<multihoming_id>\S+)",
)
PUBLISH_MODE = (
    r"Publish-mode:? (?P<publish_mode>\S+)"
    rf"(?: instance-id (?P<publish_instance_id>{NUMBER}))?"
)


class Identifiers(TypedDict, total=False):
    """Site, domain and publication identifiers."""

    xtr_id: str
    site_id: str
    domain_id: str
    multihoming_id: str


class Publisher(Identifiers, total=False):
    """Per-publisher timers, epochs and forwarding attributes."""

    last_published: str
    locator: str
    encap_iid: str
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
    rdp_length_text: str
    selected: bool


class Publication(TypedDict, total=False):
    """Publication status and contributing publishers."""

    first_published: str
    last_published: str
    state: str
    exported_to: list[str]
    publishers: dict[Endpoint, Publisher]
    merged_locators: dict[Locator, dict[SourceAddress, MergedLocator]]


class PublicationTable(TypedDict):
    """A publication list, filtered lookup or detail report."""

    entries_total: NotRequired[int]
    prefixes: dict[Eid, Publication]


class Instance(TypedDict, total=False):
    """The CLI can omit the EID-table VRF."""

    vrfs: dict[VrfName, PublicationTable]
    publication: PublicationTable


class ShowLispPublicationResult(TypedDict, total=False):
    """Publication tables under their reported scope."""

    routers: dict[RouterId, dict[InstanceId, Instance]]
    publication: PublicationTable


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
    labels, locators = split_at(rows, "Locator ")
    entry = cast(
        Publisher,
        fields(
            labels,
            _ATTRIBUTES,
            numbers=("publisher_epoch", "entry_epoch", "sgt", "routing_table_tag"),
        ),
    )
    if locators:
        entry["locators"] = published_locators(locators)
    return entry


def _merged(rows: list[str]) -> dict[str, dict[str, MergedLocator]]:
    if len(rows) < 3 or rows[0] != "Merge Locator Information":
        raise ValueError(f"Invalid merged locator table: {rows}")
    match_row("Locator Pri/Wgt State Encap-IID RDP-Len Src-Address", rows[1])
    paths: dict[str, dict[str, MergedLocator]] = {}
    pattern = (
        rf"({IP_ADDRESS})(\*?) {PRIORITY_WEIGHT} (?P<state>\S+) (?P<encap_iid>\S+) "
        rf"(?:(?P<rdp_length>{NUMBER})|(?P<rdp_length_text>\S+)) "
        rf"(?P<source>{IP_ADDRESS})"
    )
    for line in rows[2:]:
        row = match_row(pattern, line)
        attributes = values(row, numbers=("priority", "weight", "rdp_length"))
        source = str(attributes.pop("source"))
        entry = cast(MergedLocator, attributes)
        if row[2]:
            entry["selected"] = True
        add(paths.setdefault(row[1], {}), source, entry, line)
    return paths


def _publication(rows: list[str]) -> Publication:
    body, merged = split_at(rows, "Merge Locator Information")
    fields, publishers = split_at(body, "Publisher ")
    for line in publishers:
        if line.startswith("Publisher "):
            match_row(rf"Publisher {ENDPOINT}(?:, .+)?", line)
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


_HEADER = (
    r"(?:LISP Publication Information|Publication Information for LISP (\d+) "
    r"EID-table (?:vrf (\S+)|N/A) \(IID (\d+)\))"
)


def _summary(rows: list[str], table: PublicationTable) -> None:
    header = rows[0]
    title = expect(
        rows,
        r"(?:EID Prefix Last (?:Publisher|Last)|Publisher Last EID Prefix Locators?) "
        r"Encap-IID",
    )[0]
    expect(rows, "Published Publisher" if "Last Last" in title else "Published")
    for line, cells in labeled_rows(header, rows):
        if title.startswith("Publisher"):
            publisher, last, prefix, locator, iid = cells
        else:
            prefix, last, publisher, iid = cells
            locator = ""
        if not re.fullmatch(IP_ADDRESS, publisher) or not re.fullmatch(r"\S+", prefix):
            raise ValueError(f"Invalid publication row: {line}")
        entry = Publisher()
        if present(last):
            entry["last_published"] = last
        if present(locator):
            entry["locator"] = locator
        if present(iid):
            entry["encap_iid"] = iid
        publishers = (
            table["prefixes"].setdefault(prefix, {}).setdefault("publishers", {})
        )
        add(publishers, publisher, entry, line)


def _table(rows: list[str]) -> PublicationTable:
    table = PublicationTable(prefixes={})
    if (count := optional_count(rows, "Entries total")) is not None:
        table["entries_total"] = count
    if rows and rows[0].strip().startswith(("Publisher ", "EID Prefix ")):
        _summary(rows, table)
    else:
        if rows and rows[0].strip() in {
            "Requested EID-prefix:",
            "* Indicates the selected rlocs used by consumers",
        }:
            rows.pop(0)
        for header, details in blocks(list(detail_rows(rows)), r"EID-prefix: (\S+)"):
            add(table["prefixes"], header[1], _publication(details), header[0])
    if not table["prefixes"] and table.get("entries_total") != 0:
        raise ValueError("Missing publication prefixes")
    return table


@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} {SERVICE} publication",
    doc_template=f"{SCOPED_DOC} <service> publication",
)
@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} {IP_AF} publication",
    doc_template=f"{TABLE_DOC} <address-family> publication",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} {IP_AF} publication detail",
    doc_template=f"{INSTANCE_DOC} <address-family> publication detail",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} {IP_AF} publication config-propagation (?P<prefix>{IP_EID})",
    doc_template=f"{INSTANCE_DOC} <address-family> publication config-propagation "
    f"<prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp instance-id (?P<instance_id>\d+) {IP_AF} publication "
    rf"config-propagation detail",
    doc_template="show lisp instance-id <instance-id> <address-family> publication "
    "config-propagation detail",
)
@register(
    OS.CISCO_IOSXE, "show lisp all instance-id * ipv4 publication config-propagation"
)
@register(
    OS.CISCO_IOSXE, "show lisp all instance-id * ipv6 publication config-propagation"
)
@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} {IP_AF} publication (?P<prefix>{IP_EID})",
    doc_template=f"{SCOPED_DOC} <address-family> publication <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp locator-table vrf (?P<vrf>{NAME}) instance-id "
    rf"(?P<instance_id>\d+|\*) {IP_AF} publication (?P<prefix>{IP_EID})",
    doc_template="show lisp locator-table vrf <vrf> instance-id <instance-id> "
    "<address-family> publication <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} named-services publication (?P<prefix>{NAME})",
    doc_template=f"{SCOPED_DOC} named-services publication <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp locator-table vrf (?P<vrf>{NAME}) instance-id "
    rf"(?P<instance_id>\d+|\*) named-services publication (?P<prefix>{NAME})",
    doc_template="show lisp locator-table vrf <vrf> instance-id <instance-id> "
    "named-services publication <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} ethernet publication (?P<prefix>{MAC_EID})",
    doc_template=f"{SCOPED_DOC} ethernet publication <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp locator-table vrf (?P<vrf>{NAME}) instance-id "
    rf"(?P<instance_id>\d+|\*) ethernet publication (?P<prefix>{MAC_EID})",
    doc_template="show lisp locator-table vrf <vrf> instance-id <instance-id> "
    "ethernet publication <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lis locator-table (?P<locator_table>{NAME}) instance-id "
    rf"(?P<instance_id>\d+) ipv6 publication (?P<prefix>{IP_EID})",
    doc_template="show lis locator-table <locator-table> instance-id <instance-id> "
    "ipv6 publication <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp eid-table (?P<eid_table>{NAME}) {IP_AF} publication "
    rf"(?P<prefix>{IP_EID})",
    doc_template="show lisp eid-table <eid-table> <address-family> publication "
    "<prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp (?P<lisp_id>\d+) eid-table vrf (?P<vrf>{NAME}) {IP_AF} publication "
    rf"(?P<prefix>{IP_EID})",
    doc_template="show lisp <lisp-id> eid-table vrf <vrf> <address-family> "
    "publication <prefix>",
)
class ShowLispPublicationParser(
    BaseParser[ShowLispPublicationResult, "ShowLispPublicationResultWithNulls"]
):
    """Parse LISP publication reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispPublicationResult:
        """Use only printed router, instance and VRF identifiers."""
        result = ShowLispPublicationResult()
        for router, iid, rows in sections(output, _HEADER):
            if router and iid and not rows:
                add(
                    result.setdefault("routers", {}).setdefault(router, {}),
                    iid,
                    {},
                    f"{router} IID {iid}",
                )
                continue
            title = expect(rows, _HEADER)
            if title[3]:
                check_scope(router, iid, title[1], title[3], title[0])
                router, iid = title[1], title[3]
            table = _table(rows)
            if not router:
                if "publication" in result:
                    raise ValueError(f"Duplicate publication: {title[0]}")
                result["publication"] = table
                continue
            if not iid:
                raise ValueError(f"Missing IID: {title[0]}")
            instance = (
                result.setdefault("routers", {})
                .setdefault(router, {})
                .setdefault(iid, {})
            )
            if title[2]:
                add(instance.setdefault("vrfs", {}), title[2], table, title[0])
            elif "publication" in instance:
                raise ValueError(f"Duplicate publication: {title[0]}")
            else:
                instance["publication"] = table
        return result
