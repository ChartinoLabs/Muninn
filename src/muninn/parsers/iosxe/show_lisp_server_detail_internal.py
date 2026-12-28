"""Parse IOS-XE LISP site and server detail output."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, read_fields
from ._lisp_reports import (
    AF,
    ENDPOINT,
    INSTANCE,
    INSTANCE_DOC,
    IP_AF,
    IP_EID,
    MAC_EID,
    NAME,
    NUMBERED_INSTANCE,
    SCOPE_NAME,
    SCOPED,
    SCOPED_DOC,
    SERVICE,
    TABLE,
    TABLE_DOC,
    present,
    sections,
)
from ._lisp_tables import (
    PRIORITY_WEIGHT,
    Eid,
    InstanceId,
    Locator,
    RouterId,
    SiteName,
    no_locator_table,
    table_rows,
)
from ._security import IP_ADDRESS, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_server_detail_internal import (
        ShowLispServerDetailInternalResultWithNulls,
    )


Etr = Annotated[str, SchemaDoc("Registering ETR address.")]


class LocatorState(TypedDict):
    """Locator priority, weight and scope."""

    root_id: NotRequired[str]
    local: NotRequired[str]
    state: NotRequired[str]
    priority: NotRequired[int]
    weight: NotRequired[int]
    scope_family: NotRequired[str]
    scope: NotRequired[str]
    rdp: NotRequired[str]


class Registration(TypedDict):
    """ETR registration and locator details."""

    last_registered: NotRequired[str]
    flags: NotRequired[list[str]]
    ttl: NotRequired[str]
    merge: NotRequired[bool]
    hash_function: NotRequired[str]
    nonce: NotRequired[str]
    state: NotRequired[str]
    security_capability: NotRequired[bool]
    xtr_id: NotRequired[str]
    site_id: NotRequired[str]
    domain_id: NotRequired[str]
    multihoming_id: NotRequired[str]
    l2_multihoming_site_id: NotRequired[str]
    sourced_by: NotRequired[str]
    locators: NotRequired[dict[Locator, LocatorState]]


class Errors(TypedDict):
    """Reported registration failures."""

    authentication_failures: NotRequired[int]
    allowed_locators_mismatch: NotRequired[int]


class Mapping(TypedDict):
    """Site EID registration state."""

    first_registered: NotRequired[str]
    last_registered: NotRequired[str]
    routing_table_tag: NotRequired[int]
    origin: NotRequired[str]
    merge_active: NotRequired[str]
    proxy_reply: NotRequired[str]
    ttl: NotRequired[str]
    state: NotRequired[str]
    sgt: NotRequired[int]
    registration_errors: NotRequired[Errors]
    skip_publication: NotRequired[str]
    force_withdraw: NotRequired[str]
    extranet_iid: NotRequired[str]
    publish_mode: NotRequired[str]
    publish_instance_id: NotRequired[str]
    merged_locators: NotRequired[dict[Locator, dict[Etr, LocatorState]]]
    registrations: NotRequired[dict[Etr, Registration]]


class Site(TypedDict):
    """Allowed locators and prefixes grouped by instance."""

    description: NotRequired[str]
    allowed_configured_locators: NotRequired[str]
    allowed_eid_prefixes: NotRequired[dict[InstanceId, dict[Eid, Mapping]]]
    requested_eid_prefixes: NotRequired[dict[InstanceId, dict[Eid, Mapping]]]


class SiteReport(TypedDict):
    """Registration information for one instance."""

    locator_table_configured: NotRequired[bool]
    sites: dict[SiteName, Site]


class Router(TypedDict):
    """Sites under a router or individual instance banners."""

    instances: NotRequired[dict[InstanceId, SiteReport]]
    sites: NotRequired[dict[SiteName, Site]]


class ShowLispServerDetailInternalResult(TypedDict):
    """Site registration details by router."""

    routers: NotRequired[dict[RouterId, Router]]
    sites: NotRequired[dict[SiteName, Site]]


def _locator(row: re.Match[str]) -> LocatorState:
    item: LocatorState = {}
    if has_value(row[2]):
        item["local"] = row[2]
    if has_value(row[3]):
        item["state"] = row[3]
    if row[4]:
        item["priority"] = int(row[4])
    if row[5]:
        item["weight"] = int(row[5])
    if has_value(row["family"]):
        item["scope_family"] = row["family"]
    if has_value(row["scope"]):
        item["scope"] = row["scope"]
    if has_value(row["rdp"]):
        item["rdp"] = row["rdp"]
    return item


def _locator_rows(
    lines: Lines, *, merged: bool = False
) -> Iterator[tuple[re.Match[str], LocatorState]]:
    """Root tables replace the preference, scope, and RDP columns."""
    if header := lines.take(
        r"Root-ID\s+Locator\s+" + ("Registering ETR" if merged else "State")
    ):
        column = rf"(?P<etr>{ENDPOINT})" if merged else r"(?P<state>\S+)"
        pattern = rf"(?:(\S+)\s+)?(?P<locator>{IP_ADDRESS})\s+{column}"
        for row in table_rows(lines, header[0], pattern):
            item = LocatorState()
            if has_value(row[1]):
                item["root_id"] = row[1]
            if not merged and has_value(row[3]):
                item["state"] = row[3]
            yield row, item
        return
    header = lines.expect(
        r"Locator\s+Local\s+State\s+Pri/Wgt\s+Scope"
        + (r"\s+Registering ETR\s*RDP" if merged else r"(?:\s+RDP)?")
    )
    pattern = (
        rf"(?P<locator>{IP_ADDRESS})\s+(\S+)\s+(\S+)\s+{PRIORITY_WEIGHT}"
        r"(?:\s+(?P<family>[^\s\[]+)(?:\s+(?P<scope>[^\s\[]+))?)?"
    )
    if merged:
        pattern += rf"\s+(?P<etr>{ENDPOINT})"
    pattern += r"(?:\s+\[(?P<rdp>[^\[\]]+)\])?"
    for row in table_rows(lines, header[0], pattern):
        yield row, _locator(row)


def _details(lines: Lines) -> Registration:
    entry: Registration = {}
    if row := lines.take(r"last registered (\S+?)(?:, (.+))?"):
        if has_value(row[1]):
            entry["last_registered"] = row[1]
        if has_value(row[2]):
            entry["flags"] = row[2].split(", ")
    if ttl := lines.take(
        r"TTL (\S+), (no )?merge, hash-function ([^, ]+)(?:, nonce (\S+))?"
    ):
        entry["merge"] = not ttl[2]
        if has_value(ttl[1]):
            entry["ttl"] = ttl[1]
        if has_value(ttl[3]):
            entry["hash_function"] = ttl[3]
        if has_value(ttl[4]):
            entry["nonce"] = ttl[4]
    return entry


def _registration(lines: Lines, heading: re.Match[str]) -> Registration:
    if heading[2]:
        lines.rows.appendleft(heading[2])
    entry = _details(lines)
    if state := lines.take(r"state (.+), (no )?security-capability"):
        if has_value(state[1]):
            entry["state"] = state[1]
        entry["security_capability"] = not state[2]
    identifiers = {
        "xTR-ID": "xtr_id",
        "site-ID": "site_id",
        "Domain-ID": "domain_id",
        "Multihoming-ID": "multihoming_id",
        "L2 Multihoming Site ID": "l2_multihoming_site_id",
        "nonce": "nonce",
        "sourced by": "sourced_by",
    }
    while row := lines.take(
        r"(xTR-ID|site-ID|L2 Multihoming Site "
        r"ID|Domain-ID|Multihoming-ID|nonce|sourced by) (.+)"
    ):
        if present(row[2]):
            add(cast(dict[str, object], entry), identifiers[row[1]], row[2], row[0])
    if lines.next_line.startswith(("Locator ", "Root-ID ")):
        locators = entry["locators"] = {}
        for row, item in _locator_rows(lines):
            add(locators, row["locator"], item, row[0])
        if not locators:
            raise ValueError(f"Missing locator: {lines.next_line}")
    return entry


_LABELS = {
    "First registered": "first_registered",
    "Last registered": "last_registered",
    "Routing table tag": "routing_table_tag",
    "Origin": "origin",
    "Merge active": "merge_active",
    "Proxy reply": "proxy_reply",
    "TTL": "ttl",
    "State": "state",
    "SGT": "sgt",
    "Skip Publication": "skip_publication",
    "Force Withdraw": "force_withdraw",
    "Extranet IID": "extranet_iid",
    "Publish-mode": "publish_mode",
}


def _attributes(lines: Lines) -> Mapping:
    fields = []
    while lines.next_line.partition(":")[0] in _LABELS:
        fields.append(lines.rows.popleft())
    entry = cast(
        Mapping, read_fields(fields, _LABELS, {"routing_table_tag", "sgt"}, strict=True)
    )
    if "extranet_iid" in entry and not present(entry["extranet_iid"]):
        del entry["extranet_iid"]
    if "publish_mode" in entry:
        mode, _, iid = (
            entry["publish_mode"]
            .removesuffix(" instance-id")
            .partition(" instance-id ")
        )
        entry["publish_mode"] = mode
        if has_value(iid):
            entry["publish_instance_id"] = iid
    return entry


def _mapping(lines: Lines) -> Mapping:
    entry = _attributes(lines)
    if lines.take("Registration errors:"):
        errors: Errors = {}
        if (failures := lines.number(r"Authentication failures:\s+(.+)")) is not None:
            errors["authentication_failures"] = failures
        if (mismatch := lines.number(r"Allowed locators mismatch:\s+(.+)")) is not None:
            errors["allowed_locators_mismatch"] = mismatch
        entry["registration_errors"] = errors
    if lines.take(r"No registrations\."):
        entry["registrations"] = {}
    else:
        while etr := lines.take(rf"ETR ({ENDPOINT})(?:, (.+))?"):
            add(
                entry.setdefault("registrations", {}),
                etr[1],
                _registration(lines, etr),
                etr[0],
            )
    if lines.take("Merged locators"):
        merged = entry["merged_locators"] = {}
        for row, item in _locator_rows(lines, merged=True):
            add(merged.setdefault(row["locator"], {}), row["etr"], item, row[0])
        if not merged:
            raise ValueError(f"Missing merged locator: {lines.next_line}")
    return entry


def _sites(lines: Lines) -> dict[str, Site]:
    if not lines.next_line.startswith("Site name: "):
        lines.expect("LISP Site Registration Information")
    sites: dict[str, Site] = {}
    while lines.rows:
        name = lines.expect(r"Site name: (.+)")
        site = Site()
        if description := lines.value(r"Description: (.+)"):
            site["description"] = description
        if allowed := lines.value(r"Allowed configured locators: (.+)"):
            site["allowed_configured_locators"] = allowed
        prefixes: dict[str, dict[str, Mapping]] = {}
        if lines.take("Requested EID-prefix:"):
            site["requested_eid_prefixes"] = prefixes
        else:
            lines.expect("Allowed EID-prefixes:")
            site["allowed_eid_prefixes"] = prefixes
        while row := lines.take(r"EID-prefix: (\S+) instance-id (\d+)"):
            add(prefixes.setdefault(row[2], {}), row[1], _mapping(lines), row[0])
        add(sites, name[1], site, name[0])
    return sites


_LOCATOR_TABLE = rf"show lisp locator-table (?P<locator_table>{SCOPE_NAME})"
_EID_VRF = rf"show lisp eid-table vrf (?P<vrf>{SCOPE_NAME})"
_SERVER_FILTER = (
    rf"(?:name (?P<site_name>{SCOPE_NAME})|etr-address (?P<etr_address>{IP_ADDRESS}))"
)
_SERVER_FILTER_DOC = "{name <site-name> | etr-address <etr-address>}"


@register(OS.CISCO_IOSXE, "show lisp multihoming site-id * server detail")
@register(
    OS.CISCO_IOSXE,
    r"show lisp multihoming site-id (?P<site_id>\d+) server detail",
    doc_template="show lisp multihoming site-id <site-id> server detail",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp multihoming site-id (?P<site_id>\d+)"
    r" instance-id (?P<instance_id>\d+) server detail",
    doc_template="show lisp multihoming site-id <site-id> "
    "instance-id <instance-id> server detail",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp multihoming site-id (?P<site_id>\d+) server (?P<prefix>{NAME})",
    doc_template="show lisp multihoming site-id <site-id> server <prefix>",
)
@register(OS.CISCO_IOSXE, "show lisp site detail")
@register(
    OS.CISCO_IOSXE,
    rf"show lisp site name (?P<site_name>{NAME})",
    doc_template="show lisp site name <site-name>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp site (?P<eid>{IP_EID}|{MAC_EID})",
    doc_template="show lisp site <eid>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp site (?P<eid>{IP_EID}|{MAC_EID}) instance-id (?P<instance_id>\d+|\*)",
    doc_template="show lisp site <eid> instance-id <instance-id>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp site (?P<eid>{IP_EID}|{MAC_EID}) eid-table "
    rf"(?P<eid_table>vlan \d+|{NAME})",
    doc_template="show lisp site <eid> eid-table <eid-table>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp site (?P<eid>{IP_EID}|{MAC_EID}) eid-table vrf (?P<vrf>{NAME})",
    doc_template="show lisp site <eid> eid-table vrf <vrf>",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp (?P<lisp_id>\d+) site detail",
    doc_template="show lisp <lisp-id> site detail",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp (?P<lisp_id>\d+) site name (?P<site_name>{NAME})",
    doc_template="show lisp <lisp-id> site name <site-name>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp (?P<lisp_id>\d+) site (?P<eid>{IP_EID})(?: {NUMBERED_INSTANCE})?",
    doc_template="show lisp <lisp-id> site <eid> [instance-id <instance-id>]",
)
@register(
    OS.CISCO_IOSXE,
    rf"{_LOCATOR_TABLE} site detail",
    doc_template="show lisp locator-table <locator-table> site detail",
)
@register(
    OS.CISCO_IOSXE,
    rf"{_LOCATOR_TABLE} site (?P<eid>{IP_EID}) "
    rf"(?:{NUMBERED_INSTANCE}|eid-table vrf (?P<vrf>{SCOPE_NAME}))",
    doc_template="show lisp locator-table <locator-table> site <eid> "
    "{instance-id <instance-id> | eid-table vrf <vrf>}",
)
@register(
    OS.CISCO_IOSXE,
    rf"{_EID_VRF} {IP_AF} server detail",
    doc_template="show lisp eid-table vrf <vrf> <address-family> server detail",
)
@register(
    OS.CISCO_IOSXE,
    rf"{_EID_VRF} {AF} server {_SERVER_FILTER}",
    doc_template="show lisp eid-table vrf <vrf> <address-family> server "
    + _SERVER_FILTER_DOC,
)
@register(
    OS.CISCO_IOSXE,
    rf"{_LOCATOR_TABLE} {NUMBERED_INSTANCE} ethernet server detail",
    doc_template="show lisp locator-table <locator-table> instance-id <instance-id> "
    "ethernet server detail",
)
@register(
    OS.CISCO_IOSXE,
    rf"{_LOCATOR_TABLE} {NUMBERED_INSTANCE} {AF} server {_SERVER_FILTER}",
    doc_template="show lisp locator-table <locator-table> instance-id <instance-id> "
    "<address-family> server " + _SERVER_FILTER_DOC,
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} {SERVICE} server detail",
    doc_template=f"{INSTANCE_DOC} <service> server detail",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp locator-table (?P<locator_table>{NAME}) instance-id "
    rf"(?P<instance_id>\d+|\*) named-services server detail",
    doc_template="show lisp locator-table <locator-table> instance-id <instance-id> "
    "named-services server detail",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} {SERVICE} server name (?P<site_name>{NAME})",
    doc_template=f"{INSTANCE_DOC} <service> server name <site-name>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp locator-table (?P<locator_table>{NAME}) instance-id "
    rf"(?P<instance_id>\d+|\*) named-services server name (?P<site_name>{NAME})",
    doc_template="show lisp locator-table <locator-table> instance-id <instance-id> "
    "named-services server name <site-name>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} {SERVICE} server etr-address (?P<etr_address>{IP_ADDRESS})",
    doc_template=f"{INSTANCE_DOC} <service> server etr-address <etr-address>",
)
@register(
    OS.CISCO_IOSXE,
    rf"show lisp locator-table (?P<locator_table>{NAME}) instance-id "
    rf"(?P<instance_id>\d+|\*) named-services server etr-address "
    rf"(?P<etr_address>{IP_ADDRESS})",
    doc_template="show lisp locator-table <locator-table> instance-id <instance-id> "
    "named-services server etr-address <etr-address>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} ethernet server (?P<eid>{MAC_EID}|any-mac)",
    doc_template=f"{INSTANCE_DOC} ethernet server <eid>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} named-services server (?P<eid>{NAME})",
    doc_template=f"{INSTANCE_DOC} named-services server <eid>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} {IP_AF} server (?P<eid>{IP_EID})",
    doc_template=f"{INSTANCE_DOC} <address-family> server <eid>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{SCOPED} {IP_AF} server extranet-policy (?P<prefix>{IP_EID})",
    doc_template=f"{SCOPED_DOC} <address-family> server extranet-policy <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} {IP_AF} server extranet-policy (?P<prefix>{IP_EID})",
    doc_template=f"{TABLE_DOC} <address-family> server extranet-policy <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    r"show lisp all instance-id (?P<instance_id>\d+|\*) "
    rf"{SERVICE} server detail internal",
    doc_template="show lisp all instance-id <instance-id> <service> server detail "
    r"internal",
)
class ShowLispServerDetailInternalParser(
    BaseParser[
        ShowLispServerDetailInternalResult,
        "ShowLispServerDetailInternalResultWithNulls",
    ]
):
    """Parse LISP site and server detail reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispServerDetailInternalResult:
        """Read the reported LISP site and server detail."""
        result = ShowLispServerDetailInternalResult()
        for router, iid, rows in sections(output, aligned=False):
            lines = Lines.from_rows(rows)
            if not router:
                return {"sites": _sites(lines)}
            entry = result.setdefault("routers", {}).setdefault(router, {})
            if iid:
                missing = no_locator_table(lines)
                report: SiteReport = {"sites": _sites(lines)}
                if missing:
                    report["locator_table_configured"] = False
                add(
                    entry.setdefault("instances", {}), iid, report, f"instance-id {iid}"
                )
            elif "sites" in entry:
                raise ValueError(f"Duplicate router lisp {router}")
            else:
                entry["sites"] = _sites(lines)
        return result
