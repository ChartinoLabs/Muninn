"""Parse IOS-XE LISP Ethernet site registrations."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add, blocks, named_blocks, read_fields
from muninn.parsers.iosxe._lisp_instance import (
    IP,
    PAIR,
    PEER,
    ROUTER,
    EidPrefix,
    Endpoint,
    InstanceId,
    Locator,
    SiteName,
    counts,
    lines,
    reported,
    table_rows,
    values,
)
from muninn.parsers.iosxe._lisp_resolution import (
    RegistrationErrors,
    registration_fields,
)
from muninn.patterns import MAC_ADDRESS
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ethernet_server_detail import (
        LispEthernetServerDetailResultWithNulls,
    )


class SiteLocator(TypedDict):
    """Locator preference and scope advertised by an ETR."""

    local: NotRequired[str]
    state: NotRequired[str]
    priority: NotRequired[int]
    weight: NotRequired[int]
    scope: NotRequired[str]
    rdp: NotRequired[str]


class SiteEtr(TypedDict):
    """Registration attributes, IDs, and locator table for an ETR."""

    last_registered: NotRequired[str]
    proxy_reply: NotRequired[bool]
    map_notify: NotRequired[bool]
    ttl: NotRequired[str]
    merge: NotRequired[bool]
    hash_function: NotRequired[str]
    nonce: NotRequired[str]
    state: NotRequired[str]
    security_capability: NotRequired[bool]
    xtr_id: NotRequired[str]
    site_id: NotRequired[str]
    l2_multihoming_site_id: NotRequired[str]
    domain_id: NotRequired[str]
    multihoming_id: NotRequired[str]
    sourced_by: NotRequired[str]
    locators: NotRequired[dict[Locator, SiteLocator]]


class SitePrefix(TypedDict):
    """Registration details for an Ethernet EID."""

    first_registered: NotRequired[str]
    last_registered: NotRequired[str]
    routing_table_tag: NotRequired[int]
    origin: NotRequired[str]
    merge_active: NotRequired[str]
    proxy_reply: NotRequired[str]
    skip_publication: NotRequired[str]
    force_withdraw: NotRequired[str]
    ttl: NotRequired[str]
    state: NotRequired[str]
    extranet_iid: NotRequired[str]
    registration_errors: NotRequired[RegistrationErrors]
    etrs: NotRequired[dict[Endpoint, SiteEtr]]


class Site(TypedDict):
    """Site configuration and requested or allowed prefixes by instance."""

    description: NotRequired[str]
    allowed_configured_locators: NotRequired[str]
    prefix_heading: str
    instances: dict[InstanceId, dict[EidPrefix, SitePrefix]]


class LispEthernetServerDetailResult(TypedDict):
    """Ethernet map-server registrations by site."""

    sites: dict[SiteName, Site]


_SITE = {
    "Description": "description",
    "Allowed configured locators": "allowed_configured_locators",
}
_PREFIX = rf"EID-prefix:\s+({MAC_ADDRESS}/\d+|any-mac) instance-id (\d+)"
_FIELDS = {
    "First registered": "first_registered",
    "Last registered": "last_registered",
    "Routing table tag": "routing_table_tag",
    "Origin": "origin",
    "Merge active": "merge_active",
    "Proxy reply": "proxy_reply",
    "Skip Publication": "skip_publication",
    "Force Withdraw": "force_withdraw",
    "TTL": "ttl",
    "State": "state",
    "Extranet IID": "extranet_iid",
}
_ETR_FIELDS = {
    "last registered": "last_registered",
    "TTL": "ttl",
    "hash-function": "hash_function",
    "state": "state",
    "nonce": "nonce",
    "xTR-ID": "xtr_id",
    "site-ID": "site_id",
    "L2 Multihoming Site ID": "l2_multihoming_site_id",
    "Domain-ID": "domain_id",
    "Multihoming-ID": "multihoming_id",
    "sourced by": "sourced_by",
}
_FLAGS = {
    "proxy-reply": "proxy_reply",
    "map-notify": "map_notify",
    "merge": "merge",
    "security-capability": "security_capability",
}
_COLUMNS = "Locator Local State Pri/Wgt Scope"
_LOCATOR = rf"({IP})\s+({CELL})\s+({CELL})\s+{PAIR}\s+({CELL}(?:\s+{CELL})?)"


def _locators(rows: list[str]) -> dict[str, SiteLocator]:
    columns = " ".join(rows[0].split())
    if columns not in {_COLUMNS, _COLUMNS + " RDP"}:
        raise ValueError(f"Invalid locator header: {rows[0]}")
    pattern = re.compile(
        _LOCATOR + (r"\s+(?:\[(\S+)\]|-)" if columns.endswith(" RDP") else "")
    )
    result: dict[str, SiteLocator] = {}
    for row in table_rows(rows, pattern):
        if not (m := pattern.fullmatch(row)):
            raise ValueError(f"Invalid site locator: {row}")
        fields = values(
            local=m[2], state=m[3], scope=m[6], rdp=m[7] if m.lastindex == 7 else None
        )
        entry = cast(SiteLocator, fields | counts(row, priority=m[4], weight=m[5]))
        add(result, m[1], entry, row)
    return result


def _etr_item(fields: dict[str, object], item: str, row: str) -> None:
    if flag := _FLAGS.get(item.removeprefix("no ")):
        add(fields, flag, not item.startswith("no "), row)
        return
    for label, key in _ETR_FIELDS.items():
        if item.startswith(label + " "):
            value = item[len(label) :].strip()
            if reported(value):
                add(fields, key, value, row)
            return
    raise ValueError(f"Invalid ETR attribute: {row}")


def _etr(rows: list[str]) -> SiteEtr:
    fields: dict[str, object] = {}
    for i, row in enumerate(rows):
        if row.startswith("Locator "):
            fields["locators"] = _locators(rows[i:])
            break
        for item in row.split(","):
            _etr_item(fields, item.strip(), row)
    return cast(SiteEtr, fields)


def _prefix(rows: list[str]) -> SitePrefix:
    start = next((i for i, row in enumerate(rows) if row.startswith("ETR ")), len(rows))
    fields = registration_fields(rows[:start], _FIELDS, {"routing_table_tag"})
    if str(fields.get("extranet_iid")).lower() == "unspecified":
        del fields["extranet_iid"]
    prefix = cast(SitePrefix, fields)
    for m, body in blocks(rows[start:], rf"ETR ({PEER})(?:,\s+(.+))?"):
        if m[2]:
            body.insert(0, m[2])
        add(prefix.setdefault("etrs", {}), m[1], _etr(body), m[0])
    return prefix


def _site(rows: list[str]) -> Site:
    start = next(
        (
            i
            for i, row in enumerate(rows)
            if row in {"Allowed EID-prefixes:", "Requested EID-prefix:"}
        ),
        None,
    )
    if start is None:
        raise ValueError(f"Expected EID-prefix heading: {rows}")
    site = cast(Site, read_fields(rows[:start], _SITE, set(), strict=True))
    site["prefix_heading"] = rows[start].removesuffix(":")
    site["instances"] = {}
    for m, body in blocks(rows[start + 1 :], _PREFIX):
        add(site["instances"].setdefault(m[2], {}), m[1], _prefix(body), m[0])
    if not site["instances"]:
        raise ValueError(f"Missing site prefixes after: {rows[start]}")
    return site


@register(
    OS.CISCO_IOSXE,
    rf"{ROUTER} ethernet server "
    r"(?:detail|name (?P<site_name>[^\s|]+)"
    rf"|(?P<eid>{MAC_ADDRESS}(?:/\d+)?|any-mac)"
    rf"|etr-address (?P<etr_address>{IP}))",
    doc_template=(
        "show lisp [<lisp-id>] instance-id <instance-id>"
        " ethernet server"
        " {detail | name <site-name> | <eid> | etr-address <etr-address>}"
    ),
)
class ShowLispEthernetServerDetailParser(
    BaseParser[
        LispEthernetServerDetailResult, "LispEthernetServerDetailResultWithNulls"
    ]
):
    """Parse LISP Ethernet site registrations."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> LispEthernetServerDetailResult:
        """Read Ethernet site registrations."""
        rows = lines(output)
        if not rows or rows[0] != "LISP Site Registration Information":
            raise ValueError(f"Missing LISP site heading: {rows[:1]}")
        sites = named_blocks(rows[1:], re.compile(r"Site name:\s+(.+)"))
        return {"sites": {name: _site(body) for name, body in sites.items()}}
