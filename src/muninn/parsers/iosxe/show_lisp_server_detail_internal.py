"""Parse IOS-XE LISP internal server detail output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._fields import add, read_fields
from ._lisp_tables import (
    PRIORITY_WEIGHT,
    Eid,
    InstanceId,
    Locator,
    RouterId,
    SiteName,
    locator_rows,
    no_locator_table,
    reports,
)
from ._security import IP_ADDRESS, Lines, has_value

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_server_detail_internal import (
        ShowLispServerDetailInternalResultWithNulls,
    )


Etr = Annotated[str, SchemaDoc("Registering ETR address.")]


class LocatorState(TypedDict):
    """Locator priority, weight and scope."""

    local: NotRequired[str]
    state: NotRequired[str]
    priority: NotRequired[int]
    weight: NotRequired[int]
    scope_family: NotRequired[str]
    scope: NotRequired[str]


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
    registrations: NotRequired[dict[Etr, Registration]]


class Site(TypedDict):
    """Allowed locators and prefixes grouped by instance."""

    allowed_configured_locators: str
    allowed_eid_prefixes: dict[InstanceId, dict[Eid, Mapping]]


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

    routers: dict[RouterId, Router]


def _locators(lines: Lines, header: str) -> dict[str, LocatorState]:
    locators: dict[str, LocatorState] = {}
    for row in locator_rows(
        lines,
        header,
        rf"({IP_ADDRESS})\s+(\S+)\s+(\S+)\s+"
        rf"{PRIORITY_WEIGHT}(?:\s+(\S+)(?:\s+(.+))?)?",
    ):
        item: LocatorState = {}
        if has_value(row[6]):
            item["scope_family"] = row[6]
        if has_value(row[2]):
            item["local"] = row[2]
        if has_value(row[3]):
            item["state"] = row[3]
        if row[4]:
            item["priority"] = int(row[4])
        if row[5]:
            item["weight"] = int(row[5])
        if has_value(row[7]):
            item["scope"] = row[7]
        add(locators, row[1], item, row[0])
    return locators


def _details(lines: Lines) -> Registration:
    entry: Registration = {}
    if row := lines.take(r"last registered (\S+?)(?:, (.+))?"):
        if has_value(row[1]):
            entry["last_registered"] = row[1]
        if has_value(row[2]):
            entry["flags"] = row[2].split(", ")
    if ttl := lines.take(r"TTL (\S+), (no )?merge, hash-function (\S+), nonce (\S+)"):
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
    if xtr := lines.value(r"xTR-ID (\S+)"):
        entry["xtr_id"] = xtr
    if site := lines.value(r"site-ID (.+)"):
        if site != "unspecified":
            entry["site_id"] = site
    if source := lines.value(r"sourced by (.+)"):
        entry["sourced_by"] = source
    if header := lines.take(r"Locator\s+Local\s+State\s+Pri/Wgt\s+Scope"):
        entry["locators"] = _locators(lines, header[0])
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
}


def _mapping(lines: Lines) -> Mapping:
    fields = []
    while lines.next_line.partition(":")[0] in _LABELS:
        fields.append(lines.rows.popleft())
    entry = cast(
        Mapping, read_fields(fields, _LABELS, {"routing_table_tag", "sgt"}, strict=True)
    )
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
        while etr := lines.take(rf"ETR ({IP_ADDRESS})(?:, (.+))?"):
            add(
                entry.setdefault("registrations", {}),
                etr[1],
                _registration(lines, etr),
                etr[0],
            )
    return entry


def _sites(lines: Lines) -> dict[str, Site]:
    lines.expect("LISP Site Registration Information")
    sites: dict[str, Site] = {}
    while lines.rows:
        name = lines.expect(r"Site name: (.+)")
        allowed = lines.expect(r"Allowed configured locators: (.+)")[1]
        lines.expect("Allowed EID-prefixes:")
        site: Site = {
            "allowed_configured_locators": allowed,
            "allowed_eid_prefixes": {},
        }
        while row := lines.take(r"EID-prefix: (\S+) instance-id (\d+)"):
            prefixes = site["allowed_eid_prefixes"].setdefault(row[2], {})
            add(prefixes, row[1], _mapping(lines), row[0])
        add(sites, name[1], site, name[0])
    return sites


@register(
    OS.CISCO_IOSXE,
    r"show lisp all instance-id (?P<instance_id>\d+|\*) "
    r"(?P<service>[^\s|]+) server detail internal",
    doc_template="show lisp all instance-id <instance-id> <service> server detail "
    r"internal",
)
class ShowLispServerDetailInternalParser(
    BaseParser[
        ShowLispServerDetailInternalResult,
        "ShowLispServerDetailInternalResultWithNulls",
    ]
):
    """Parse LISP internal server detail reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispServerDetailInternalResult:
        """Read the reported LISP internal server detail."""
        result: ShowLispServerDetailInternalResult = {"routers": {}}
        for router, iid, lines in reports(output):
            entry = result["routers"].setdefault(router, {})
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
