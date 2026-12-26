"""Parse IOS-XE LISP site registration details."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER, PLACEHOLDER
from muninn.parsers.iosxe._fields import add, blocks
from muninn.parsers.iosxe._lisp_eid import (
    ENDPOINT,
    IDENTIFIERS,
    INSTANCE,
    INSTANCE_DOC,
    IP_PREFIX,
    IPV6_EID,
    PRIORITY_WEIGHT,
    SCOPED,
    SCOPED_DOC,
    TABLE,
    TABLE_DOC,
    Endpoint,
    InstanceId,
    Locator,
    RouterId,
    Site,
    aligned,
    expect,
    fields,
    present,
    sections,
    split_at,
)
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import Prefix
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv6_server_detail import (
        ShowLispIpv6ServerDetailResultWithNulls,
    )


class LocatorEntry(TypedDict, total=False):
    """An ETR locator or a merged locator with its registering ETR."""

    local: str
    state: str
    priority: int
    weight: int
    scope: str
    registering_etr: str
    rdp: str


class Etr(TypedDict, total=False):
    """ETR registration and its routing locators."""

    last_registered: str
    flags: list[str]
    ttl: str
    merge: bool
    hash_function: str
    nonce: str
    state: str
    security_capability: bool
    xtr_id: str
    site_id: str
    domain_id: str
    multihoming_id: str
    sourced_by: str
    locators: dict[Locator, LocatorEntry]


class RegistrationErrors(TypedDict, total=False):
    """Registration error counters."""

    authentication_failures: int
    allowed_locators_mismatch: int


class Registration(TypedDict, total=False):
    """Configured or dynamically registered EID prefix."""

    first_registered: str
    last_registered: str
    routing_table_tag: int
    origin: str
    merge_active: str
    proxy_reply: str
    skip_publication: str
    force_withdraw: str
    ttl: str
    state: str
    extranet_iid: str
    registration_errors: RegistrationErrors
    etrs: dict[Endpoint, Etr]
    merged_locators: dict[Locator, LocatorEntry]


class SiteDetail(TypedDict):
    """Site settings and EIDs under the requested or allowed prefix heading."""

    allowed_configured_locators: NotRequired[str]
    prefix_type: str
    prefixes: dict[Prefix, Registration]


class ShowLispIpv6ServerDetailResult(TypedDict, total=False):
    """Site details within each printed LISP instance."""

    instances: dict[InstanceId, dict[Site, SiteDetail]]
    routers: dict[RouterId, dict[InstanceId, dict[Site, SiteDetail]]]


_REGISTRATION = (
    r"First registered: (?P<first_registered>\S+)",
    r"Last registered: (?P<last_registered>\S+)",
    rf"Routing table tag: (?P<routing_table_tag>{NUMBER})",
    r"Origin: (?P<origin>.+)",
    r"Merge active: (?P<merge_active>\S+)",
    r"Proxy reply: (?P<proxy_reply>\S+)",
    r"Skip Publication: (?P<skip_publication>\S+)",
    r"Force Withdraw: (?P<force_withdraw>\S+)",
    r"TTL: (?P<ttl>\S+)",
    r"State: (?P<state>.+)",
    r"Extranet IID: (?P<extranet_iid>\S+)",
)
_ERRORS = (
    rf"Authentication failures: (?P<authentication_failures>{NUMBER})",
    rf"Allowed locators mismatch: (?P<allowed_locators_mismatch>{NUMBER})",
)
_ETR = rf"\s*ETR\s+({ENDPOINT}),\s+last\s+registered\s+([^,\s]+)(?:,\s+(.+))?"
_ETR_FIELDS = (
    r"TTL (?P<ttl>[^,]+), (?P<merge>(?:no )?merge), "
    r"hash-function (?P<hash_function>\S+?)"
    r"(?:, nonce (?P<nonce>\S+))?",
    r"nonce (?P<nonce>\S+)",
    r"state (?P<state>[^,]+), (?P<security_capability>(?:no )?security-capability)",
    r"sourced by (?P<sourced_by>.+)",
    *IDENTIFIERS,
)


def _locators(rows: list[str], *, merged: bool) -> dict[str, LocatorEntry]:
    heading = "Locator Local State Pri/Wgt Scope"
    pattern = (
        rf"{IPV4_ADDRESS} (?P<local>\S+) (?P<state>\S+) "
        rf"{PRIORITY_WEIGHT} (?P<scope>{PLACEHOLDER}|\S+ \S+)"
    )
    if merged:
        heading += " Registering ETR"
        pattern += rf" (?P<registering_etr>{ENDPOINT}|{PLACEHOLDER})"
    header = rows[0] if rows else ""
    if expect(rows, heading + "( RDP)?")[1]:
        pattern += r" (?P<rdp>\S+)"
    locators: dict[str, LocatorEntry] = {}
    for row in aligned(rows, header, pattern):
        address = row.split()[0]
        values = fields([row], (pattern,), counters=("priority", "weight"))
        add(locators, address, cast(LocatorEntry, values), row)
    if not locators:
        raise ValueError("Missing locator rows")
    return locators


def _etr(header: re.Match[str], rows: list[str]) -> Etr:
    details, locators = split_at(rows, "Locator ")
    values = fields(details, _ETR_FIELDS)
    for flag in ("merge", "security_capability"):
        if flag in values:
            values[flag] = not str(values[flag]).startswith("no ")
    entry = cast(Etr, values)
    if present(header[2]):
        entry["last_registered"] = header[2]
    if header[3] and present(header[3]):
        entry["flags"] = re.split(r",\s*", header[3])
    if locators:
        entry["locators"] = _locators(locators, merged=False)
    return entry


def _registration(rows: list[str]) -> Registration:
    body, merged = split_at(rows, "Merged locators")
    settings, etrs = split_at(body, "ETR ")
    details, errors = split_at(settings, "Registration errors:")
    entry = cast(
        Registration, fields(details, _REGISTRATION, counters=("routing_table_tag",))
    )
    if errors:
        expect(errors, "Registration errors:")
        entry["registration_errors"] = cast(
            RegistrationErrors,
            fields(
                errors,
                _ERRORS,
                counters=("authentication_failures", "allowed_locators_mismatch"),
            ),
        )
    for header, data in blocks(etrs, _ETR):
        add(entry.setdefault("etrs", {}), header[1], _etr(header, data), header[0])
    if merged:
        expect(merged, "Merged locators")
        entry["merged_locators"] = _locators(merged, merged=True)
    if not entry:
        raise ValueError("Missing EID registration details")
    return entry


def _sites(rows: list[str]) -> dict[str, dict[str, SiteDetail]]:
    expect(rows, "LISP Site Registration Information")
    instances: dict[str, dict[str, SiteDetail]] = {}
    for site, body in blocks(rows, r"\s*Site\s+name:\s+(.+)"):
        allowed = ""
        if body and " ".join(body[0].split()).startswith(
            "Allowed configured locators:"
        ):
            allowed = expect(body, r"Allowed configured locators: (.+)")[1]
        kind = expect(body, r"(Allowed|Requested) EID-prefix(?:es)?:")[1]
        by_instance: dict[str, SiteDetail] = {}
        for header, data in blocks(
            body, rf"\s*EID-prefix:\s+({IP_PREFIX})\s+instance-id\s+(\d+)"
        ):
            prefix, iid = header.groups()
            if iid not in by_instance:
                detail = SiteDetail(prefix_type=kind, prefixes={})
                if present(allowed):
                    detail["allowed_configured_locators"] = allowed
                add(instances.setdefault(iid, {}), site[1], detail, site[0])
                by_instance[iid] = detail
            add(by_instance[iid]["prefixes"], prefix, _registration(data), header[0])
        if not by_instance:
            raise ValueError(f"Missing prefixes for {site[0]}")
    if not instances:
        raise ValueError("Missing LISP sites")
    return instances


@register(
    OS.CISCO_IOSXE,
    TABLE + rf" ipv6 server extranet-policy (?P<prefix>{IPV6_EID})",
    doc_template=TABLE_DOC + " ipv6 server extranet-policy <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    SCOPED + rf" ipv6 server extranet-policy (?P<prefix>{IPV6_EID})",
    doc_template=SCOPED_DOC + " ipv6 server extranet-policy <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    INSTANCE + rf" ipv6 server (?P<eid>{IPV6_EID})",
    doc_template=INSTANCE_DOC + " ipv6 server <eid>",
)
@register(
    OS.CISCO_IOSXE,
    INSTANCE + r" ipv6 server etr-address (?P<etr_address>[^\s|]+)",
    doc_template=INSTANCE_DOC + " ipv6 server etr-address <etr-address>",
)
@register(
    OS.CISCO_IOSXE,
    INSTANCE + r" ipv6 server name (?P<site_name>[^\s|]+)",
    doc_template=INSTANCE_DOC + " ipv6 server name <site-name>",
)
@register(
    OS.CISCO_IOSXE,
    INSTANCE + r" ipv6 server detail",
    doc_template=INSTANCE_DOC + " ipv6 server detail",
)
class ShowLispIpv6ServerDetailParser(
    BaseParser[
        ShowLispIpv6ServerDetailResult, "ShowLispIpv6ServerDetailResultWithNulls"
    ]
):
    """Parse LISP site registration details."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv6ServerDetailResult:
        """Read site, EID, ETR, and locator blocks independently of indentation."""
        routers: dict[str, dict[str, dict[str, SiteDetail]]] = {}
        for router, iid, rows in sections(output):
            sites = _sites(rows)
            if iid and set(sites) != {iid}:
                raise ValueError(f"Conflicting site instance: {iid}")
            if router is None:
                return {"instances": sites}
            for instance, entries in sites.items():
                add(
                    routers.setdefault(router, {}),
                    instance,
                    entries,
                    f"router lisp {router} instance-id {instance}",
                )
        return {"routers": routers}
