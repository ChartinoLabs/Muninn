"""Parse IOS-XE LISP IPv4 server detail output."""

from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    TypedDict,
    cast,
)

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
    TABLE,
    Endpoint,
    Identifiers,
    Instance,
    Locator,
    Router,
    attributes,
    expect,
    present,
    reports,
    split_at,
)
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import Prefix, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_lisp_ipv4_server_detail import (
        ShowLispIpv4ServerDetailResultWithNulls,
    )

SiteName = Annotated[str, SchemaDoc("LISP site name.")]


class ServerLocator(TypedDict, total=False):
    """Local status, priority, weight, scope and routing domain path."""

    local: str
    state: str
    priority: int
    weight: int
    scope: str
    rdp: str


class Etr(Identifiers, total=False):
    """Registration attributes and locators of an egress tunnel router."""

    last_registered: str
    proxy_reply: bool
    map_notify: bool
    ttl: str
    merge: bool
    hash_function: str
    nonce: str
    state: str
    security_capability: bool
    reliable_transport: bool
    locators: dict[Locator, ServerLocator]


class RegistrationErrors(TypedDict, total=False):
    """Registration error counters."""

    authentication_failures: int
    allowed_locators_mismatch: int


class Registration(TypedDict, total=False):
    """Site registration attributes and contributing ETRs."""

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
    publish_mode: str
    publish_instance_id: str
    registration_errors: RegistrationErrors
    etrs: dict[Endpoint, Etr]
    merged_locators: dict[Locator, dict[Endpoint, ServerLocator]]


class Site(TypedDict):
    """Configured locators and requested EID prefixes."""

    allowed_configured_locators: NotRequired[str]
    prefixes: dict[Prefix, Registration]


class ShowLispIpv4ServerDetailResult(TypedDict, total=False):
    """Registration details by process when printed, instance and site."""

    routers: dict[Router, dict[Instance, dict[SiteName, Site]]]
    instances: dict[Instance, dict[SiteName, Site]]


_ETR = (
    r"last registered (?P<last_registered>\S+), "
    r"(?P<proxy_reply>(?:no )?proxy-reply), (?P<map_notify>map-notify)",
    r"TTL (?P<ttl>\S+), (?P<merge>(?:no )?merge), hash-function "
    r"(?P<hash_function>[^, ]+)(?:, nonce (?P<nonce>\S+))?",
    r"state (?P<state>[^,]+), (?P<security_capability>no security-capability)",
    r"nonce (?P<nonce>\S+)",
    r"(?P<reliable_transport>sourced by reliable transport)",
    *IDENTIFIERS,
)

_FIELDS = (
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
    PUBLISH_MODE,
)


def _locator(line: str, *, merged: bool, rdp: bool) -> tuple[str, ServerLocator, str]:
    pattern = (
        rf"({ADDRESS}) (?P<local>\S+) (?P<state>\S+) {PRIORITY_WEIGHT} "
        r"(?P<scope>[^\s\[]+(?: [^\s\[]+)?)"
    )
    if merged:
        pattern += rf" (?P<etr>{ENDPOINT})"
    if rdp:
        pattern += r"(?: \[(?P<rdp>[^\]]+)\])?"
    row = expect(pattern, line)
    values = attributes([line], (pattern,), {"priority", "weight"})
    etr = str(values.pop("etr", ""))
    scope = " ".join(v for v in row["scope"].split() if present(v))
    values.pop("scope", None)
    if scope:
        values["scope"] = scope
    return row[1], cast(ServerLocator, values), etr


def _etr(rows: list[str]) -> Etr:
    fields, locators = split_at(rows, "Locator ")
    values = attributes(fields, _ETR, set())
    for flag in (
        "proxy_reply",
        "merge",
        "map_notify",
        "security_capability",
        "reliable_transport",
    ):
        if flag in values:
            values[flag] = not str(values[flag]).startswith("no ")
    entry = cast(Etr, values)
    if locators:
        expect("Locator Local State Pri/Wgt Scope(?: RDP)?", locators[0])
        if len(locators) == 1:
            raise ValueError(f"Missing locator: {locators[0]}")
        for line in locators[1:]:
            key, locator, _ = _locator(
                line, merged=False, rdp=locators[0].endswith(" RDP")
            )
            add(entry.setdefault("locators", {}), key, locator, line)
    return entry


def _registration(rows: list[str]) -> Registration:
    body, merged = split_at(rows, "Merged locators")
    fields, etrs = split_at(body, "ETR ")
    status, errors = split_at(fields, "Registration errors:")
    entry = cast(Registration, attributes(status, _FIELDS, {"routing_table_tag"}))
    if errors:
        expect("Registration errors:", errors[0])
        entry["registration_errors"] = cast(
            RegistrationErrors,
            read_fields(
                errors[1:],
                {
                    "Authentication failures": "authentication_failures",
                    "Allowed locators mismatch": "allowed_locators_mismatch",
                },
                {"authentication_failures", "allowed_locators_mismatch"},
                strict=True,
            ),
        )
    for header, details in blocks(etrs, rf"ETR ({ENDPOINT})(?:, (.+))?"):
        if header[2]:
            details.insert(0, header[2])
        add(entry.setdefault("etrs", {}), header[1], _etr(details), header[0])
    if merged:
        if len(merged) < 3 or merged[0] != "Merged locators":
            raise ValueError(f"Invalid merged locators: {merged}")
        expect("Locator Local State Pri/Wgt Scope Registering ETR ?RDP", merged[1])
        for line in merged[2:]:
            key, locator, etr = _locator(line, merged=True, rdp=True)
            add(
                entry.setdefault("merged_locators", {}).setdefault(key, {}),
                etr,
                locator,
                line,
            )
    return entry


def _sites(rows: list[str], instances: dict[str, dict[str, Site]]) -> None:
    expect("LISP Site Registration Information", rows[0])
    if len(rows) == 1:
        raise ValueError("Missing LISP site")
    for header, details in blocks(rows[1:], r"Site name: (.+)"):
        fields, prefixes = split_at(details, "EID-prefix: ")
        settings = read_fields(
            fields,
            {
                "Allowed configured locators": "allowed_configured_locators",
                "Requested EID-prefix": "requested",
            },
            set(),
            strict=True,
        )
        if "requested" in settings or not prefixes:
            raise ValueError(f"Invalid requested EID prefixes: {details}")
        seen: set[str] = set()
        for row, body in blocks(
            prefixes, rf"EID-prefix: ({IPV4_PREFIX}) instance-id (\d+)"
        ):
            sites = instances.setdefault(row[2], {})
            if row[2] not in seen:
                seen.add(row[2])
                site = Site(prefixes={})
                if value := settings.get("allowed_configured_locators"):
                    site["allowed_configured_locators"] = str(value)
                add(sites, header[1], site, header[0])
            site = sites[header[1]]
            add(site["prefixes"], row[1], _registration(body), row[0])


@register(
    OS.CISCO_IOSXE,
    rf"{TABLE} server extranet-policy (?P<prefix>{EID})",
    doc_template="show lisp eid-table [vrf] <eid-table> ipv4 server extranet-policy "
    "<prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{LOCATOR} server extranet-policy (?P<prefix>{EID})",
    doc_template="show lisp locator-table <locator-table> instance-id <instance-id> "
    "ipv4 server extranet-policy <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} server extranet-policy (?P<prefix>{EID})",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ipv4 server "
    "extranet-policy <prefix>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} server etr-address (?P<etr_address>[^\s|]+)",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ipv4 server "
    "etr-address <etr-address>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} server (?P<eid>{EID})",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ipv4 server <eid>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} server name (?P<site_name>[^\s|]+)",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ipv4 server name "
    "<site-name>",
)
@register(
    OS.CISCO_IOSXE,
    rf"{INSTANCE} server detail",
    doc_template="show lisp [<lisp-id>] instance-id <instance-id> ipv4 server detail",
)
class ShowLispIpv4ServerDetailParser(
    BaseParser[
        ShowLispIpv4ServerDetailResult, "ShowLispIpv4ServerDetailResultWithNulls"
    ]
):
    """Parse LISP IPv4 server detail reports."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowLispIpv4ServerDetailResult:
        """Read each reported server detail section."""
        result = ShowLispIpv4ServerDetailResult()
        for router, _, rows in reports(output):
            instances = (
                result.setdefault("routers", {}).setdefault(router, {})
                if router
                else result.setdefault("instances", {})
            )
            _sites(rows, instances)
        return result
