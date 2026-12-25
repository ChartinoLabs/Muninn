"""Parse 'show nat64 map-t' and its domain filter on IOS-XE."""

import re
from ipaddress import ip_interface
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._nat64 import (
    IPV6_PREFIX,
    MISSING,
    NUMBER,
    insert,
    match_row,
    missing,
    numbers,
    table_lines,
)
from muninn.parsers.iosxe._routing import blocks
from muninn.patterns import IPV4_PREFIX
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_nat64_map_t import ShowNat64MapTResultWithNulls


DomainId = Annotated[str, SchemaDoc("MAP-T domain number.")]


class PortParameters(TypedDict):
    """Port sharing parameters and the corresponding bit counts."""

    share_ratio: NotRequired[int]
    contiguous_ports: NotRequired[int]
    start_port: NotRequired[int]
    share_ratio_bits: NotRequired[int]
    contiguous_ports_bits: NotRequired[int]
    port_offset_bits: NotRequired[int]


class DefaultMappingRule(TypedDict):
    """IPv6 prefix of the default mapping rule."""

    ipv6_prefix: NotRequired[str]


class BasicMappingRule(TypedDict):
    """Address prefixes and port parameters of the basic mapping rule."""

    ipv6_prefix: NotRequired[str]
    ipv4_prefix: NotRequired[str]
    port_parameters: NotRequired[PortParameters]


class MapDomain(TypedDict):
    """Mode and mapping rules for one domain."""

    mode: NotRequired[str]
    default_mapping_rule: NotRequired[DefaultMappingRule]
    basic_mapping_rule: NotRequired[BasicMappingRule]


class ShowNat64MapTResult(TypedDict):
    """MAP-T domains keyed by the printed domain number."""

    domains: dict[DomainId, MapDomain]


_DOMAIN = re.compile(r"MAP-T Domain\s+(\d+)")
_MODE = re.compile(rf"Mode\s+({MISSING}|\S+)")
_RULE = re.compile(r"Default-mapping-rule|Basic-mapping-rule")
_IPV6 = re.compile(rf"Ip-v6-prefix\s+({IPV6_PREFIX}|{MISSING})")
_IPV4 = re.compile(rf"Ip-v4-prefix\s+({IPV4_PREFIX}|{MISSING})")
_PORTS = (
    re.compile(
        rf"Share-ratio\s+(?P<share_ratio>{NUMBER})\s+"
        rf"Contiguous-ports\s+(?P<contiguous_ports>{NUMBER})\s+"
        rf"Start-port\s+(?P<start_port>{NUMBER})"
    ),
    re.compile(
        rf"Share-ratio-bits\s+(?P<share_ratio_bits>{NUMBER})\s+"
        rf"Contiguous-ports-bits\s+(?P<contiguous_ports_bits>{NUMBER})\s+"
        rf"Port-offset-bits\s+(?P<port_offset_bits>{NUMBER})"
    ),
)


def _port_parameters(rows: list[str]) -> PortParameters:
    if not rows:
        raise ValueError("Missing values under Port-parameters")
    values: dict[str, str] = {}
    for line in rows:
        for pattern in _PORTS:
            if match := pattern.fullmatch(line):
                for key, value in match.groupdict().items():
                    insert(values, key, value, line)
                break
        else:
            raise ValueError(f"Unexpected MAP-T port parameters: {line}")
    return PortParameters(**numbers(**values))


def _prefix(match: re.Match[str]) -> str:
    if not missing(match[1]):
        try:
            ip_interface(match[1])
        except ValueError as exc:
            raise ValueError(f"Invalid MAP-T prefix: {match[0]}") from exc
    return match[1]


def _basic_rule(rows: list[str]) -> BasicMappingRule:
    if not rows:
        raise ValueError("Missing details under Basic-mapping-rule")
    rule = BasicMappingRule()
    prefixes: dict[str, str] = {}
    for index, line in enumerate(rows):
        if line == "Port-parameters":
            rule["port_parameters"] = _port_parameters(rows[index + 1 :])
            break
        if match := _IPV6.fullmatch(line):
            insert(prefixes, "ipv6_prefix", _prefix(match), line)
        elif match := _IPV4.fullmatch(line):
            insert(prefixes, "ipv4_prefix", _prefix(match), line)
        else:
            raise ValueError(f"Invalid basic mapping prefix: {line}")
    if not missing(prefixes.get("ipv6_prefix")):
        rule["ipv6_prefix"] = prefixes["ipv6_prefix"]
    if not missing(prefixes.get("ipv4_prefix")):
        rule["ipv4_prefix"] = prefixes["ipv4_prefix"]
    return rule


def _domain(header: str, rows: list[str]) -> MapDomain:
    domain = MapDomain()
    if not rows:
        raise ValueError(f"Missing details for {header}")
    if match := _MODE.fullmatch(rows[0]):
        if not missing(match[1]):
            domain["mode"] = match[1]
        rows = rows[1:]
    if not rows:
        return domain
    for label, details in blocks(rows, _RULE):
        if label[0] == "Default-mapping-rule" and "default_mapping_rule" not in domain:
            if len(details) != 1:
                raise ValueError(f"Invalid default mapping rule: {details}")
            prefix = _prefix(match_row(_IPV6, details[0]))
            domain["default_mapping_rule"] = (
                {} if missing(prefix) else {"ipv6_prefix": prefix}
            )
        elif label[0] == "Basic-mapping-rule" and "basic_mapping_rule" not in domain:
            domain["basic_mapping_rule"] = _basic_rule(details)
        else:
            raise ValueError(f"Duplicate MAP-T rule: {label[0]}")
    return domain


@register(
    OS.CISCO_IOSXE,
    r"show nat64 map-t domain (?P<domain_id>\d+)",
    doc_template="show nat64 map-t domain <domain-id>",
)
@register(OS.CISCO_IOSXE, "show nat64 map-t")
class ShowNat64MapTParser(
    BaseParser[ShowNat64MapTResult, "ShowNat64MapTResultWithNulls"]
):
    """Parse the MAP-T report for all domains or one domain."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.NAT})

    @classmethod
    def parse(cls, output: str) -> ShowNat64MapTResult:
        """Read the mode and mapping rules under each domain heading."""
        domains: dict[str, MapDomain] = {}
        for header, rows in blocks(list(table_lines(output)), _DOMAIN):
            insert(domains, header[1], _domain(header[0], rows), header[0])
        return ShowNat64MapTResult(domains=domains)
