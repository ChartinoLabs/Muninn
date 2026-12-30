"""Parser for 'show sdwan policy from-vsmart' on IOS-XE."""

import re
from collections import deque
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, Any, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc, SequenceNumber
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._sdwan import PLACEHOLDERS, Color, TlocAddress, insert, read_row, read_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_policy_from_vsmart import (
        ShowSdwanPolicyFromVsmartResultWithNulls,
    )


PolicyName = Annotated[str, SchemaDoc("Policy name.")]
SlaName = Annotated[str, SchemaDoc("SLA class name.")]
TemplateName = Annotated[str, SchemaDoc("Cflowd template name.")]
PolicerName = Annotated[str, SchemaDoc("Policer name.")]
ListName = Annotated[str, SchemaDoc("Policy list name.")]
PreferenceIndex = Annotated[str, SchemaDoc("VIP TLOC preference index.")]
VpnId = Annotated[str, SchemaDoc("Collector VPN ID.")]
CollectorAddress = Annotated[str, SchemaDoc("Collector IP address.")]
CollectorPort = Annotated[str, SchemaDoc("Collector port.")]


class Fallback(TypedDict):
    """Fallback criteria and variance thresholds."""

    criteria: NotRequired[list[str]]
    loss_variance: NotRequired[int]
    latency_variance: NotRequired[int]
    jitter_variance: NotRequired[int]


class PolicySla(TypedDict):
    """SLA thresholds and fallback selection."""

    loss: NotRequired[int]
    latency: NotRequired[int]
    jitter: NotRequired[int]
    fallback_best_tunnel: NotRequired[Fallback]


class Match(TypedDict):
    """Conditions in a policy sequence."""

    source_ip: NotRequired[str]
    destination_ip: NotRequired[str]
    source_data_prefix_list: NotRequired[str]
    destination_data_prefix_list: NotRequired[str]
    app_list: NotRequired[str]
    dns_app_list: NotRequired[str]
    cloud_saas_app_list: NotRequired[str]
    tcp: NotRequired[str]
    plp: NotRequired[str]
    traffic_to: NotRequired[str]
    destination_region: NotRequired[str]
    packet_length: NotRequired[str]
    dns: NotRequired[str]
    source_port: NotRequired[int]
    destination_port: NotRequired[int]
    dscp: NotRequired[list[int]]
    protocol: NotRequired[list[int | str]]


class LocalTloc(TypedDict):
    """Local transport selection."""

    color: NotRequired[list[str]]
    encap: NotRequired[str]
    restrict: NotRequired[bool]


class TlocPreference(TypedDict):
    """Transport preference and optional label."""

    tloc_label: NotRequired[int]
    tloc_ip: NotRequired[str]
    tloc_color: NotRequired[str]
    tloc_encap: NotRequired[str]


class SetActions(TypedDict):
    """Attributes set by the policy."""

    local_tloc_list: NotRequired[LocalTloc]
    next_hop: NotRequired[str]
    policer: NotRequired[str]
    forwarding_class: NotRequired[str]
    tloc_list: NotRequired[str]
    service: NotRequired[str]
    service_tloc: NotRequired[str]
    service_tloc_color: NotRequired[str]
    service_tloc_encap: NotRequired[str]
    service_tloc_list: NotRequired[str]
    next_hop_loose: NotRequired[bool]
    dscp: NotRequired[int]
    vpn: NotRequired[int]
    service_vpn: NotRequired[int]
    vip_tloc_pref_list: NotRequired[dict[PreferenceIndex, TlocPreference]]


class Action(TypedDict):
    """Action and modifiers for a matching packet."""

    disposition: NotRequired[str]
    count: NotRequired[str]
    redirect_dns: NotRequired[str]
    cloud_saas: NotRequired[str]
    sla_class: NotRequired[str]
    backup_sla_preferred_color: NotRequired[str]
    log: NotRequired[bool]
    cflowd: NotRequired[bool]
    nat_fallback: NotRequired[bool]
    tcp_optimization: NotRequired[bool]
    sla_class_strict: NotRequired[bool]
    sla_class_fallback_to_best_path: NotRequired[bool]
    sla_class_preferred_color: NotRequired[list[str]]
    nat_pool: NotRequired[int]
    nat_use_vpn: NotRequired[int]
    loss_protection: NotRequired[str]
    set: NotRequired[SetActions]


class PolicySequence(TypedDict):
    """One match and action block."""

    match: NotRequired[Match]
    action: NotRequired[Action]


class VpnPolicy(TypedDict):
    """Policy decisions for one VPN list."""

    sequences: NotRequired[dict[SequenceNumber, PolicySequence]]
    default_action: NotRequired[str]
    default_action_sla_class: NotRequired[str]


class Policy(TypedDict):
    """Policy direction and rules grouped by VPN list."""

    direction: NotRequired[str]
    vpn_lists: NotRequired[dict[ListName, VpnPolicy]]


class Policer(TypedDict):
    """Traffic policing parameters."""

    rate: NotRequired[int]
    burst: NotRequired[int]
    exceed: NotRequired[str]


class RecordFields(TypedDict):
    """Explicitly enabled and disabled IPv4 record fields."""

    collect_tos: NotRequired[bool]
    collect_dscp_output: NotRequired[bool]


class Collector(TypedDict):
    """Collector transport and source interface."""

    transport: NotRequired[str]
    source_interface: NotRequired[str]


class CflowdTemplate(TypedDict):
    """Flow sampling settings and collectors by VPN, address, and port."""

    flow_active_timeout: NotRequired[int]
    flow_inactive_timeout: NotRequired[int]
    template_refresh: NotRequired[int]
    flow_sampling_interval: NotRequired[int]
    protocol: NotRequired[str]
    customized_ipv4_record_fields: NotRequired[RecordFields]
    collectors: NotRequired[
        dict[VpnId, dict[CollectorAddress, dict[CollectorPort, Collector]]]
    ]


class ApplicationList(TypedDict):
    """Named applications and application families."""

    app: NotRequired[list[str]]
    app_family: NotRequired[list[str]]


class Preference(TypedDict):
    """Transport color and optional path preference."""

    color_preference: NotRequired[str]
    path_preference: NotRequired[str]


class PreferredColorGroup(TypedDict):
    """Color preferences by priority."""

    primary_preference: NotRequired[Preference]
    secondary_preference: NotRequired[Preference]
    tertiary_preference: NotRequired[Preference]


class PolicyLists(TypedDict):
    """Named lists referenced by policy rules."""

    vpn_lists: NotRequired[dict[ListName, list[int]]]
    data_prefix_lists: NotRequired[dict[ListName, list[str]]]
    app_lists: NotRequired[dict[ListName, ApplicationList]]
    tloc_lists: NotRequired[dict[ListName, dict[TlocAddress, dict[Color, list[str]]]]]
    preferred_color_groups: NotRequired[dict[ListName, PreferredColorGroup]]


class ShowSdwanPolicyFromVsmartResult(TypedDict):
    """Policy definitions received from vSmart."""

    sla_classes: NotRequired[dict[SlaName, PolicySla]]
    data_policies: NotRequired[dict[PolicyName, Policy]]
    app_route_policies: NotRequired[dict[PolicyName, Policy]]
    policers: NotRequired[dict[PolicerName, Policer]]
    cflowd_templates: NotRequired[dict[TemplateName, CflowdTemplate]]
    lists: NotRequired[PolicyLists]


# Each indentation level has its own permitted labels. A section name means
# that the label starts a nested block with its own rules.
_FIELDS = {
    "Fallback": {
        "criteria": "words",
        "loss-variance": "int",
        "latency-variance": "int",
        "jitter-variance": "int",
    },
    "PolicySla": {
        "loss": "int",
        "latency": "int",
        "jitter": "int",
        "fallback-best-tunnel": "Fallback",
    },
    "Match": {
        "source-ip": "str",
        "destination-ip": "str",
        "source-data-prefix-list": "str",
        "destination-data-prefix-list": "str",
        "app-list": "str",
        "dns-app-list": "str",
        "cloud-saas-app-list": "str",
        "tcp": "str",
        "plp": "str",
        "traffic-to": "str",
        "destination-region": "str",
        "packet-length": "str",
        "dns": "str",
        "source-port": "int",
        "destination-port": "int",
        "dscp": "numbers",
        "protocol": "protocols",
    },
    "LocalTloc": {
        "color": "words",
        "encap": "str",
        "restrict": "flag",
    },
    "TlocPreference": {
        "tloc-label": "int",
        "tloc-ip": "str",
        "tloc-color": "str",
        "tloc-encap": "str",
    },
    "SetActions": {
        "local-tloc-list": "LocalTloc",
        "next-hop": "str",
        "policer": "str",
        "forwarding-class": "str",
        "tloc-list": "str",
        "service": "str",
        "service tloc": "str",
        "service tloc color": "str",
        "service tloc encap": "str",
        "service tloc-list": "str",
        "next-hop-loose": "flag",
        "dscp": "int",
        "vpn": "int",
        "service vpn": "int",
    },
    "Action": {
        "count": "str",
        "redirect-dns": "str",
        "cloud-saas": "str",
        "sla-class": "str",
        "backup-sla-preferred-color": "str",
        "log": "flag",
        "cflowd": "flag",
        "nat fallback": "flag",
        "tcp-optimization": "flag",
        "sla-class strict": "flag",
        "sla-class fallback-to-best-path": "flag",
        "sla-class preferred-color": "words",
        "nat pool": "int",
        "nat use-vpn": "int",
        "loss-protection": "text",
        "set": "SetActions",
    },
    "PolicySequence": {
        "match": "Match",
        "action": "Action",
    },
    "VpnPolicy": {
        "default-action": "str",
        "default-action sla-class": "str",
    },
    "Policy": {
        "direction": "str",
    },
    "Policer": {
        "rate": "int",
        "burst": "int",
        "exceed": "str",
    },
    "RecordFields": {
        "collect-tos": "flag",
        "collect-dscp-output": "flag",
    },
    "Collector": {
        "source-interface": "interface",
    },
    "CflowdTemplate": {
        "flow-active-timeout": "int",
        "flow-inactive-timeout": "int",
        "template-refresh": "int",
        "flow-sampling-interval": "int",
        "protocol": "str",
        "customized-ipv4-record-fields": "RecordFields",
    },
    "ApplicationList": {
        "app": "strings",
        "app-family": "strings",
    },
    "Preference": {
        "color-preference": "str",
        "path-preference": "str",
    },
    "PreferredColorGroup": {
        "primary-preference": "Preference",
        "secondary-preference": "Preference",
        "tertiary-preference": "Preference",
    },
}
_DEFINITIONS = {
    "sla-class": ("sla_classes", "PolicySla"),
    "data-policy": ("data_policies", "Policy"),
    "app-route-policy": ("app_route_policies", "Policy"),
    "policer": ("policers", "Policer"),
    "cflowd-template": ("cflowd_templates", "CflowdTemplate"),
}
_LISTS = {
    "vpn-list": ("vpn_lists", "vpn"),
    "app-list": ("app_lists", "ApplicationList"),
    "data-prefix-list": ("data_prefix_lists", "ip-prefix"),
    "tloc-list": ("tloc_lists", "tloc"),
    "preferred-color-group": ("preferred_color_groups", "PreferredColorGroup"),
}
_NAMED_BLOCKS = {
    ("Policy", "vpn-list"): ("vpn_lists", "VpnPolicy"),
    ("VpnPolicy", "sequence"): ("sequences", "PolicySequence"),
    ("SetActions", "vip-tloc-pref-list"): ("vip_tloc_pref_list", "TlocPreference"),
}


def _blocks(lines: list[str]) -> Iterator[tuple[str, list[str]]]:
    """Split at peer headers and remove one space of child indentation."""
    rows = deque(lines)
    while rows:
        line = rows.popleft()
        if line.startswith(" "):
            raise ValueError(f"Unexpected policy indentation: {line}")
        body: list[str] = []
        while rows and rows[0].startswith(" "):
            body.append(rows.popleft()[1:])
        yield " ".join(line.split()), body


def _scalar(kind: str, value: str, line: str) -> object:
    if kind == "flag" and not value:
        return not line.startswith("no ")
    if kind == "text" and value:
        return value
    if kind == "words" and value:
        return value.split()
    if kind == "numbers" and re.fullmatch(r"\d+(?: \d+)*", value):
        return [int(part) for part in value.split()]
    if kind == "protocols" and value:
        return [int(p) if p.isdecimal() else p for p in value.split()]
    if kind == "int" and value.isdecimal():
        return int(value)
    if kind == "interface" and re.fullmatch(r"\S+", value):
        return canonical_interface_name(value, os=OS.CISCO_IOSXE)
    if kind in {"str", "strings"} and re.fullmatch(r"\S+", value):
        return value
    raise ValueError(f"Invalid policy value: {line}")


def _collector(fields: dict[str, Any], line: str, body: list[str]) -> None:
    match = re.fullmatch(
        rf"collector vpn (\d+) address ({IPV4_ADDRESS}) port (\d+) transport (\S+)",
        line,
    )
    if not match:
        raise ValueError(f"Invalid collector: {line}")
    vpn, address, port, transport = match.groups()
    addresses = fields.setdefault("collectors", {}).setdefault(vpn, {})
    entry = _section("Collector", body)
    if transport.lower() not in PLACEHOLDERS:
        entry["transport"] = transport
    insert(addresses.setdefault(address, {}), port, entry, line)


def _named(fields: dict[str, Any], section: str, line: str, body: list[str]) -> bool:
    label, _, name = line.partition(" ")
    if section == "CflowdTemplate" and label == "collector":
        _collector(fields, line, body)
        return True
    if not (block := _NAMED_BLOCKS.get((section, label))):
        return False
    if not re.fullmatch(r"\S+" if label == "vpn-list" else r"\d+", name):
        raise ValueError(f"Invalid policy identifier: {line}")
    key, child = block
    insert(fields.setdefault(key, {}), name, _section(child, body), line)
    return True


def _field(section: str, line: str) -> tuple[str, str, str]:
    # Match longer labels such as "service tloc color" before "service".
    text = line.removeprefix("no ")
    for label in sorted(_FIELDS[section], key=len, reverse=True):
        if text == label or text.startswith(label + " "):
            kind = _FIELDS[section][label]
            if line.startswith("no ") and kind != "flag":
                break
            key = label.replace(" ", "_").replace("-", "_")
            return key, kind, text[len(label) :].strip()
    raise ValueError(f"Unexpected {section} policy row: {line}")


def _nested(kind: str, value: str, line: str, body: list[str]) -> dict[str, Any]:
    if value and (kind != "Action" or " " in value):
        raise ValueError(f"Invalid policy section: {line}")
    entry = _section(kind, body)
    if value and value.lower() not in PLACEHOLDERS:
        entry["disposition"] = value
    return entry


def _section(section: str, lines: list[str]) -> dict[str, Any]:
    fields: dict[str, Any] = {}
    for line, body in _blocks(lines):
        if _named(fields, section, line, body):
            continue
        key, kind, value = _field(section, line)
        if kind in _FIELDS:
            insert(fields, key, _nested(kind, value, line, body), line)
        elif body:
            raise ValueError(f"Unexpected policy row under {line}: {body[0]}")
        elif value.lower() in PLACEHOLDERS:
            continue
        elif kind == "strings":
            fields.setdefault(key, []).append(_scalar(kind, value, line))
        else:
            insert(fields, key, _scalar(kind, value, line), line)
    return fields


def _list_entries(kind: str, body: list[str]) -> object:
    if kind in _FIELDS:
        return _section(kind, body)
    rows = deque(body)
    if kind == "tloc":
        tlocs: dict[str, dict[str, list[str]]] = {}
        while rows:
            row = read_row(rows, rf"tloc ({IPV4_ADDRESS}) color (\S+) encap (\S+)")
            encap = tlocs.setdefault(row[1], {}).setdefault(row[2], [])
            if row[3] in encap:
                raise ValueError(f"Duplicate TLOC: {row[0]}")
            encap.append(row[3])
        return tlocs
    values = [read_row(rows, rf"{kind} (.+)") for _ in body]
    return [
        _scalar("int" if kind == "vpn" else "str", row[1], row[0])
        for row in values
        if row[1].lower() not in PLACEHOLDERS
    ]


@register(OS.CISCO_IOSXE, "show sdwan policy from-vsmart")
class ShowSdwanPolicyFromVsmartParser(
    BaseParser[
        ShowSdwanPolicyFromVsmartResult, "ShowSdwanPolicyFromVsmartResultWithNulls"
    ]
):
    """Read policy from-vsmart output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SDWAN})

    @classmethod
    def parse(cls, output: str) -> ShowSdwanPolicyFromVsmartResult:
        """Parse policy from-vsmart records."""
        lines = list(read_rows(output, "sdwan policy from-vsmart", indent=True))
        result: dict[str, Any] = {}
        for line, body in _blocks(lines):
            match = re.fullmatch(r"from-vsmart (lists )?(\S+) (\S+)", line)
            if not match or not body:
                raise ValueError(f"Invalid policy definition: {line}")
            is_list, label, name = match.groups()
            definitions = _LISTS if is_list else _DEFINITIONS
            if label not in definitions:
                raise ValueError(f"Unknown policy definition: {line}")
            key, kind = definitions[label]
            target = result.setdefault("lists", {}) if is_list else result
            entry = _list_entries(kind, body) if is_list else _section(kind, body)
            insert(target.setdefault(key, {}), name, entry, line)
        if not result:
            raise ValueError("No policy definitions found")
        return cast(ShowSdwanPolicyFromVsmartResult, result)
