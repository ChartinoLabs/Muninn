"""Parse IOS-XR show segment-routing traffic-eng policy."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._mpls import IP_ADDRESS, IPV6_ADDRESS, binding_sid
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_segment_routing_traffic_eng_policy import (
        ShowSegmentRoutingTrafficEngPolicyResultWithNulls,
    )

Preference = Annotated[str, SchemaDoc("Candidate path preference.")]
Color = Annotated[str, SchemaDoc("Segment routing policy color.")]
Endpoint = Annotated[str, SchemaDoc("Policy endpoint IP address.")]


class Candidate(TypedDict, total=False):
    """Candidate path by preference."""

    origin: str
    flags: list[str]
    name: str
    requested_bsid: str
    symbolic_name: str
    plsp_id: int
    protection_type: str
    maximum_sid_depth: int
    path_type: str
    pce: str
    validity: str
    metric_type: str
    accumulated_metric: int
    segments: list[str]


class Policy(TypedDict, total=False):
    """SR-TE policy by color and endpoint."""

    name: str
    admin_state: str
    operational_state: str
    duration: str
    since: str
    candidates: dict[Preference, Candidate]
    binding_sid: int | str
    forward_class: str
    steering_labeled_services_disabled: str
    steering_bgp_disabled: str
    ipv6_caps_enable: str
    invalidation_drop_enabled: str
    max_install_standby_candidate_paths: int


Policies = dict[Color, dict[Endpoint, Policy]]


def _path(entry: Candidate, line: str) -> None:
    if m := re.fullmatch(rf"(\S+) \(pce ({IP_ADDRESS})\) \(([^)]+)\)", line):
        entry.update(path_type=m[1], pce=m[2], validity=m[3])
    elif m := re.fullmatch(
        r"Metric Type: ([^,]+),\s+Path Accumulated Metric: (\d+)", line
    ):
        entry.update(metric_type=m[1], accumulated_metric=int(m[2]))
    elif line.startswith("Metric Type: "):
        raise ValueError("Invalid path metric")
    elif re.match(rf"(?:\d+|{IPV6_ADDRESS})\s+\[", line):
        if not re.fullmatch(rf"(?:\d+|{IPV6_ADDRESS})\s+\[.+\]", line):
            raise ValueError("Invalid path segment")
        entry.setdefault("segments", []).append(line)


def _candidate(entry: Candidate, line: str) -> None:
    key, _, value = line.partition(": ")
    if value.lower() in {"-", "n/a", "none"}:
        return
    if key == "Requested BSID":
        entry["requested_bsid"] = value
    elif key == "Symbolic name":
        entry["symbolic_name"] = value
    elif key == "PLSP-ID":
        entry["plsp_id"] = int(value)
    elif key == "Protection Type":
        entry["protection_type"] = value
    elif key == "Maximum SID Depth":
        entry["maximum_sid_depth"] = int(value)
    else:
        _path(entry, line)


def _attribute(policy: Policy, line: str) -> None:
    key, _, value = line.partition(": ")
    if value.lower() in {"", "-", "n/a", "none"}:
        return
    if key == "Binding SID":
        policy["binding_sid"] = binding_sid(value)
    elif key == "Forward Class":
        policy["forward_class"] = value
    elif key == "Steering labeled-services disabled":
        policy["steering_labeled_services_disabled"] = value
    elif key == "Steering BGP disabled":
        policy["steering_bgp_disabled"] = value
    elif key == "IPv6 caps enable":
        policy["ipv6_caps_enable"] = value
    elif key == "Invalidation drop enabled":
        policy["invalidation_drop_enabled"] = value
    elif key == "Max Install Standby Candidate Paths":
        policy["max_install_standby_candidate_paths"] = int(value)


def _preference(policy: Policy, line: str) -> Candidate:
    m = re.fullmatch(r"Preference: (\d+) \(([^)]+)\)((?: \([^)]+\))*)", line)
    if not m or m[1] in policy.setdefault("candidates", {}):
        raise ValueError("Invalid or duplicate candidate preference")
    entry = Candidate(origin=m[2])
    if m[3]:
        entry["flags"] = re.findall(r"\(([^)]+)\)", m[3])
    policy["candidates"][m[1]] = entry
    return entry


def _status(policy: Policy, line: str) -> None:
    admin, _, rest = line.removeprefix("Admin: ").partition(" Operational: ")
    states, _, since = rest.rpartition(" (since ")
    operational, _, duration = states.rpartition(" for ")
    if not (
        admin.strip()
        and operational
        and duration
        and since.endswith(")")
        and len(since) > 1
    ):
        raise ValueError("Invalid policy status")
    policy.update(
        admin_state=admin.strip(),
        operational_state=operational,
        duration=duration,
        since=since[:-1],
    )


def _field(policy: Policy, path: Candidate | None, line: str) -> Candidate | None:
    if line.startswith("Preference:"):
        return _preference(policy, line)
    if line == "Attributes:":
        return None
    if m := re.fullmatch(r"Name: (.+)", line):
        if path is None:
            policy["name"] = m[1]
        else:
            path["name"] = m[1]
    elif line.startswith("Admin: "):
        _status(policy, line)
    elif path is not None:
        _candidate(path, line)
    else:
        _attribute(policy, line)
    return path


@register(OS.CISCO_IOSXR, "show segment-routing traffic-eng policy")
@register(
    OS.CISCO_IOSXR,
    r"show segment-routing traffic-eng policy color (?P<color>\d+)"
    rf" endpoint ipv4 (?P<endpoint>{IPV4_ADDRESS})",
)
@register(
    OS.CISCO_IOSXR,
    r"show segment-routing traffic-eng policy color (?P<color>\d+)"
    rf" endpoint ipv6 (?P<endpoint>{IPV6_ADDRESS})",
    doc_template=(
        "show segment-routing traffic-eng policy color <color> endpoint ipv6 <endpoint>"
    ),
)
class ShowSegmentRoutingTrafficEngPolicyParser(
    BaseParser[Policies, "ShowSegmentRoutingTrafficEngPolicyResultWithNulls"]
):
    """Parse segment-routing traffic-eng policy output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> Policies:
        """Return structured segment-routing traffic-eng policy data."""
        result: Policies = {}
        policy = None
        path = None
        header = False
        for raw in output.splitlines():
            line = raw.strip()
            if line == "SR-TE policy database":
                header = True
            elif line.startswith("Color:"):
                m = re.fullmatch(rf"Color: (\d+), End-point: ({IP_ADDRESS})", line)
                if not m or m[2] in result.setdefault(m[1], {}):
                    raise ValueError("Invalid or duplicate policy")
                policy = result[m[1]][m[2]] = Policy()
                path = None
            elif policy is not None:
                path = _field(policy, path, line)
        if (not header and not result) or any(
            not item for endpoints in result.values() for item in endpoints.values()
        ):
            raise ValueError("Missing SR-TE policy database")
        return result
