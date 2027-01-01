"""Parse IOS-XR show segment-routing traffic-eng policy."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._mpls import IP_ADDRESS, IPV6_ADDRESS, binding_sid
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import check_new, fields, placeholder
from .show_pce_lsp import MAXIMUM_SID_DEPTH, LspIndex
from .show_pce_lsp_detail import SidIndex

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_segment_routing_traffic_eng_policy import (
        ShowSegmentRoutingTrafficEngPolicyResultWithNulls,
    )

Preference = Annotated[str, SchemaDoc("Candidate path preference.")]
Color = Annotated[str, SchemaDoc("Segment routing policy color.")]
Endpoint = Annotated[str, SchemaDoc("Policy endpoint IP address.")]


class Sid(TypedDict):
    """Indexed segment in a candidate path."""

    label: NotRequired[int | str]
    sid_type: str
    address: str


class Srv6Info(TypedDict, total=False):
    """SRv6 binding SID parameters."""

    locator: str
    binding_sid_requested: str
    binding_sid_behavior: str


class Lsp(TypedDict, total=False):
    """Forwarding state printed by the detail command."""

    lsp_id: int
    policy_id: int
    status: str
    local_label: int
    state: str
    binding_sid: int | str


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
    sids: dict[SidIndex, Sid]
    segment_list: str
    weight: int
    last_error: str
    path_last_error: str
    srv6: Srv6Info


class Policy(TypedDict, total=False):
    """SR-TE policy by color and endpoint."""

    name: str
    admin_state: str
    operational_state: str
    duration: str
    since: str
    candidates: dict[Preference, Candidate]
    lsps: dict[LspIndex, Lsp]
    binding_sid: int | str
    forward_class: str
    steering_labeled_services_disabled: str
    steering_bgp_disabled: str
    ipv6_caps_enable: str
    invalidation_drop_enabled: str
    max_install_standby_candidate_paths: int


Policies = dict[Color, dict[Endpoint, Policy]]


def _segment(entry: Candidate, line: str) -> None:
    if line.startswith("SID[") or re.match(r"\S+\[\d+\]: \S+\s+\[", line):
        m = re.fullmatch(rf"SID\[(\d+)\]: ((\S+)\s+\[([^,]+), ({IP_ADDRESS})\])", line)
        if not m:
            raise ValueError(line)
        sids = entry.setdefault("sids", {})
        check_new(sids, m[1], line)
        sid = sids[m[1]] = Sid(sid_type=m[4], address=m[5])
        if not placeholder(m[3]):
            sid["label"] = binding_sid(m[3])
        entry.setdefault("segments", []).append(m[2])
    elif re.match(rf"(?:\d+|{IPV6_ADDRESS})\s+\[", line):
        if not re.fullmatch(rf"(?:\d+|{IPV6_ADDRESS})\s+\[.+\]", line):
            raise ValueError(line)
        entry.setdefault("segments", []).append(line)


def _path(entry: Candidate, line: str) -> None:
    if m := re.fullmatch(rf"(\S+) \(pce ({IP_ADDRESS})\) \(([^)]+)\)", line):
        check_new(entry, "path_type", line)
        entry.update(path_type=m[1], pce=m[2], validity=m[3])
    elif m := re.fullmatch(r"Dynamic \(([^)]+)\)", line):
        check_new(entry, "path_type", line)
        entry.update(path_type="Dynamic", validity=m[1])
    elif m := re.fullmatch(r"Explicit: segment-list (.+) \(([^)]+)\)", line):
        check_new(entry, "path_type", line)
        entry.update(path_type="Explicit", segment_list=m[1], validity=m[2])
    elif m := re.fullmatch(r"Last error: (.+)", line):
        if "path_type" in entry:
            check_new(entry, "path_last_error", line)
            entry["path_last_error"] = m[1]
        else:
            check_new(entry, "last_error", line)
            entry["last_error"] = m[1]
    elif not fields(
        entry,
        line,
        (
            r"Metric Type: (?P<metric_type>[^,]+),\s+"
            r"Path Accumulated Metric: (?P<n_accumulated_metric>.+)",
            r"Weight: (?P<n_weight>[^,]+), Metric Type: (?P<metric_type>.+)",
        ),
    ):
        if line.startswith(
            ("Metric Type:", "Weight:", "Explicit: segment-list ", "Dynamic (")
        ):
            raise ValueError(line)
        _segment(entry, line)


_CANDIDATE_FIELDS = (
    r"Requested BSID: (?P<requested_bsid>.+)",
    r"Symbolic name: (?P<symbolic_name>.+)",
    r"PLSP-ID: (?P<n_plsp_id>.+)",
    r"Protection Type: (?P<protection_type>.+)",
    MAXIMUM_SID_DEPTH,
)
_SRV6_FIELDS = (
    r"Locator: (?P<locator>.+)",
    r"Binding SID requested: (?P<binding_sid_requested>.+)",
    r"Binding SID behavior: (?P<binding_sid_behavior>.+)",
)


def _candidate(entry: Candidate, line: str) -> None:
    if fields(entry, line, _CANDIDATE_FIELDS):
        return
    info = entry.get("srv6", Srv6Info())
    if fields(info, line, _SRV6_FIELDS):
        if info:
            entry["srv6"] = info
    elif not placeholder(line.partition(": ")[2]):
        _path(entry, line)


def _lsp_field(lsp: Lsp, line: str) -> None:
    if fields(
        lsp,
        line,
        (
            r"LSP-ID: (?P<n_lsp_id>\S+) policy ID: (?P<n_policy_id>\S+) "
            r"\((?P<status>.+)\)",
            r"Local label: (?P<n_local_label>.+)",
            r"State: (?P<state>.+)",
        ),
    ):
        return
    if line.startswith("Binding SID: "):
        value = line.removeprefix("Binding SID: ")
        if not placeholder(value):
            check_new(lsp, "binding_sid", line)
            lsp["binding_sid"] = binding_sid(value)
    elif line.startswith("LSP-ID:"):
        raise ValueError(line)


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
        raise ValueError(f"Invalid or duplicate candidate preference: {line}")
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
        raise ValueError(f"Invalid policy status: {line}")
    policy.update(
        admin_state=admin.strip(),
        operational_state=operational,
        duration=duration,
        since=since[:-1],
    )


def _field(policy: Policy, path: Candidate | None, line: str) -> Candidate | None:
    if line.startswith("Preference:"):
        return _preference(policy, line)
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


def _policy(lines: list[str]) -> Policy:
    policy = Policy()
    path = None
    lsp = None
    reading_lsps = False
    for line in lines:
        if line in {"LSPs:", "Attributes:"}:
            path = lsp = None
            reading_lsps = line == "LSPs:"
        elif line.startswith("LSP["):
            m = re.fullmatch(r"LSP\[(\d+)\]:", line)
            if not m:
                raise ValueError(line)
            lsps = policy.setdefault("lsps", {})
            check_new(lsps, m[1], line)
            lsp = lsps[m[1]] = Lsp()
        elif lsp is not None:
            _lsp_field(lsp, line)
        elif reading_lsps and line.startswith(
            ("LSP-ID:", "Local label:", "Binding SID:", "State:")
        ):
            raise ValueError(line)
        else:
            path = _field(policy, path, line)
    if not policy or not all(policy.get("lsps", {}).values()):
        raise ValueError("Missing SR-TE policy data")
    return policy


@register(OS.CISCO_IOSXR, "show segment-routing traffic-eng policy detail")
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
        output = re.sub(
            r"(Explicit: segment-list [^\r\n]+)\r?\n[ \t]+(?=\()", r"\1 ", output
        )
        blocks = re.split(r"(?m)(?=^[ \t]*Color:)", output)
        for block in blocks[1:]:
            header, *lines = map(str.strip, block.splitlines())
            m = re.fullmatch(rf"Color: (\d+), End-point: ({IP_ADDRESS})", header)
            if not m:
                raise ValueError(header)
            endpoints = result.setdefault(m[1], {})
            check_new(endpoints, m[2], header)
            endpoints[m[2]] = _policy(lines)
        if not result and "SR-TE policy database" not in map(
            str.strip, output.splitlines()
        ):
            raise ValueError("Missing SR-TE policy database")
        return result
