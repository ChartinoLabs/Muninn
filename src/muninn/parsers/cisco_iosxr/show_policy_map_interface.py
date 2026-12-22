"""Parse IOS-XR `show policy-map interface`."""

import re
from collections.abc import Mapping
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_policy_map_interface import (
        ShowPolicyMapInterfaceResultWithNulls,
    )

CounterName = Annotated[str, SchemaDoc("Counter name.")]
CurveNumber = Annotated[str, SchemaDoc("WRED curve number.")]
QueueMeasure = Annotated[
    str, SchemaDoc("Queue length measure, such as `high_watermark`.")
]
ClassName = Annotated[str, SchemaDoc("Class map name.")]
Direction = Annotated[str, SchemaDoc("Policy direction, such as `input` or `output`.")]


class Traffic(TypedDict):
    """Traffic statistics."""

    packets: int
    bytes: int
    rate_kbps: NotRequired[int]


class QueueLength(TypedDict):
    """Queue depth."""

    bytes: int
    milliseconds: int


class ClassStats(TypedDict, total=False):
    """Policy class statistics."""

    traffic: dict[CounterName, Traffic]
    wred_curves: dict[CurveNumber, dict[CounterName, Traffic]]
    instantaneous_queue_packets: int
    details: str
    queue_id: int | str
    queue_lengths: dict[QueueMeasure, QueueLength]


class Policy(TypedDict):
    """Service policy for one direction."""

    installed: bool
    name: NotRequired[str]
    classes: NotRequired[dict[ClassName, ClassStats]]


class ShowPolicyMapInterfaceResult(TypedDict):
    """Policies by interface and direction."""

    interfaces: dict[InterfaceName, dict[Direction, Policy]]


_TRAFFIC = {
    "Matched": "matched",
    "Transmitted": "transmitted",
    "Total Dropped": "total_dropped",
    "Policed(conform)": "policed_conform",
    "Policed(exceed)": "policed_exceed",
    "Policed(violate)": "policed_violate",
    "Policed and dropped": "policed_and_dropped",
    "Queue(exceed)": "queue_exceed",
    "Queue(conform)": "queue_conform",
    "Taildropped(packets/bytes)": "tail_dropped",
    "RED random drops(packets/bytes)": "red_random_drops",
    "RED Transmitted (packets/bytes)": "red_transmitted",
    "RED maxthreshold drops(packets/bytes)": "red_maxthreshold_drops",
    "RED ecn marked & transmitted(packets/bytes)": "red_ecn_marked_and_transmitted",
}
_LENGTHS = {
    "High watermark (bytes)/(ms)": "high_watermark",
    "Inst-queue-len (bytes)/(ms)": "instantaneous",
    "Avg-queue-len (bytes)/(ms)": "average",
}


def _traffic(label: str, value: str) -> Traffic:
    pair, *rate = value.split()
    packets, size = pair.split("/")
    traffic = Traffic(packets=int(packets), bytes=int(size))
    if label.endswith("(packets/bytes)") or label == "Policed and dropped":
        if rate:
            raise ValueError(f"Unexpected rate for {label}")
    else:
        (kbps,) = rate
        if kbps not in {"-", "N/A"}:
            traffic["rate_kbps"] = int(kbps)
    return traffic


def _check_counter(counters: Mapping[str, object], key: str, label: str) -> None:
    if key in counters:
        raise ValueError(f"Duplicate policy counter: {label}")


def _stat(line: str, stats: ClassStats, curve: str) -> None:
    label, _, value = line.partition(":")
    label = " ".join(label.split())
    value = value.strip()
    if value in {"", "N/A", "-"}:
        return
    if label == "Queue ID":
        _check_counter(stats, "queue_id", label)
        stats["queue_id"] = int(value) if value.isdecimal() else value
    elif label == "Inst-queue-len (packets)":
        _check_counter(stats, "instantaneous_queue_packets", label)
        stats["instantaneous_queue_packets"] = int(value)
    elif label in _LENGTHS:
        size, ms = value.split("/")
        lengths = stats.setdefault("queue_lengths", {})
        _check_counter(lengths, _LENGTHS[label], label)
        lengths[_LENGTHS[label]] = QueueLength(bytes=int(size), milliseconds=int(ms))
    elif label in _TRAFFIC:
        if curve:
            counters = stats.setdefault("wred_curves", {}).setdefault(curve, {})
        else:
            counters = stats.setdefault("traffic", {})
        _check_counter(counters, _TRAFFIC[label], label)
        counters[_TRAFFIC[label]] = _traffic(label, value)
    elif re.fullmatch(r"[A-Za-z][\w -]*", label):
        stats["details"] = "\n".join(filter(None, (stats.get("details"), line)))


def _policy(interfaces: dict[str, dict[str, Policy]], match: re.Match[str]) -> Policy:
    name, direction, value = match.groups()
    if not value:
        raise ValueError(f"Missing service policy: {match[0]}")
    policy = Policy(installed=value != "Service Policy not installed")
    if policy["installed"]:
        policy["name"] = value
    policies = interfaces.setdefault(
        canonical_interface_name(name, os=OS.CISCO_IOSXR), {}
    )
    if direction in policies:
        raise ValueError(f"Duplicate policy: {match[0]}")
    policies[direction] = policy
    return policy


def _start_class(policy: Policy | None, name: str) -> ClassStats:
    if policy is None or not policy["installed"]:
        raise ValueError("Class without service policy")
    classes = policy.setdefault("classes", {})
    if name in classes:
        raise ValueError(f"Duplicate policy class: {name}")
    classes[name] = {}
    return classes[name]


@register(
    OS.CISCO_IOSXR,
    r"show policy-map interface (?P<interface>[a-zA-Z-]+ ?\d\S*)"
    r"(?: (?P<direction>input|output))?",
    doc_template="show policy-map interface <interface> [<direction>]",
)
class ShowPolicyMapInterfaceParser(
    BaseParser[ShowPolicyMapInterfaceResult, "ShowPolicyMapInterfaceResultWithNulls"]
):
    """Parse show policy-map interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.QOS})

    @classmethod
    def parse(cls, output: str) -> ShowPolicyMapInterfaceResult:
        """Extract policy-map interface data."""
        interfaces: dict[str, dict[str, Policy]] = {}
        policy: Policy | None = None
        stats: ClassStats | None = None
        curve = ""
        for raw in output.splitlines():
            line = raw.strip()
            if match := re.fullmatch(
                r"([A-Za-z-]+\d\S*) (?:direction )?([\w-]+): *(.*)", line
            ):
                policy = _policy(interfaces, match)
                stats = None
            elif line.startswith("Class "):
                stats = _start_class(policy, line[6:])
                curve = ""
            elif re.fullmatch(r"Policy\s+\S.*\sClass\s+\S.*", line):
                # Child statistics have no representation in the flat class schema.
                stats = None
                curve = ""
            elif stats is not None:
                if line.startswith("WRED profile for WRED Curve "):
                    curve = line.removeprefix("WRED profile for WRED Curve ")
                    stats.setdefault("wred_curves", {}).setdefault(curve, {})
                else:
                    _stat(line, stats, curve)
        if not interfaces:
            raise ValueError("No service policies")
        if any(
            not stats
            for policies in interfaces.values()
            for policy in policies.values()
            for stats in policy.get("classes", {}).values()
        ):
            raise ValueError("Missing policy class statistics")
        return {"interfaces": interfaces}
