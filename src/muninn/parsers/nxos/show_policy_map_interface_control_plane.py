"""Parse 'show policy-map interface control-plane' on NX-OS."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._cli import counts, insert, lines
from muninn.registry import register
from muninn.schema import ModuleNumber, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_policy_map_interface_control_plane import (
        ShowPolicyMapInterfaceControlPlaneResultWithNulls,
    )


Direction = Annotated[str, SchemaDoc("Service policy direction.")]
ClassName = Annotated[str, SchemaDoc("Class map name.")]


class ModuleStats(TypedDict, total=False):
    """Per-module traffic in the units printed for this class."""

    transmitted_packets: int
    transmitted_bytes: int
    dropped_packets: int
    dropped_bytes: int
    offered_rate_5_minute_bytes_per_second: int
    conformed_peak_rate_bytes_per_second: int
    conformed_peak_at: str
    violate_rate_5_minute_bytes_per_second: int
    violated_peak_rate_bytes_per_second: int


class ClassMap(TypedDict):
    """Match criteria, actions, and traffic counters."""

    match_type: str
    matches: NotRequired[list[str]]
    set_cos: NotRequired[int]
    police_cir_kbps: NotRequired[int]
    police_bc_bytes: NotRequired[int]
    modules: NotRequired[dict[ModuleNumber, ModuleStats]]


class ServicePolicy(TypedDict):
    """Service policy attached to the control plane."""

    name: str
    class_maps: dict[ClassName, ClassMap]


class ShowPolicyMapInterfaceControlPlaneResult(TypedDict):
    """Control-plane service policies keyed by direction."""

    service_policies: dict[Direction, ServicePolicy]


_COUNTERS = (
    (re.compile(r"transmitted (\S+) packets;"), "transmitted_packets"),
    (re.compile(r"transmitted (\S+) bytes;"), "transmitted_bytes"),
    (re.compile(r"dropped (\S+) packets;"), "dropped_packets"),
    (re.compile(r"dropped (\S+) bytes;"), "dropped_bytes"),
    (
        re.compile(r"5-minute offered rate (\S+) bytes/sec"),
        "offered_rate_5_minute_bytes_per_second",
    ),
    (
        re.compile(r"conformed (\S+) peak-rate bytes/sec"),
        "conformed_peak_rate_bytes_per_second",
    ),
    (
        re.compile(r"5-min violate rate (\S+) byte/sec"),
        "violate_rate_5_minute_bytes_per_second",
    ),
    (
        re.compile(r"violated (\S+) peak-rate byte/sec"),
        "violated_peak_rate_bytes_per_second",
    ),
)


def _counter(stats: dict[str, object], line: str, after_peak: bool) -> bool:
    for pattern, key in _COUNTERS:
        if match := pattern.fullmatch(line):
            for field, value in counts((key,), [match[1]], line).items():
                insert(stats, field, value, line)
            return key == "conformed_peak_rate_bytes_per_second"
    if after_peak and line.startswith("at "):
        insert(stats, "conformed_peak_at", line[3:], line)
        return False
    raise ValueError(f"Invalid module counter: {line}")


def _action(entry: dict[str, object], line: str) -> None:
    if line.startswith("match "):
        cast(list[str], entry.setdefault("matches", [])).append(line[6:])
    elif match := re.fullmatch(r"set cos (\S+)", line):
        for key, value in counts(("set_cos",), [match[1]], line).items():
            insert(entry, key, value, line)
    elif match := re.fullmatch(r"police cir (\S+) kbps\s*,\s*bc (\S+) bytes", line):
        for key, value in counts(
            ("police_cir_kbps", "police_bc_bytes"), list(match.groups()), line
        ).items():
            insert(entry, key, value, line)
    else:
        raise ValueError(f"Invalid class action: {line}")


@register(OS.CISCO_NXOS, "show policy-map interface control-plane")
class ShowPolicyMapInterfaceControlPlaneParser(
    BaseParser[
        ShowPolicyMapInterfaceControlPlaneResult,
        "ShowPolicyMapInterfaceControlPlaneResultWithNulls",
    ]
):
    """Read control-plane policy classes and per-module traffic."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.QOS, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPolicyMapInterfaceControlPlaneResult:
        """Parse 'show policy-map interface control-plane' output."""
        policies: dict[str, ServicePolicy] = {}
        policy = None
        entry = None
        stats: dict[str, object] | None = None
        after_peak = False
        for line in lines(output, "show policy-map interface control-plane"):
            if line == "Control Plane":
                continue
            if match := re.fullmatch(r"Service-policy\s+(\S+):\s+(\S+)", line):
                policy = ServicePolicy(name=match[2], class_maps={})
                insert(policies, match[1], policy, line)
                entry = None
                stats = None
            elif policy and (match := re.fullmatch(r"class-map (\S+) \((.+)\)", line)):
                entry = ClassMap(match_type=match[2])
                insert(policy["class_maps"], match[1], entry, line)
                stats = None
            elif entry is None:
                raise ValueError(f"Expected service policy or class: {line}")
            elif match := re.fullmatch(r"module (\d+)\s*:", line):
                stats = {}
                after_peak = False
                insert(
                    entry.setdefault("modules", {}),
                    match[1],
                    cast(ModuleStats, stats),
                    line,
                )
            elif stats is not None:
                after_peak = _counter(stats, line, after_peak)
            else:
                _action(cast(dict[str, object], entry), line)
        if not policies:
            raise ValueError("No service policies")
        return ShowPolicyMapInterfaceControlPlaneResult(service_policies=policies)
