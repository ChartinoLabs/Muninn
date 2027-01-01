"""Parser for 'show policy-map interface' command on IOS-XE."""

import re
from collections.abc import Iterator
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._switching_ports import SELECTED_PORT
from muninn.patterns import INTERFACE_ARGUMENT
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_policy_map_interface import (
        InterfaceEntryWithNulls,
        ShowPolicyMapInterfaceResultWithNulls,
    )

QosField = Annotated[
    str, SchemaDoc("QoS field to set, such as `dscp` or `ip precedence`.")
]
QosOperand = Annotated[
    str, SchemaDoc("Value to set or source field for a table lookup.")
]
ClassMapName = Annotated[str, SchemaDoc("Class map name.")]
PolicyMapName = Annotated[str, SchemaDoc("Policy map name.")]


class PoliceConfig(TypedDict):
    """Configured rates and bursts, also printed without statistics."""

    rate_percent: NotRequired[int]

    rate_bps: NotRequired[int]
    burst_bytes: NotRequired[int]
    cir_percent: NotRequired[int]
    pir_percent: NotRequired[int]
    cir_bps: NotRequired[int]
    bc_bytes: NotRequired[int]
    pir_bps: NotRequired[int]
    be_bytes: NotRequired[int]


class PoliceEntry(PoliceConfig):
    """Policer configuration with the reported counters and actions."""

    conformed_packets: NotRequired[int]
    conformed_bytes: int
    conformed_action: str
    conformed_bps: NotRequired[int]
    exceeded_packets: NotRequired[int]
    exceeded_bytes: NotRequired[int]
    exceeded_action: NotRequired[str]
    exceeded_bps: NotRequired[int]
    violated_packets: NotRequired[int]
    violated_bytes: NotRequired[int]
    violated_action: NotRequired[str]
    violated_bps: NotRequired[int]


class QueueingEntry(TypedDict):
    """Schema for queueing statistics."""

    queue_limit_packets: NotRequired[int]
    queue_limit_bytes: NotRequired[int]
    queue_depth: int
    flow_drops: NotRequired[int]
    total_drops: int
    no_buffer_drops: int
    pkts_output: NotRequired[int]
    bytes_output: NotRequired[int]
    bandwidth_kbps: NotRequired[int]
    bandwidth_percent: NotRequired[int]
    bandwidth_remaining_percent: NotRequired[int]
    bandwidth_remaining_ratio: NotRequired[int]


class ShapeEntry(TypedDict):
    """Schema for traffic shaping configuration."""

    type: str
    cir: int
    bc: int
    be: NotRequired[int]
    target_rate: NotRequired[int]


class QosSetLeaf(TypedDict, total=False):
    """QoS set details under ``qos_set[type][value]``."""

    table: str
    packets_marked: int


class PriorityEntry(TypedDict):
    """Schema for priority configuration."""

    kbps: NotRequired[int]
    burst_bytes: NotRequired[int]
    exceed_drops: NotRequired[int]
    level: NotRequired[int]


class ClassMapEntry(TypedDict):
    """Schema for a class-map entry within a service-policy."""

    match_type: str
    packets: NotRequired[int]
    bytes: NotRequired[int]
    offered_rate_bps: NotRequired[int]
    drop_rate_bps: NotRequired[int]
    match: NotRequired[list[str]]
    police: NotRequired[PoliceEntry]
    police_config: NotRequired[PoliceConfig]
    queueing: NotRequired[QueueingEntry]
    shape: NotRequired[ShapeEntry]
    qos_set: NotRequired[dict[QosField, dict[QosOperand, QosSetLeaf]]]
    priority: NotRequired[PriorityEntry]
    child_policy: NotRequired[str]
    child_classes: NotRequired[dict[ClassMapName, "ClassMapEntry"]]


class ServicePolicyEntry(TypedDict):
    """Schema for a service-policy attached to an interface."""

    direction: str
    classes: NotRequired[dict[ClassMapName, ClassMapEntry]]


class InterfaceEntry(TypedDict):
    """Schema for an interface with service-policies."""

    service_policies: dict[PolicyMapName, ServicePolicyEntry]


# Top-level result: interface name -> InterfaceEntry
ShowPolicyMapInterfaceResult = dict[InterfaceName, InterfaceEntry]


# -- Compiled regex patterns --

_INTERFACE_RE = re.compile(r"^\s*([A-Za-z]\S*\d[^\s#>]*)(?<!:)\s*$")

_SERVICE_POLICY_RE = re.compile(r"^\s*Service-policy\s+(input|output):\s+(\S+)")

_CHILD_SERVICE_POLICY_RE = re.compile(r"^\s*Service-policy\s*:\s+(\S+)")

_CLASS_MAP_RE = re.compile(r"^\s*Class-map:\s+(\S+)\s+\(([^()]+)\)")

_PACKETS_BYTES_RE = re.compile(r"^\s*(\d+)\s+packets(?:,\s*(\d+)\s+bytes)?")

_OFFERED_DROP_RATE_RE = re.compile(
    r"^\s*(?:\d+\s+(?:second|minute)\s+)?offered\s+rate\s+(\d+)\s+bps"
    r"(?:,\s+drop\s+rate\s+(\d+)\s+bps)?"
)

_MATCH_RE = re.compile(r"^\s*Match:\s+(.*\S)")

_POLICE_RATES = (
    rf"rate\s+(?P<rate_bps>{NUMBER})\s+bps,\s+burst\s+(?P<burst_bytes>{NUMBER})\s+bytes",
    rf"rate\s+(?P<rate_percent>{NUMBER})\s*%",
    rf"cir\s+(?P<cir_percent>{NUMBER})\s*%",
    rf"pir\s+(?P<pir_percent>{NUMBER})\s*%",
    rf"cir\s+(?P<cir_bps>{NUMBER})\s+bps,\s+bc\s+(?P<bc_bytes>{NUMBER})\s+bytes"
    rf"(?:,\s+be\s+(?P<be_bytes>{NUMBER})\s+bytes)?",
    rf"pir\s+(?P<pir_bps>{NUMBER})\s+bps,\s+be\s+(?P<be_bytes>{NUMBER})\s+bytes",
)
_POLICE_COUNTER = (
    rf"(conformed|exceeded|violated)\s+(?:({NUMBER})\s+packets,\s+)?"
    rf"({NUMBER})\s+bytes;\s+actions:"
)
_POLICE_BPS = (
    rf"conformed\s+(?P<conformed_bps>{NUMBER})\s+bps,"
    rf"\s+exceeded\s+(?P<exceeded_bps>{NUMBER})\s+bps"
    rf"(?:,\s+violated\s+(?P<violated_bps>{NUMBER})\s+bps)?"
)
_POLICE_DETAIL = re.compile(
    r"(?:rate|cir|pir)\s+(?:(?i:not set)|\S+)\s*(?:%|bps,)|"
    r"(?:conformed|exceeded|violated)\s+(?:(?i:not set)|\S+)\s+(?:packets,|bytes;|bps,)"
)

_ACTION_RE = re.compile(r"^\s*(transmit|drop|set-\S+.*)")

_QUEUE_LIMIT_PACKETS_RE = re.compile(r"^\s*queue\s+limit\s+(\d+)\s+packets")

_QUEUE_LIMIT_BYTES_RE = re.compile(r"^\s*queue\s+limit\s+(\d+)\s+bytes")

_QUEUE_DEPTH_RE = re.compile(
    r"^\s*\(?queue\s+depth/total\s+drops/no-buffer\s+drops(?:/flowdrops)?\)?"
    r"\s+(\d+)/(\d+)/(\d+)(?:/(\d+))?"
)

_PKTS_OUTPUT_RE = re.compile(r"^\s*\(?pkts\s+output/bytes\s+output\)?\s+(\d+)/(\d+)")

_BANDWIDTH_KBS_RE = re.compile(r"^\s*bandwidth\s+(\d+)\s+(?:\(?\s*kbps\s*\)?|kbps)")

_BANDWIDTH_PCT_RE = re.compile(r"^\s*bandwidth\s+(\d+)\s*(?:\(?\s*%\s*\)?|%)")

_BANDWIDTH_REMAINING_PCT_RE = re.compile(r"^\s*bandwidth\s+remaining\s+(\d+)%")

_BANDWIDTH_REMAINING_RATIO_RE = re.compile(r"^\s*bandwidth\s+remaining\s+ratio\s+(\d+)")

_SHAPE_RE = re.compile(
    r"^\s*shape\s+\((\w+)\)\s+cir\s+(\d+),\s+bc\s+(\d+)"
    r"(?:,\s+be\s+(\d+))?"
)

_TARGET_SHAPE_RE = re.compile(r"^\s*target\s+shape\s+rate\s+(\d+)")

_QOS_SET_RE = re.compile(
    r"^\s*(dscp|ip\s+precedence|qos-group|traffic-class"
    r"|cos|discard-class)\s+(\S+)"
)

_QOS_SET_TABLE_RE = re.compile(r"^\s*(dscp|traffic-class)\s+(\S+)\s+table\s+(\S+)")

_PACKETS_MARKED_RE = re.compile(r"^\s*Packets\s+marked\s+(\d+)")

_PRIORITY_RE = re.compile(
    r"^\s*Priority:\s+(\d+)\s+kbps,\s+burst\s+bytes\s+(\d+)"
    r"(?:,\s+b/w\s+exceed\s+drops:\s+(\d+))?"
)

_PRIORITY_LEVEL_RE = re.compile(r"^\s*priority\s+level\s+(\d+)")


def _get_indent(line: str) -> int:
    """Return the number of leading spaces in a line."""
    return len(line) - len(line.lstrip())


def _next_rate(lines: Lines) -> re.Match[str] | None:
    for pattern in _POLICE_RATES:
        if row := lines.take(pattern):
            return row
    return None


def _police_rates(lines: Lines) -> dict[str, object]:
    """Read rate configuration independently of the optional statistics."""
    fields: dict[str, object] = {}
    seen = set()
    while row := _next_rate(lines):
        for key, value in row.groupdict().items():
            if value is None:
                continue
            if key in seen:
                raise ValueError(f"Duplicate police rate: {row[0]}")
            seen.add(key)
            if value.isdecimal():
                fields[key] = int(value)
    return fields


def _police_fields(lines: Lines) -> dict[str, object]:
    """Read one indented block. Each action belongs to the preceding counter."""
    fields = _police_rates(lines)
    while row := lines.take(_POLICE_COUNTER):
        outcome, packets, size = row.groups()
        if size.isdecimal():
            fields[f"{outcome}_bytes"] = int(size)
        if packets and packets.isdecimal():
            fields[f"{outcome}_packets"] = int(packets)
        if not (action := lines.take(_ACTION_RE.pattern)):
            raise ValueError(f"Missing police action after {row[0]}: {lines.next_line}")
        add(fields, f"{outcome}_action", action[1], row[0])
    if rate := lines.take(_POLICE_BPS):
        fields.update(
            {k: int(v) for k, v in rate.groupdict().items() if v and v.isdecimal()}
        )
    lines.finish()
    return fields


def _parse_police_block(entry: ClassMapEntry, lines: list[str], start: int) -> int:
    """Bound the block before looking for counters or actions in another class."""
    if "police" in entry or "police_config" in entry:
        raise ValueError(f"Repeated policer: {lines[start]}")
    indent = _get_indent(lines[start])
    idx = start + 1
    while idx < len(lines) and (
        not lines[idx].strip() or _get_indent(lines[idx]) > indent
    ):
        idx += 1
    block = Lines("\n".join(lines[start + 1 : idx]))
    fields = _police_fields(block)
    if "conformed_bytes" in fields:
        entry["police"] = cast(PoliceEntry, fields)
    elif any(
        key.startswith(("conformed_", "exceeded_", "violated_")) for key in fields
    ):
        raise ValueError(f"Missing conformed counters: {lines[start:idx]}")
    elif fields:
        # The released police section requires conformed_bytes and conformed_action.
        entry["police_config"] = cast(PoliceConfig, fields)
    return idx


def _try_match_queue_stats(
    stripped: str,
    queueing: dict[str, object],
) -> bool:
    """Try to match a single queueing statistics line.

    Returns True if matched.
    """
    ql_pkt_m = _QUEUE_LIMIT_PACKETS_RE.match(stripped)
    if ql_pkt_m:
        queueing["queue_limit_packets"] = int(ql_pkt_m.group(1))
        return True

    ql_byte_m = _QUEUE_LIMIT_BYTES_RE.match(stripped)
    if ql_byte_m:
        queueing["queue_limit_bytes"] = int(ql_byte_m.group(1))
        return True

    qd_m = _QUEUE_DEPTH_RE.match(stripped)
    if qd_m:
        queueing["queue_depth"] = int(qd_m.group(1))
        queueing["total_drops"] = int(qd_m.group(2))
        queueing["no_buffer_drops"] = int(qd_m.group(3))
        if qd_m.group(4):
            queueing["flow_drops"] = int(qd_m.group(4))
        return True

    po_m = _PKTS_OUTPUT_RE.match(stripped)
    if po_m:
        queueing["pkts_output"] = int(po_m.group(1))
        queueing["bytes_output"] = int(po_m.group(2))
        return True

    return False


def _try_match_bandwidth(
    stripped: str,
    queueing: dict[str, object],
) -> bool:
    """Try to match a bandwidth line for queueing.

    Returns True if matched.
    """
    bw_rem_ratio_m = _BANDWIDTH_REMAINING_RATIO_RE.match(stripped)
    if bw_rem_ratio_m:
        queueing["bandwidth_remaining_ratio"] = int(bw_rem_ratio_m.group(1))
        return True

    bw_rem_pct_m = _BANDWIDTH_REMAINING_PCT_RE.match(stripped)
    if bw_rem_pct_m:
        queueing["bandwidth_remaining_percent"] = int(bw_rem_pct_m.group(1))
        return True

    bw_kbps_m = _BANDWIDTH_KBS_RE.match(stripped)
    if bw_kbps_m:
        queueing["bandwidth_kbps"] = int(bw_kbps_m.group(1))
        return True

    bw_pct_m = _BANDWIDTH_PCT_RE.match(stripped)
    if bw_pct_m:
        queueing["bandwidth_percent"] = int(bw_pct_m.group(1))
        return True

    return False


def _parse_queueing(class_entry: ClassMapEntry, lines: list[str], idx: int) -> int:
    """Parse queueing-related lines into the class entry.

    Returns the index after the last consumed queueing line.
    """
    total = len(lines)
    queueing: dict[str, object] = {}

    while idx < total:
        stripped = lines[idx].strip()
        if not stripped:
            idx += 1
            continue

        if _try_match_queue_stats(stripped, queueing):
            idx += 1
            continue

        if _try_match_bandwidth(stripped, queueing):
            idx += 1
            continue

        break

    if "queue_depth" in queueing:
        class_entry["queueing"] = cast(QueueingEntry, queueing)

    return idx


def _parse_shape(class_entry: ClassMapEntry, lines: list[str], idx: int) -> int:
    """Parse shape and target shape rate lines.

    Returns updated index.
    """
    stripped = lines[idx].strip()
    shape_m = _SHAPE_RE.match(stripped)
    if not shape_m:
        return idx

    shape: dict[str, object] = {
        "type": shape_m.group(1),
        "cir": int(shape_m.group(2)),
        "bc": int(shape_m.group(3)),
    }
    if shape_m.group(4) is not None:
        shape["be"] = int(shape_m.group(4))

    idx += 1
    total = len(lines)

    while idx < total:
        next_stripped = lines[idx].strip()
        if not next_stripped:
            idx += 1
            continue
        target_m = _TARGET_SHAPE_RE.match(next_stripped)
        if target_m:
            shape["target_rate"] = int(target_m.group(1))
            idx += 1
        break

    class_entry["shape"] = cast(ShapeEntry, shape)
    return idx


def _qos_set_merge_leaf(
    qos_set: dict[str, dict[str, QosSetLeaf]],
    type_key: str,
    value_key: str,
    updates: QosSetLeaf,
) -> None:
    """Merge *updates* into ``qos_set[type_key][value_key]`` (last write wins)."""
    inner = qos_set.setdefault(type_key, {})
    if value_key not in inner:
        inner[value_key] = {}
    inner[value_key].update(updates)


def _parse_qos_set_block(class_entry: ClassMapEntry, lines: list[str], idx: int) -> int:
    """Parse QoS Set block lines.

    Returns updated index.
    """
    total = len(lines)
    qos_set: dict[str, dict[str, QosSetLeaf]] = {}

    while idx < total:
        stripped = lines[idx].strip()
        if not stripped:
            idx += 1
            continue

        table_m = _QOS_SET_TABLE_RE.match(stripped)
        if table_m:
            _qos_set_merge_leaf(
                qos_set,
                table_m.group(1),
                table_m.group(2),
                {"table": table_m.group(3)},
            )
            idx += 1
            continue

        qos_m = _QOS_SET_RE.match(stripped)
        if qos_m:
            type_key = qos_m.group(1).strip()
            value_key = qos_m.group(2)
            leaf: QosSetLeaf = {}
            idx += 1
            # Check for Packets marked on next line
            while idx < total:
                next_s = lines[idx].strip()
                if not next_s:
                    idx += 1
                    continue
                marked_m = _PACKETS_MARKED_RE.match(next_s)
                if marked_m:
                    leaf["packets_marked"] = int(marked_m.group(1))
                    idx += 1
                break
            _qos_set_merge_leaf(qos_set, type_key, value_key, leaf)
            continue

        break

    if qos_set:
        class_entry["qos_set"] = qos_set

    return idx


def _handle_stats_line(
    class_entry: ClassMapEntry,
    matches: list[str],
    stripped: str,
) -> bool:
    """Handle packet/byte count, rate, and match lines.

    Returns True if matched.
    """
    pb_m = _PACKETS_BYTES_RE.match(stripped)
    if pb_m:
        class_entry["packets"] = int(pb_m.group(1))
        if pb_m.group(2) is not None:
            class_entry["bytes"] = int(pb_m.group(2))
        return True

    rate_m = _OFFERED_DROP_RATE_RE.match(stripped)
    if rate_m:
        class_entry["offered_rate_bps"] = int(rate_m.group(1))
        if rate_m.group(2) is not None:
            class_entry["drop_rate_bps"] = int(rate_m.group(2))
        return True

    match_m = _MATCH_RE.match(stripped)
    if match_m:
        matches.append(match_m.group(1).strip())
        return True

    return False


def _handle_policy_block(
    class_entry: ClassMapEntry,
    lines: list[str],
    idx: int,
    stripped: str,
) -> tuple[bool, int]:
    """Handle police, queueing, shape, and QoS set block headers.

    Returns (handled, updated_idx).
    """
    if stripped == "police:":
        return True, _parse_police_block(class_entry, lines, idx)

    if stripped == "Queueing":
        return True, _parse_queueing(class_entry, lines, idx + 1)

    if "queueing" not in class_entry and (
        limit := re.fullmatch(rf"queue\s+limit\s+({NUMBER})\s+packets", stripped)
    ):
        start = idx if limit[1].isdecimal() else idx + 1
        return True, _parse_queueing(class_entry, lines, start)

    if _SHAPE_RE.match(stripped):
        return True, _parse_shape(class_entry, lines, idx)

    target_m = _TARGET_SHAPE_RE.match(stripped)
    if target_m:
        if "shape" in class_entry:
            class_entry["shape"]["target_rate"] = int(target_m.group(1))
        return True, idx + 1

    if stripped == "QoS Set":
        return True, _parse_qos_set_block(class_entry, lines, idx + 1)

    return False, idx


def _handle_priority_line(
    class_entry: ClassMapEntry,
    stripped: str,
) -> bool:
    """Handle priority-related lines.

    Returns True if matched.
    """
    prio_m = _PRIORITY_RE.match(stripped)
    if prio_m:
        prio: dict[str, object] = {
            "kbps": int(prio_m.group(1)),
            "burst_bytes": int(prio_m.group(2)),
        }
        if prio_m.group(3) is not None:
            prio["exceed_drops"] = int(prio_m.group(3))
        class_entry["priority"] = PriorityEntry(**prio)
        return True

    prio_lvl_m = _PRIORITY_LEVEL_RE.match(stripped)
    if prio_lvl_m:
        prio_entry = class_entry.get("priority", {})
        prio_entry["level"] = int(prio_lvl_m.group(1))
        class_entry["priority"] = prio_entry
        return True

    return False


def _handle_bandwidth_line(
    class_entry: ClassMapEntry,
    stripped: str,
) -> bool:
    """Handle bandwidth lines that appear outside a Queueing block.

    Returns True if matched.
    """
    if "queueing" not in class_entry:
        return False

    bw_rem_ratio_m = _BANDWIDTH_REMAINING_RATIO_RE.match(stripped)
    if bw_rem_ratio_m:
        class_entry["queueing"]["bandwidth_remaining_ratio"] = int(
            bw_rem_ratio_m.group(1)
        )
        return True

    bw_rem_pct_m = _BANDWIDTH_REMAINING_PCT_RE.match(stripped)
    if bw_rem_pct_m:
        class_entry["queueing"]["bandwidth_remaining_percent"] = int(
            bw_rem_pct_m.group(1)
        )
        return True

    bw_kbps_m = _BANDWIDTH_KBS_RE.match(stripped)
    if bw_kbps_m:
        class_entry["queueing"]["bandwidth_kbps"] = int(bw_kbps_m.group(1))
        return True

    if not stripped.startswith("bandwidth remaining"):
        bw_pct_m = _BANDWIDTH_PCT_RE.match(stripped)
        if bw_pct_m:
            class_entry["queueing"]["bandwidth_percent"] = int(bw_pct_m.group(1))
            return True

    return False


def _dispatch_class_line(
    class_entry: ClassMapEntry,
    matches: list[str],
    lines: list[str],
    idx: int,
    stripped: str,
    indent: int,
) -> int:
    """Dispatch a single line inside a class-map block.

    Returns updated index.
    """
    child_sp_m = _CHILD_SERVICE_POLICY_RE.fullmatch(stripped)
    if child_sp_m:
        if "child_policy" in class_entry:
            raise ValueError(f"Repeated child policy: {stripped}")
        class_entry["child_policy"] = child_sp_m.group(1)
        children, idx = _parse_service_policy(lines, idx + 1, indent)
        if children:
            class_entry["child_classes"] = children
        return idx

    if _handle_stats_line(class_entry, matches, stripped):
        return idx + 1

    handled, new_idx = _handle_policy_block(class_entry, lines, idx, stripped)
    if handled:
        return new_idx

    if _handle_priority_line(class_entry, stripped):
        return idx + 1

    if _handle_bandwidth_line(class_entry, stripped):
        return idx + 1

    return idx + 1


def _parse_class_block(
    lines: list[str],
    start: int,
    class_indent: int,
) -> tuple[ClassMapEntry, int]:
    """Parse a class-map block starting at the Class-map line.

    Returns the ClassMapEntry and the index after the last consumed line.
    """
    cm_m = _CLASS_MAP_RE.match(lines[start].strip())
    if cm_m is None:
        msg = f"Expected Class-map line at index {start}"
        raise ValueError(msg)

    class_entry = ClassMapEntry(match_type=cm_m.group(2))
    idx = start + 1
    total = len(lines)
    matches: list[str] = []

    while idx < total:
        line = lines[idx]
        stripped = line.strip()

        if not stripped:
            idx += 1
            continue

        indent = _get_indent(line)
        if indent < class_indent:
            break

        if _CLASS_MAP_RE.match(stripped) and indent == class_indent:
            break

        idx = _dispatch_class_line(class_entry, matches, lines, idx, stripped, indent)

    if matches:
        class_entry["match"] = matches

    return class_entry, idx


def _parse_service_policy(
    lines: list[str],
    idx: int,
    sp_indent: int,
) -> tuple[dict[str, ClassMapEntry], int]:
    """Parse class-maps within a service-policy block.

    Returns the classes dict and updated index.
    """
    total = len(lines)
    classes: dict[str, ClassMapEntry] = {}

    while idx < total:
        inner_line = lines[idx]
        inner_stripped = inner_line.strip()

        if not inner_stripped:
            idx += 1
            continue

        inner_indent = _get_indent(inner_line)

        if inner_indent <= sp_indent:
            if re.fullmatch(r"\(\d+\)", inner_stripped):
                idx += 1
                continue
            break

        cm_m = _CLASS_MAP_RE.match(inner_stripped)
        if cm_m:
            class_name = cm_m.group(1)
            class_entry, idx = _parse_class_block(lines, idx, inner_indent)
            add(classes, class_name, class_entry, inner_stripped)
        else:
            idx += 1

    return classes, idx


# Only recognized lines can end an indented block or separate a counter
# from its action. Keep the original indentation for nested service policies.
_POLICY_ROWS = (
    _INTERFACE_RE,
    _SERVICE_POLICY_RE,
    _CHILD_SERVICE_POLICY_RE,
    _CLASS_MAP_RE,
    _PACKETS_BYTES_RE,
    _OFFERED_DROP_RATE_RE,
    _MATCH_RE,
    _POLICE_DETAIL,
    re.compile(r"queue\s+limit\s+|Marker statistics:|\(\d+\)$"),
    _QUEUE_LIMIT_BYTES_RE,
    _QUEUE_DEPTH_RE,
    _PKTS_OUTPUT_RE,
    _BANDWIDTH_KBS_RE,
    _BANDWIDTH_PCT_RE,
    _BANDWIDTH_REMAINING_PCT_RE,
    _BANDWIDTH_REMAINING_RATIO_RE,
    _SHAPE_RE,
    _TARGET_SHAPE_RE,
    _QOS_SET_RE,
    _PACKETS_MARKED_RE,
    _PRIORITY_RE,
    _PRIORITY_LEVEL_RE,
)


def _policy_rows(output: str) -> Iterator[str]:
    for line in output.splitlines():
        text = line.strip()
        if (
            text in {"", "police:", "Queueing", "QoS Set"}
            or _ACTION_RE.fullmatch(text)
            or any(pattern.match(text) for pattern in _POLICY_ROWS)
        ):
            yield line


def _interfaces(output: str) -> Iterator[tuple[str | None, InterfaceEntry]]:
    """A directional report can start at its service policy without a port line."""
    lines = list(_policy_rows(output))
    total = len(lines)
    idx = 0

    current_interface: str | None = None
    current_policies: dict[str, ServicePolicyEntry] = {}

    while idx < total:
        line = lines[idx]
        stripped = line.strip()

        if not stripped:
            idx += 1
            continue

        sp_m = _SERVICE_POLICY_RE.match(stripped)
        if sp_m:
            sp_indent = _get_indent(line)
            classes, idx = _parse_service_policy(lines, idx + 1, sp_indent)
            policy_name = sp_m.group(2)
            policy = ServicePolicyEntry(direction=sp_m.group(1))
            if classes:
                policy["classes"] = classes
            add(current_policies, policy_name, policy, stripped)
            continue

        iface_m = _INTERFACE_RE.match(stripped)
        if iface_m:
            if current_policies:
                yield (
                    current_interface,
                    InterfaceEntry(service_policies=current_policies),
                )
            current_interface = canonical_interface_name(
                iface_m.group(1), os=OS.CISCO_IOSXE
            )
            current_policies = {}
            idx += 1
            continue

        idx += 1

    if current_policies:
        yield current_interface, InterfaceEntry(service_policies=current_policies)


# Compact, unfiltered commands have a released result shape on each OS.
_SPACED = (
    rf"show policy-map interface (?P<interface>(?=[A-Za-z-]+ ){SELECTED_PORT}) "
    r"(?P<direction>input|output)"
)
_SELECTED_DOC = "show policy-map interface <interface> <direction>"
_FILTERED = (
    rf"show policy-map interface (?P<interface>{SELECTED_PORT}) "
    r"(?P<direction>input|output) class "
    r"(?P<class_name>(?!(?:input|output|class|all|detail|summary|vrf|interface)$)[^\s|]+)"
)


@register(OS.CISCO_IOS, _FILTERED, doc_template=_SELECTED_DOC + " class <class-name>")
@register(OS.CISCO_IOS, _SPACED, doc_template=_SELECTED_DOC)
@register(
    OS.CISCO_IOSXE, rf"show policy-map interface (?P<interface>{INTERFACE_ARGUMENT})"
)
@register(OS.CISCO_IOS, r"show policy-map interface (?P<interface>\S+) input")
@register(OS.CISCO_IOS, r"show policy-map interface (?P<interface>\S+) output")
@register(OS.CISCO_IOSXE, "show policy-map interface")
class ShowPolicyMapInterfaceParser(
    BaseParser[ShowPolicyMapInterfaceResult, "ShowPolicyMapInterfaceResultWithNulls"],
):
    """Parser for 'show policy-map interface' command.

    Example output::

        GigabitEthernet0/0/0
          Service-policy output: my-policy
            Class-map: class-default (match-any)
              100 packets, 5000 bytes
              Match: any
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.QOS})

    @classmethod
    def parse(cls, output: str) -> ShowPolicyMapInterfaceResult:
        """Parse 'show policy-map interface' output.

        Args:
            output: Raw CLI output from the command.

        Returns:
            Parsed policy-map interface data keyed by interface name.

        Raises:
            ValueError: If the output cannot be parsed.
        """
        result: ShowPolicyMapInterfaceResult = {}
        for name, entry in _interfaces(output):
            if name is None:
                policy = next(iter(entry["service_policies"]))
                raise ValueError(f"Missing interface before policy: {policy}")
            add(result, name, entry, name)

        if not result:
            msg = "No policy-map interface data found in output"
            raise ValueError(msg)

        return result


@register(OS.CISCO_IOSXE, _FILTERED, doc_template=_SELECTED_DOC + " class <class-name>")
@register(OS.CISCO_IOSXE, _SPACED, doc_template=_SELECTED_DOC)
@register(OS.CISCO_IOSXE, r"show policy-map interface (?P<interface>\S+) input")
@register(OS.CISCO_IOSXE, r"show policy-map interface (?P<interface>\S+) output")
class ShowOutputPolicyParser(BaseParser[InterfaceEntry, "InterfaceEntryWithNulls"]):
    """Return the policy block for a single, explicitly selected interface."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.QOS})

    @classmethod
    def parse(cls, output: str) -> InterfaceEntry:
        """Reuse the interface grammar without repeating the interface argument."""
        interfaces = list(_interfaces(output))
        if len(interfaces) != 1:
            raise ValueError("Expected one interface with a service policy")
        return interfaces[0][1]
