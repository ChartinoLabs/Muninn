"""Parser for 'show failover' command on Cisco ASA and FTD."""

import re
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
from muninn.parsers.cisco_asa._cli import cli_lines
from muninn.parsers.iosxe._columns import NUMBER, is_unset
from muninn.parsers.iosxe._fields import is_placeholder
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_ftd.show_failover import (
        ShowAsaFailoverResultWithNulls,
        ShowFailoverResultWithNulls,
    )

SlotNumber = Annotated[str, SchemaDoc("Slot number.")]
StatefulObject = Annotated[str, SchemaDoc("Object name from the Stateful Obj column.")]


class InterfaceEntry(TypedDict):
    """Schema for an interface status entry within a failover host."""

    ip_address: str
    status: str
    monitored: str


class SlotEntry(TypedDict):
    """Schema for a hardware/software slot entry."""

    model: str
    hw_rev: NotRequired[str]
    sw_rev: str
    status: str


class HostInfo(TypedDict):
    """Schema for a failover host (this host or other host)."""

    role: str
    state: str
    active_time: NotRequired[int]
    slots: NotRequired[dict[SlotNumber, SlotEntry]]
    interfaces: NotRequired[dict[InterfaceName, InterfaceEntry]]


class StatefulObjectStats(TypedDict):
    """Schema for a single stateful failover object's counters."""

    xmit: int
    xerr: int
    rcv: int
    rerr: int


class FailoverHeader(TypedDict):
    """Settings and statistics common to ASA and FTD."""

    failover_enabled: bool
    failover_unit: NotRequired[str]
    lan_interface_name: NotRequired[str]
    lan_interface_id: NotRequired[str]
    lan_interface_status: NotRequired[str]
    reconnect_timeout: NotRequired[str]
    interface_policy: NotRequired[int]
    monitored_interfaces: NotRequired[int]
    max_monitored_interfaces: NotRequired[int]
    failover_replication: NotRequired[str]
    version_ours: NotRequired[str]
    version_mate: NotRequired[str]
    serial_ours: NotRequired[str]
    serial_mate: NotRequired[str]
    last_failover: NotRequired[str]
    stateful_failover_stats: NotRequired[dict[StatefulObject, StatefulObjectStats]]


class ShowFailoverResult(FailoverHeader):
    """FTD host status and stateful statistics."""

    unit_poll_frequency: NotRequired[int]
    unit_poll_holdtime: NotRequired[int]
    interface_poll_frequency: NotRequired[int]
    interface_poll_holdtime: NotRequired[int]
    this_host: HostInfo
    other_host: HostInfo


GroupId = Annotated[str, SchemaDoc("Failover group number.")]
ContextName = Annotated[str, SchemaDoc("Security context name.")]


class AsaInterface(TypedDict):
    """Status and optional monitoring information."""

    ip_address: NotRequired[str]
    status: NotRequired[str]
    monitored: NotRequired[str]


class Slot(TypedDict, total=False):
    """Slot status, revisions, and service details."""

    model: str
    hw_rev: str
    sw_rev: str
    status: str
    application: str
    application_version: str
    application_status: str
    monitored: str


class Group(TypedDict):
    """Failover state for one group."""

    state: str
    active_time_seconds: NotRequired[int]


class AsaHost(TypedDict):
    """An ASA host may have separate states per group."""

    role: str
    state: NotRequired[str]
    active_time_seconds: NotRequired[int]
    groups: NotRequired[dict[GroupId, Group]]
    slots: NotRequired[dict[SlotNumber, Slot]]
    interfaces: NotRequired[dict[InterfaceName, AsaInterface]]
    contexts: NotRequired[dict[ContextName, dict[InterfaceName, AsaInterface]]]


class Queue(TypedDict):
    """Logical update queue counters."""

    current: int
    maximum: int
    total: int


class ShowAsaFailoverResult(FailoverHeader, total=False):
    """Failover settings, optional peer data, and logical update counters."""

    unit_poll_frequency_seconds: int
    unit_poll_holdtime_seconds: int
    unit_poll_frequency_ms: int
    unit_poll_holdtime_ms: int
    interface_poll_frequency_seconds: int
    interface_poll_holdtime_seconds: int
    interface_poll_frequency_ms: int
    interface_poll_holdtime_ms: int
    group_last_failover: dict[GroupId, str]
    this_host: AsaHost
    other_host: AsaHost
    stateful_link_name: str
    stateful_link_interface: str
    stateful_link_status: str
    receive_queue: Queue
    transmit_queue: Queue


_HEADER = (
    (r"Failover unit (\S+)", ("failover_unit",)),
    (
        r"Failover LAN Interface:\s+(\S+) (\S+) \((.+)\)",
        ("lan_interface_name", "lan_interface_id", "lan_interface_status"),
    ),
    (r"Reconnect timeout (\S+)", ("reconnect_timeout",)),
    (r"Interface Policy (\d+)", ("interface_policy",)),
    (
        r"Monitored Interfaces (\d+) of (\d+) maximum",
        ("monitored_interfaces", "max_monitored_interfaces"),
    ),
    (r"failover replication (.+)", ("failover_replication",)),
    (r"Version: Ours (.+?), Mate (.+)", ("version_ours", "version_mate")),
    (r"Serial Number: Ours (\S+), Mate (\S+)", ("serial_ours", "serial_mate")),
    (r"Last Failover at: (.+)", ("last_failover",)),
)
_POLL = re.compile(
    r"(Unit|Interface) Poll frequency (\d+) (milliseconds|seconds)"
    r"(?:, holdtime (\d+) (milliseconds|seconds))?"
)
_HOST = re.compile(r"(This|Other) host: (\S+)(?: - (.+))?")
_SLOT = re.compile(
    r"slot (\d+): (\S+) (?:hw/sw )?rev \((?:(N/A|[^/]*)/)?(.*?)\)\s+status \((.+)\)"
)
_INTERFACE = re.compile(
    r"(?:(\S+) )?Interface (\S+) \(([^)]+)\): (.+?)(?: \(([^)]+)\))?"
)


def _put(fields: dict, key: str, value: object, line: str) -> None:
    if key in fields:
        raise ValueError(f"Repeated failover value: {line}")
    if not isinstance(value, str) or not is_placeholder(value):
        fields[key] = value


def _header(fields: dict, line: str, os: OS) -> None:
    if m := _POLL.fullmatch(line):
        for label, index in (("frequency", 2), ("holdtime", 4)):
            if m[index]:
                units = "_ms" if m[index + 1] == "milliseconds" else "_seconds"
                key = f"{m[1].lower()}_poll_{label}"
                _put(
                    fields,
                    key + units,
                    int(m[index]),
                    line,
                )
        return
    if m := re.fullmatch(r"Group (\d+) last failover at: (.+)", line):
        _put(fields.setdefault("group_last_failover", {}), m[1], m[2], line)
        return
    for pattern, keys in _HEADER:
        if m := re.fullmatch(pattern, line):
            _header_values(fields, keys, m, os)
            return
    if line not in {
        "Failover LAN Interface: not Configured",
        "MAC Address Move Notification Interval not set",
    }:
        raise ValueError(f"Invalid failover header: {line}")


def _header_values(
    fields: dict, keys: tuple[str, ...], m: re.Match[str], os: OS
) -> None:
    for key, value in zip(keys, m.groups(), strict=True):
        if key == "lan_interface_id":
            value = canonical_interface_name(value, os=os)
        numeric = key in {
            "interface_policy",
            "monitored_interfaces",
            "max_monitored_interfaces",
        }
        _put(fields, key, int(value) if numeric else value, m[0])


def _interface(host: dict, m: re.Match[str], os: OS) -> None:
    context, name, address, status, monitor = m.groups()
    entries = (
        host.setdefault("contexts", {}).setdefault(context, {})
        if context
        else host.setdefault("interfaces", {})
    )
    values = {}
    if not is_placeholder(address):
        values["ip_address"] = address
    if not is_placeholder(status):
        values["status"] = status
    if monitor and not is_placeholder(monitor):
        values["monitored"] = monitor
    _put(entries, canonical_interface_name(name, os=os), values, m[0])


def _slot(host: dict, line: str) -> dict:
    if m := _SLOT.fullmatch(line):
        slot = {"model": m[2], "status": m[5]}
        if m[3] and not is_placeholder(m[3]):
            slot["hw_rev"] = m[3]
        if not is_placeholder(m[4]):
            slot["sw_rev"] = m[4]
    elif m := re.fullmatch(r"slot (\d+): (empty)", line):
        slot = {"status": m[2]}
    else:
        raise ValueError(f"Invalid slot: {line}")
    _put(host.setdefault("slots", {}), m[1], slot, line)
    return slot


def _host(header: re.Match[str], rows: list[str], os: OS) -> dict:
    host: dict = {"role": header[2]}
    if header[3]:
        host["state"] = header[3]
    active = host
    slot = None
    for line in rows:
        if m := re.fullmatch(r"Group (\d+) State: (.+)", line):
            active = {"state": m[2]}
            _put(host.setdefault("groups", {}), m[1], active, line)
        elif m := re.fullmatch(rf"Active time: ({NUMBER}) \(sec\)", line):
            if not is_unset(m[1]):
                _put(active, "active_time_seconds", int(m[1]), line)
        elif line.startswith("slot "):
            slot = _slot(host, line)
        elif m := _INTERFACE.fullmatch(line):
            _interface(host, m, os)
        elif slot and (
            m := re.fullmatch(r"([^,]+), (\S+), ([^,]+)(?:, \((.+)\))?", line)
        ):
            _put(slot, "application", m[1], line)
            slot.update(application_version=m[2], application_status=m[3])
            if m[4]:
                slot["monitored"] = m[4]
        else:
            raise ValueError(f"Invalid failover host row: {line}")
    return host


def _statistics(fields: dict, line: str, os: OS) -> None:
    if " ".join(line.split()) in {
        "Stateful Obj xmit xerr rcv rerr",
        "Logical Update Queue Information",
        "Cur Max Total",
    }:
        return
    if m := re.fullmatch(r"Link\s*:\s*(\S+) (\S+) \((.+)\)", line):
        _put(fields, "stateful_link_name", m[1], line)
        fields.update(
            stateful_link_interface=canonical_interface_name(m[2], os=os),
            stateful_link_status=m[3],
        )
    elif m := re.fullmatch(r"(Recv|Xmit) Q:\s+(\d+)\s+(\d+)\s+(\d+)", line):
        key = "receive_queue" if m[1] == "Recv" else "transmit_queue"
        _put(
            fields,
            key,
            Queue(current=int(m[2]), maximum=int(m[3]), total=int(m[4])),
            line,
        )
    elif m := re.fullmatch(r"(.+?)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)", line):
        stats = StatefulObjectStats(
            xmit=int(m[2]), xerr=int(m[3]), rcv=int(m[4]), rerr=int(m[5])
        )
        _put(fields.setdefault("stateful_failover_stats", {}), m[1], stats, line)
    else:
        raise ValueError(f"Invalid failover statistics row: {line}")


@register(OS.CISCO_FTD, "show failover")
class ShowFailoverParser(
    BaseParser["ShowFailoverResult", "ShowFailoverResultWithNulls"]
):
    """Parser for 'show failover' command on Cisco FTD.

    Parses failover configuration, unit status, interface health,
    and stateful failover statistics.
    """

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.REDUNDANCY})

    _FAILOVER_STATE_RE = re.compile(r"^Failover\s+(On|Off)\s*$", re.IGNORECASE)
    _FAILOVER_UNIT_RE = re.compile(r"^Failover unit\s+(\S+)\s*$", re.IGNORECASE)
    _LAN_INTF_RE = re.compile(
        r"^Failover LAN Interface:\s+(\S+)\s+(\S+)\s+\((\w+)\)\s*$"
    )
    _RECONNECT_RE = re.compile(r"^Reconnect timeout\s+(\S+)\s*$")
    _UNIT_POLL_RE = re.compile(
        r"^Unit Poll frequency\s+(\d+)\s+seconds,"
        r"\s+holdtime\s+(\d+)\s+seconds"
    )
    _INTF_POLL_RE = re.compile(
        r"^Interface Poll frequency\s+(\d+)\s+seconds,"
        r"\s+holdtime\s+(\d+)\s+seconds"
    )
    _INTF_POLICY_RE = re.compile(r"^Interface Policy\s+(\d+)\s*$")
    _MONITORED_RE = re.compile(r"^Monitored Interfaces\s+(\d+)\s+of\s+(\d+)\s+maximum")
    _REPLICATION_RE = re.compile(r"^failover replication\s+(\S+)\s*$")
    _VERSION_RE = re.compile(r"^Version:\s+Ours\s+(.+?),\s+Mate\s+(.+?)\s*$")
    _SERIAL_RE = re.compile(r"^Serial Number:\s+Ours\s+(\S+),\s+Mate\s+(\S+)\s*$")
    _LAST_FAILOVER_RE = re.compile(r"^Last Failover at:\s+(.+?)\s*$")
    _HOST_RE = re.compile(r"^\s+(This host|Other host):\s+(\S+)\s+-\s+(.+?)\s*$")
    _ACTIVE_TIME_RE = re.compile(r"^\s+Active time:\s+(\d+)\s+\(sec\)\s*$")
    _SLOT_RE = re.compile(
        r"^\s+slot\s+(\d+):\s+(\S+)\s+hw/sw rev\s+"
        r"\(([^/]+)/(.+?)\)\s+status\s+\((.+?)\)\s*$"
    )
    _SLOT_SIMPLE_RE = re.compile(
        r"^\s+slot\s+(\d+):\s+(\S+)\s+rev\s+"
        r"\(([^)]+)\)\s+status\s+\((.+?)\)\s*$"
    )
    _INTERFACE_RE = re.compile(
        r"^\s+Interface\s+(\S+)\s+\(([^)]+)\):\s+"
        r"(\S+(?:\s+\S+)?)\s+\(([^)]+)\)\s*$"
    )
    _STATEFUL_OBJ_RE = re.compile(r"^\s+(.+?)\s{2,}(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$")

    # Maps regex patterns to handler callables for header parsing.
    # Each handler receives the match object and the result dict.
    _HEADER_HANDLERS: ClassVar[list[tuple[str, str]]] = [
        ("_FAILOVER_STATE_RE", "_handle_failover_state"),
        ("_FAILOVER_UNIT_RE", "_handle_failover_unit"),
        ("_LAN_INTF_RE", "_handle_lan_interface"),
        ("_RECONNECT_RE", "_handle_reconnect"),
        ("_UNIT_POLL_RE", "_handle_unit_poll"),
        ("_INTF_POLL_RE", "_handle_intf_poll"),
        ("_INTF_POLICY_RE", "_handle_intf_policy"),
        ("_MONITORED_RE", "_handle_monitored"),
        ("_REPLICATION_RE", "_handle_replication"),
        ("_VERSION_RE", "_handle_version"),
        ("_SERIAL_RE", "_handle_serial"),
        ("_LAST_FAILOVER_RE", "_handle_last_failover"),
    ]

    @classmethod
    def _handle_failover_state(
        cls, m: re.Match[str], result: dict[str, object]
    ) -> None:
        result["failover_enabled"] = m.group(1).lower() == "on"

    @classmethod
    def _handle_failover_unit(cls, m: re.Match[str], result: dict[str, object]) -> None:
        result["failover_unit"] = m.group(1)

    @classmethod
    def _handle_lan_interface(cls, m: re.Match[str], result: dict[str, object]) -> None:
        result["lan_interface_name"] = m.group(1)
        result["lan_interface_id"] = m.group(2)
        result["lan_interface_status"] = m.group(3)

    @classmethod
    def _handle_reconnect(cls, m: re.Match[str], result: dict[str, object]) -> None:
        result["reconnect_timeout"] = m.group(1)

    @classmethod
    def _handle_unit_poll(cls, m: re.Match[str], result: dict[str, object]) -> None:
        result["unit_poll_frequency"] = int(m.group(1))
        result["unit_poll_holdtime"] = int(m.group(2))

    @classmethod
    def _handle_intf_poll(cls, m: re.Match[str], result: dict[str, object]) -> None:
        result["interface_poll_frequency"] = int(m.group(1))
        result["interface_poll_holdtime"] = int(m.group(2))

    @classmethod
    def _handle_intf_policy(cls, m: re.Match[str], result: dict[str, object]) -> None:
        result["interface_policy"] = int(m.group(1))

    @classmethod
    def _handle_monitored(cls, m: re.Match[str], result: dict[str, object]) -> None:
        result["monitored_interfaces"] = int(m.group(1))
        result["max_monitored_interfaces"] = int(m.group(2))

    @classmethod
    def _handle_replication(cls, m: re.Match[str], result: dict[str, object]) -> None:
        result["failover_replication"] = m.group(1)

    @classmethod
    def _handle_version(cls, m: re.Match[str], result: dict[str, object]) -> None:
        result["version_ours"] = m.group(1)
        result["version_mate"] = m.group(2)

    @classmethod
    def _handle_serial(cls, m: re.Match[str], result: dict[str, object]) -> None:
        result["serial_ours"] = m.group(1)
        result["serial_mate"] = m.group(2)

    @classmethod
    def _handle_last_failover(cls, m: re.Match[str], result: dict[str, object]) -> None:
        result["last_failover"] = m.group(1)

    @classmethod
    def _parse_header(cls, lines: list[str]) -> dict[str, object]:
        """Parse the top-level failover configuration header."""
        result: dict[str, object] = {}

        handlers = [
            (getattr(cls, pat_name), getattr(cls, handler_name))
            for pat_name, handler_name in cls._HEADER_HANDLERS
        ]

        for line in lines:
            for pattern, handler in handlers:
                if m := pattern.match(line):
                    handler(m, result)
                    break

        return result

    @classmethod
    def _parse_host_section(
        cls, lines: list[str], start_idx: int
    ) -> tuple[HostInfo, int]:
        """Parse a host section (This host or Other host).

        Returns the parsed HostInfo and the index after this section.
        """
        host_match = cls._HOST_RE.match(lines[start_idx])
        if not host_match:
            msg = f"Expected host header at line {start_idx}"
            raise ValueError(msg)

        role = host_match.group(2)
        state = host_match.group(3).strip()
        host_info = HostInfo(role=role, state=state)

        idx = start_idx + 1
        while idx < len(lines):
            line = lines[idx]

            # Stop at the next host section or non-indented section
            if cls._HOST_RE.match(line):
                break
            if line.strip() and not line[0].isspace():
                break

            if m := cls._ACTIVE_TIME_RE.match(line):
                host_info["active_time"] = int(m.group(1))
            elif m := cls._SLOT_RE.match(line):
                host_info.setdefault("slots", {})[m.group(1)] = SlotEntry(
                    model=m.group(2),
                    hw_rev=m.group(3),
                    sw_rev=m.group(4),
                    status=m.group(5),
                )
            elif m := cls._SLOT_SIMPLE_RE.match(line):
                host_info.setdefault("slots", {})[m.group(1)] = SlotEntry(
                    model=m.group(2),
                    sw_rev=m.group(3),
                    status=m.group(4),
                )
            elif m := cls._INTERFACE_RE.match(line):
                host_info.setdefault("interfaces", {})[m.group(1)] = InterfaceEntry(
                    ip_address=m.group(2),
                    status=m.group(3),
                    monitored=m.group(4),
                )

            idx += 1

        return host_info, idx

    @classmethod
    def _parse_stateful_stats(
        cls, lines: list[str], start_idx: int
    ) -> dict[str, StatefulObjectStats]:
        """Parse stateful failover logical update statistics."""
        stats: dict[str, StatefulObjectStats] = {}

        for idx in range(start_idx, len(lines)):
            line = lines[idx]
            if m := cls._STATEFUL_OBJ_RE.match(line):
                obj_name = m.group(1).strip()
                # Skip the header row
                if obj_name.lower() == "stateful obj":
                    continue
                stats[obj_name] = StatefulObjectStats(
                    xmit=int(m.group(2)),
                    xerr=int(m.group(3)),
                    rcv=int(m.group(4)),
                    rerr=int(m.group(5)),
                )

        return stats

    @classmethod
    def parse(cls, output: str) -> ShowFailoverResult:
        """Keep the released FTD schema, including both host sections."""
        result = _parse(output, cls.os)
        if "this_host" not in result or "other_host" not in result:
            raise ValueError("Missing failover host")
        return cast(ShowFailoverResult, result)


def _parse(output: str, os: OS) -> dict:
    asa = os is OS.CISCO_ASA
    rows = cli_lines(output) if asa else output.splitlines()
    fields: dict = {} if asa else ShowFailoverParser._parse_header(rows)
    if asa:
        if not rows or rows[0].lower() not in {"failover on", "failover off"}:
            raise ValueError(f"Invalid failover state: {rows[:1]}")
        fields["failover_enabled"] = rows.pop(0).lower() == "failover on"
    if "failover_enabled" not in fields:
        raise ValueError("Missing failover state")
    _parse_hosts(rows, fields, os)
    for i, line in enumerate(rows):
        if "Stateful Failover Logical Update Statistics" in line:
            if asa:
                for row in rows[i + 1 :]:
                    _statistics(fields, row, os)
            elif stats := ShowFailoverParser._parse_stateful_stats(rows, i + 1):
                fields["stateful_failover_stats"] = stats
            break
    return fields


def _parse_hosts(rows: list[str], fields: dict, os: OS) -> None:
    asa = os is OS.CISCO_ASA
    header = _HOST if asa else ShowFailoverParser._HOST_RE
    i = 0
    while i < len(rows):
        line = rows[i]
        if asa and line == "Stateful Failover Logical Update Statistics":
            break
        if m := header.fullmatch(line):
            key = m[1].split()[0].lower() + "_host"
            if asa:
                start = i
                i += 1
                while (
                    i < len(rows)
                    and not _HOST.fullmatch(rows[i])
                    and rows[i] != "Stateful Failover Logical Update Statistics"
                ):
                    i += 1
                _put(fields, key, _host(m, rows[start + 1 : i], os), line)
            else:
                fields[key], i = ShowFailoverParser._parse_host_section(rows, i)
        else:
            if asa:
                _header(fields, line, os)
            i += 1


@register(OS.CISCO_ASA, "show failover")
class ShowAsaFailoverParser(
    BaseParser[ShowAsaFailoverResult, "ShowAsaFailoverResultWithNulls"]
):
    """ASA failover status including groups and logical update queues."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.REDUNDANCY})

    @classmethod
    def parse(cls, output: str) -> ShowAsaFailoverResult:
        """Read both enabled and disabled failover output."""
        return cast(ShowAsaFailoverResult, _parse(output, cls.os))
