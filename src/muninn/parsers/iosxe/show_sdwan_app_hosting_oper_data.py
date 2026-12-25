"""Parse show sdwan app-hosting oper-data on IOS-XE."""

import re
from collections import deque
from ipaddress import IPv4Address, IPv6Address
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    TypedDict,
    cast,
    get_type_hints,
    is_typeddict,
)

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import MAC_ADDRESS_COLON_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._fields import add, blocks, cli_lines
from ._sdwan import read_field, read_row
from ._sdwan_tables import cells, missing, number, unquote

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_sdwan_app_hosting_oper_data import (
        ShowSdwanAppHostingOperDataResultWithNulls,
    )


AppName = Annotated[str, SchemaDoc("Hosted application name.")]
ResourceName = Annotated[str, SchemaDoc("Resource name.")]
DeviceName = Annotated[str, SchemaDoc("Guest peripheral name, or alias if unnamed.")]
NetworkName = Annotated[str, SchemaDoc("Guest network name.")]
MacAddress = Annotated[str, SchemaDoc("Guest MAC address.")]
Timestamp = Annotated[str, SchemaDoc("Event timestamp.")]


class PackageApplication(TypedDict):
    """Application metadata in the installed package."""

    name: NotRequired[str]
    installed_version: NotRequired[str]
    description: NotRequired[str]
    type: NotRequired[str]
    owner: NotRequired[str]
    activation_allowed: NotRequired[bool]
    author: NotRequired[str]


class Signing(TypedDict):
    """Package signing information."""

    key_type: NotRequired[str]
    method: NotRequired[str]


class Licensing(TypedDict):
    """Package licensing information."""

    name: NotRequired[str]
    version: NotRequired[str]


class Package(TypedDict):
    """Installed package and application details."""

    name: NotRequired[str]
    path: NotRequired[str]
    application: NotRequired[PackageApplication]
    signing: NotRequired[Signing]
    licensing: NotRequired[Licensing]
    url_path: NotRequired[str]


class Processes(TypedDict):
    """Guest process information."""

    name: NotRequired[str]
    status: NotRequired[str]
    pid: NotRequired[int]
    uptime: NotRequired[str]
    memory: NotRequired[int]


class GuestStatus(TypedDict):
    """Detailed guest status."""

    processes: NotRequired[Processes]


class Reservation(TypedDict):
    """Reserved application resources."""

    disk: NotRequired[int]
    memory: NotRequired[int]
    cpu: NotRequired[int]
    vcpu: NotRequired[int]
    cpu_percent: NotRequired[int]


class Admission(TypedDict):
    """Resources admitted for the application."""

    state: NotRequired[str]
    disk_space: NotRequired[int]
    memory: NotRequired[int]
    cpu: NotRequired[int]
    vcpus: NotRequired[int]


class Details(TypedDict):
    """Application state, package, and resource settings."""

    state: NotRequired[str]
    package_information: NotRequired[Package]
    detailed_guest_status: NotRequired[GuestStatus]
    activated_profile_name: NotRequired[str]
    resource_reservation: NotRequired[Reservation]
    guest_interface: NotRequired[str]
    resource_admission: NotRequired[Admission]
    docker_run_opts: NotRequired[str]
    command: NotRequired[str]
    entry_point: NotRequired[str]
    health_status: NotRequired[int]
    last_health_probe_error: NotRequired[str]
    last_health_probe_output: NotRequired[str]
    pkg_run_opt: NotRequired[str]
    ieobc_mac_addr: NotRequired[str]


class CpuUtil(TypedDict):
    """CPU utilization."""

    requested_application_util: NotRequired[int]
    actual_application_util: NotRequired[int]
    cpu_state: NotRequired[str]


class MemoryUtil(TypedDict):
    """Memory utilization."""

    memory_allocation: NotRequired[int]
    memory_used: NotRequired[int]


class Utilization(TypedDict):
    """Application resource usage."""

    name: NotRequired[str]
    cpu_util: NotRequired[CpuUtil]
    memory_util: NotRequired[MemoryUtil]


class Storage(TypedDict):
    """Storage capacity and input and output counters."""

    alias: NotRequired[str]
    rd_bytes: NotRequired[int]
    rd_requests: NotRequired[int]
    errors: NotRequired[int]
    wr_bytes: NotRequired[int]
    wr_requests: NotRequired[int]
    capacity: NotRequired[int]
    available: NotRequired[int]
    used: NotRequired[int]
    usage: NotRequired[str]


class Quota(TypedDict):
    """Resource quota and available capacity."""

    quota: NotRequired[int]
    available: NotRequired[int]
    quota_unit: NotRequired[int]
    available_unit: NotRequired[int]


class Event(TypedDict):
    """Application event details."""

    severity_level: NotRequired[str]
    host_name: NotRequired[str]
    vrf_name: NotRequired[str]
    app_id: NotRequired[str]
    ev_type: NotRequired[str]
    status: NotRequired[str]
    message: NotRequired[str]
    app_state: NotRequired[str]


class NetworkCounters(TypedDict):
    """Packet, byte, and error counts for one guest network."""

    alias: NotRequired[str]
    rx_packets: NotRequired[int]
    rx_bytes: NotRequired[int]
    rx_errors: NotRequired[int]
    tx_packets: NotRequired[int]
    tx_bytes: NotRequired[int]
    tx_errors: NotRequired[int]


class Peripheral(TypedDict):
    """A guest peripheral with an optional alias."""

    type: str
    alias: NotRequired[str]


class Attachment(TypedDict):
    """Network attachment and addresses for one MAC address."""

    attached_interface: str
    ipv4_address: NotRequired[str]
    network_name: str
    ipv6_address: NotRequired[str]


class App(TypedDict):
    """Operational data for one hosted application."""

    details: NotRequired[Details]
    utilization: NotRequired[Utilization]
    network_counters: NotRequired[dict[NetworkName, NetworkCounters]]
    storage_utils: NotRequired[dict[ResourceName, Storage]]
    peripherals: NotRequired[dict[DeviceName, Peripheral]]
    attachments: NotRequired[dict[MacAddress, Attachment]]
    pkg_policy: NotRequired[str]


class Resources(TypedDict):
    """Global resource quotas by resource type and name."""

    cpu: NotRequired[dict[ResourceName, Quota]]
    memory: NotRequired[dict[ResourceName, Quota]]
    storage_device: NotRequired[dict[ResourceName, Quota]]


class ShowSdwanAppHostingOperDataResult(TypedDict):
    """Hosted applications, global quotas, notifications, and IOx status."""

    apps: NotRequired[dict[AppName, App]]
    global_resources: NotRequired[Resources]
    events: NotRequired[dict[Timestamp, Event]]
    iox_enabled: NotRequired[bool]


def _scalar(kind: type, value: str, line: str) -> str | int | bool:
    if kind is str:
        return unquote(value)
    if kind is int and value.isdecimal():
        return int(value)
    if kind is bool and value in {"true", "false"}:
        return value == "true"
    raise ValueError(f"Invalid app-hosting value: {line}")


def _property(target: dict[str, object], schema: type, line: str) -> None:
    # Each token before the leaf label names a nested CLI section.
    rest = line
    path = []
    while True:
        parts = rest.split(maxsplit=1)
        key = parts[0].replace("-", "_")
        kind = get_type_hints(schema).get(key)
        if not kind or len(parts) != 2:
            raise ValueError(f"Invalid app-hosting property: {line}")
        rest = parts[1]
        if not is_typeddict(kind):
            break
        path.append(key)
        schema = kind
    if missing(rest):
        return
    for section in path:
        target = cast(dict[str, object], target.setdefault(section, {}))
    value = _scalar(kind, rest, line)
    if key == "guest_interface":
        value = canonical_interface_name(str(value), os=OS.CISCO_IOSXE)
    add(target, key, value, line)


def _record(lines: list[str], schema: type) -> dict[str, object]:
    fields: dict[str, object] = {}
    for line in lines:
        _property(fields, schema, line)
    return fields


def _networks(rows: deque[str]) -> dict[str, NetworkCounters]:
    read_row(rows, r"RX\s+RX\s+RX\s+TX\s+TX\s+TX")
    header = read_row(
        rows, r"NAME\s+ALIAS\s+PACKETS\s+BYTES\s+ERRORS\s+PACKETS\s+BYTES\s+ERRORS"
    )
    read_row(rows, r"-{3,}")
    networks: dict[str, NetworkCounters] = {}
    while rows and not rows[0].strip().startswith(
        ("storage-utils ", "NAME ", "ATTACHED ", "pkg-policy ")
    ):
        line = rows.popleft()
        name, alias, *counts = cells(line, header[0])
        if not name or not any(counts):
            raise ValueError(f"Invalid network counters: {line}")
        values = {
            key: number(value, line)
            for key, value in zip(
                (
                    "rx_packets",
                    "rx_bytes",
                    "rx_errors",
                    "tx_packets",
                    "tx_bytes",
                    "tx_errors",
                ),
                counts,
                strict=True,
            )
            if not missing(value)
        }
        entry = cast(NetworkCounters, values)
        if not missing(alias):
            entry["alias"] = alias
        add(networks, name, entry, line)
    return networks


def _peripherals(rows: deque[str]) -> dict[str, Peripheral]:
    header = read_row(rows, r"NAME\s+TYPE\s+ALIAS")
    read_row(rows, r"-{3,}")
    devices: dict[str, Peripheral] = {}
    while rows and not rows[0].strip().startswith(("ATTACHED ", "pkg-policy ")):
        line = rows.popleft()
        name, kind, alias = cells(line, header[0])
        if not kind or (not name and missing(alias)):
            raise ValueError(f"Invalid peripheral: {line}")
        device = Peripheral(type=kind)
        if not missing(alias):
            device["alias"] = alias
        add(devices, name or alias, device, line)
    return devices


def _attachments(rows: deque[str]) -> dict[str, Attachment]:
    read_row(rows, r"ATTACHED\s+IPV4\s+NETWORK\s+IPV6")
    header = read_row(rows, r"MAC ADDRESS\s+INTERFACE\s+ADDRESS\s+NAME\s+ADDRESS")
    read_row(rows, r"-{3,}")
    entries: dict[str, Attachment] = {}
    while rows and not rows[0].strip().startswith("pkg-policy "):
        line = rows.popleft()
        mac, interface, ipv4, network, ipv6 = cells(line, header[0])
        if not MAC_ADDRESS_COLON_RE.fullmatch(mac) or not interface or not network:
            raise ValueError(f"Invalid attachment: {line}")
        entry = Attachment(
            attached_interface=canonical_interface_name(interface, os=OS.CISCO_IOSXE),
            network_name=network,
        )
        try:
            if not missing(ipv4):
                IPv4Address(ipv4)
                entry["ipv4_address"] = ipv4
            if not missing(ipv6):
                IPv6Address(ipv6)
                entry["ipv6_address"] = ipv6
        except ValueError as exc:
            raise ValueError(f"Invalid attachment: {line}") from exc
        add(entries, mac, entry, line)
    return entries


def _app(body: list[str]) -> App:
    # Keep the blank NAME column in the peripheral table.
    rows = deque(body)
    properties = []
    while rows and rows[0].strip().startswith(("details ", "utilization ")):
        properties.append(rows.popleft().strip())
    app = cast(App, _record(properties, App))
    if rows and rows[0].strip().startswith("RX "):
        rows[0] = rows[0].strip()
        app["network_counters"] = _networks(rows)
    while rows and rows[0].strip().startswith("storage-utils "):
        header = read_row(rows, r"\s*storage-utils storage-util (\S+)")
        values = []
        while (
            rows
            and rows[0].startswith("  ")
            and not rows[0].strip().startswith("ATTACHED ")
        ):
            values.append(rows.popleft().strip())
        add(
            app.setdefault("storage_utils", {}),
            header[1],
            cast(Storage, _record(values, Storage)),
            header[0],
        )
    if rows and rows[0].startswith("NAME "):
        app["peripherals"] = _peripherals(rows)
    if rows and rows[0].strip().startswith("ATTACHED "):
        rows[0] = rows[0].strip()
        app["attachments"] = _attachments(rows)
    if rows:
        app["pkg_policy"] = read_field(rows, r"\s*pkg-policy")
    if rows:
        raise ValueError(f"Unexpected app data: {rows[0]}")
    return app


def _resources(lines: list[str]) -> Resources:
    resources: dict[str, dict[str, Quota]] = {}
    for header, body in blocks(lines, r"(cpu|memory|storage-device)\s+(.+)"):
        named = resources.setdefault(header[1].replace("-", "_"), {})
        add(named, unquote(header[2]), cast(Quota, _record(body, Quota)), header[0])
    return cast(Resources, resources)


def _section(
    result: ShowSdwanAppHostingOperDataResult, heading: str, body: list[str]
) -> None:
    lines = [line.strip() for line in body]
    if match := re.fullmatch(r"app (\S+)", heading):
        add(result.setdefault("apps", {}), match[1], _app(body), heading)
    elif heading == "app-resources global" and "global_resources" not in result:
        result["global_resources"] = _resources(lines)
    elif heading == "app-notifications event":
        rows = deque(lines)
        timestamp = read_field(rows, "timestamp")
        add(
            result.setdefault("events", {}),
            timestamp,
            cast(Event, _record(list(rows), Event)),
            timestamp,
        )
    elif (
        heading.startswith("app-globals ") and not lines and "iox_enabled" not in result
    ):
        value = read_row(deque([heading]), r"app-globals iox-enabled (true|false)")
        result["iox_enabled"] = value[1] == "true"
    else:
        raise ValueError(f"Unexpected app-hosting section: {heading} {lines}")


@register(OS.CISCO_IOSXE, "show sdwan app-hosting oper-data")
class ShowSdwanAppHostingOperDataParser(
    BaseParser[
        ShowSdwanAppHostingOperDataResult, "ShowSdwanAppHostingOperDataResultWithNulls"
    ]
):
    """Parse show sdwan app-hosting oper-data output."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SDWAN, ParserTag.SYSTEM}
    )

    @classmethod
    def parse(cls, output: str) -> ShowSdwanAppHostingOperDataResult:
        """Read the CLI records and reject unexpected rows."""
        result = ShowSdwanAppHostingOperDataResult()
        lines = cli_lines(output, aligned=True)
        for header, body in blocks(lines, r"app-hosting-oper-data (.+)"):
            _section(result, header[1], body)
        if not result:
            raise ValueError("Missing app-hosting operational data")
        return result
