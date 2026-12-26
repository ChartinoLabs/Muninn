"""Parse IOS-XE QFP PMD interface state and configuration."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._cli import NUMBER
from ._fields import (
    add,
    blocks,
    cli_lines,
    counter_value,
    is_placeholder,
    named_blocks,
    read_fields,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_datapath_pmd_ifdev import (  # noqa: E501
        ShowQfpDatapathPmdIfdevResultWithNulls,
    )


PortNumber = Annotated[str, SchemaDoc("PMD port number.")]
QueueId = Annotated[str, SchemaDoc("Descriptor queue number.")]


class StateInformation(TypedDict, total=False):
    """Port identity, state transitions, and event counts."""

    bind_name: str
    driver: str
    mac_address: str
    device: str
    cio_state: str
    if_type: int
    uidb_index: int
    module_id: int
    flags: str
    cio_enable: int
    cio_disable: int
    tx_drain: bool | str
    vdev_pause: str
    admin_state: str
    oper_state: str
    link_state_changes_up: int
    link_state_changes_down: int
    remove: int
    reset: int
    link_up: int
    link_down: int
    bond_del: int
    unknown: int
    vdev_remove_pending: int
    attach_attempts: int


class Configuration(TypedDict, total=False):
    """Port configuration and descriptor counts by queue."""

    promiscuous_admin: str
    promiscuous_override: str
    promiscuous_multicast: str
    mtu_config: int
    mtu_current: int
    mtu_min: int
    mtu_max: int
    trans_vlan: int
    map_qid_num: int
    map_qid_id: int
    rx_ring_size: int
    tx_ring_size: int
    rx_active_q_num: int
    rx_total_q_num: int
    rx_cio_q_num: int
    rx_desc_num: dict[QueueId, int]
    tx_q_num: int
    tx_desc_num: dict[QueueId, int]
    num_vlans: int


class PmdPort(TypedDict):
    """PMD interface and its reported sections."""

    name: str
    state_information: NotRequired[StateInformation]
    attributes: NotRequired[list[str]]
    configuration: NotRequired[Configuration]


class ShowQfpDatapathPmdIfdevResult(TypedDict):
    """Interface details by PMD port number."""

    ports: dict[PortNumber, PmdPort]


_STATE = {
    "Bind name": "bind_name",
    "Driver": "driver",
    "MAC Address": "mac_address",
    "Device": "device",
    "Tx_Drain": "tx_drain",
    "Vdev Pause": "vdev_pause",
    "Admin State": "admin_state",
    "Oper State": "oper_state",
    "Vdev Rmv Pendng": "vdev_remove_pending",
    "Attach Attempts": "attach_attempts",
}
_EVENTS = (
    (
        r"CIO State\s*:\s*([^,]+), if_type ([^,]+), uidb_index ([^,]+), "
        r"module_id ([^,]+), flags (\S+)",
        ("cio_state", "if_type", "uidb_index", "module_id", "flags"),
    ),
    (r"CIO Events\s*:\s*Enable ([^,]+), Disable (.+)", ("cio_enable", "cio_disable")),
    (
        r"Link state chg\s*:\s*Up ([^,]+), Down (.+)",
        ("link_state_changes_up", "link_state_changes_down"),
    ),
    (
        r"Events\s*:\s*Remove ([^,]+), Reset ([^,]+), Link up ([^,]+), Link dn (.+)",
        ("remove", "reset", "link_up", "link_down"),
    ),
    (r"Events\s*:\s*Bond del ([^,]+), Unknown (.+)", ("bond_del", "unknown")),
)
_CONFIG = {
    "MTU config": "mtu_config",
    "Trans VLAN": "trans_vlan",
    "Map QID Num": "map_qid_num",
    "Map QID Id": "map_qid_id",
    "Rx ring size": "rx_ring_size",
    "Tx ring size": "tx_ring_size",
    "Rx Active Q Num": "rx_active_q_num",
    "Rx Total Q Num": "rx_total_q_num",
    "Rx CIO Q Num": "rx_cio_q_num",
    "Tx Q Num": "tx_q_num",
    "Num VLANs": "num_vlans",
}
_SETTINGS = (
    (
        r"Promiscuous\s*:\s*Admin ([^,]+), Override ([^,]+), Multicast (.+)",
        ("promiscuous_admin", "promiscuous_override", "promiscuous_multicast"),
    ),
    (
        rf"cur/min/max\s*:\s*({NUMBER})/({NUMBER})/({NUMBER})",
        ("mtu_current", "mtu_min", "mtu_max"),
    ),
)


def _add_fields(
    data: dict[str, object],
    line: str,
    labels: dict[str, str],
    integers: set[str],
    patterns: tuple[tuple[str, tuple[str, ...]], ...],
) -> None:
    # Keep placeholders until duplicate fields have been checked.
    normalized = " ".join(line.split())
    for pattern, keys in patterns:
        if match := re.fullmatch(pattern, normalized):
            for key, value in zip(keys, match.groups(), strict=True):
                if is_placeholder(value):
                    add(data, key, None, line)
                elif key in {"cio_state", "flags"} or key.startswith("promiscuous_"):
                    add(data, key, value, line)
                else:
                    add(data, key, counter_value(value, line), line)
            return
    fields = read_fields([line], labels, integers, strict=True)
    key = labels[normalized.partition(":")[0].strip()]
    add(data, key, fields.get(key), line)


def _state(lines: list[str]) -> StateInformation:
    state: dict[str, object] = {}
    for line in lines:
        _add_fields(
            state, line, _STATE, {"vdev_remove_pending", "attach_attempts"}, _EVENTS
        )
    drain = str(state.get("tx_drain", "")).lower()
    if drain in {"true", "false"}:
        state["tx_drain"] = drain == "true"
    return cast(StateInformation, {k: v for k, v in state.items() if v is not None})


def _configuration(lines: list[str]) -> Configuration:
    config: dict[str, object] = {}
    descriptors: dict[str, dict[str, int]] = {}
    current = None
    seen: set[str] = set()
    for line in lines:
        if heading := re.fullmatch(r"(Rx|Tx) Desc Num", line):
            current = {}
            seen.clear()
            add(descriptors, heading[1].lower() + "_desc_num", current, line)
        elif queue := re.fullmatch(r"Queue\s+(\d+)\s*:\s*(.*)", line):
            if current is None or queue[1] in seen:
                raise ValueError(f"Unexpected or duplicate queue: {line}")
            seen.add(queue[1])
            if (count := counter_value(queue[2], line)) is not None:
                current[queue[1]] = count
        else:
            current = None
            _add_fields(config, line, _CONFIG, set(_CONFIG.values()), _SETTINGS)
    return {**{k: v for k, v in config.items() if v is not None}, **descriptors}


def _port(name: str, lines: list[str]) -> PmdPort:
    port = PmdPort(name=canonical_interface_name(name, os=OS.CISCO_IOSXE))
    sections = named_blocks(
        lines, re.compile(r"(State Information|Attributes|Configuration)")
    )
    if "State Information" in sections:
        port["state_information"] = _state(sections["State Information"])
    if "Attributes" in sections:
        attributes = sections["Attributes"]
        for attr in attributes:
            if not re.fullmatch(r"[A-Z][A-Z0-9_]*", attr):
                raise ValueError(f"Invalid port attribute: {attr}")
        port["attributes"] = attributes
    if "Configuration" in sections:
        port["configuration"] = _configuration(sections["Configuration"])
    return port


@register(OS.CISCO_IOSXE, "show platform hardware qfp active datapath pmd ifdev")
class ShowQfpDatapathPmdIfdevParser(
    BaseParser[ShowQfpDatapathPmdIfdevResult, "ShowQfpDatapathPmdIfdevResultWithNulls"]
):
    """Parse QFP PMD interface state and configuration."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpDatapathPmdIfdevResult:
        """Read PMD interface state and configuration from the CLI output."""
        ports: dict[str, PmdPort] = {}
        for header, lines in blocks(
            cli_lines(output), r"Port#(\d+)\s+-\s+Name:\s*(\S+)"
        ):
            add(ports, header[1], _port(header[2], lines), header[0])
        if not ports:
            raise ValueError("Missing PMD ports")
        return {"ports": ports}
