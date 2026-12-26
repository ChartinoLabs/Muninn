"""Parse IOS-XE show controllers ethernet-controller <interface> link-status output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ethernet_controller import (
    Diagnostic,
    controller_lines,
    diagnostic,
)
from muninn.parsers.iosxe._fields import (
    add,
    counter_value,
    is_placeholder,
)
from muninn.parsers.iosxe._switching_ports import PORT_ARGUMENT
from muninn.patterns import SEPARATOR_DASH_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_controllers_ethernet_controller_link_status import (
        ShowControllersEthernetControllerLinkStatusResultWithNulls,
    )


CounterLabel = Annotated[
    str, SchemaDoc("MIB counter label including the TX or RX direction.")
]


class PortDetails(TypedDict, total=False):
    """MPP port state."""

    link_state: int | str
    pcs_status: int | str
    high_ber: int | str
    get_state: str


class Autoneg(TypedDict, total=False):
    """MAC autonegotiation settings or status."""

    speed: str
    mode: str
    full_duplex: int | str
    sw_mode: int | str
    serdes_base: int
    mpp_port_id: int
    completed: int | str
    link_status: int | str
    rx_state: int | str
    tx_state: int | str
    cached: int | str


class Configuration(TypedDict, total=False):
    """PHY or host settings."""

    power_down: str
    autoneg: str
    duplex: str
    loopback: str
    autoneg_restart: str
    speed: str
    advt_1000base_t_eee: str
    advt_100base_tx_eee: str


class PhyStatus(TypedDict, total=False):
    """PHY link and negotiation status."""

    phy_link_status: str
    auto_neg_status: str
    speed: str
    mdix_status: str


class Retrain(TypedDict, total=False):
    """Fast retrain parameters for the local or partner port."""

    fr_mode: str
    fr_ability: str
    fr_signal_type: str
    no_of_fr_requested: int
    total_no_of_fr: int
    fr_status: str
    tx_resolution: str
    timer_resolution_ms: int
    extended_timer: str
    fr_tx_disable: str


class ShowControllersEthernetControllerLinkStatusResult(TypedDict):
    """MAC, PHY, and host link diagnostics."""

    interface: str
    if_id: int
    mpp_port_details: NotRequired[PortDetails]
    autoneg_details: NotRequired[Autoneg]
    autoneg_status: NotRequired[Autoneg]
    mib_counters: NotRequired[dict[CounterLabel, int]]
    diagnostic: NotRequired[Diagnostic]
    phy_configuration: NotRequired[Configuration]
    phy_status: NotRequired[PhyStatus]
    fast_retrain: NotRequired[Retrain]
    link_partner: NotRequired[Retrain]
    host_configuration: NotRequired[Configuration]


_SECTIONS = {
    "MPP PORT DETAILS": ("mpp_port_details", PortDetails),
    "Autoneg Details": ("autoneg_details", Autoneg),
    "Autoneg Status": ("autoneg_status", Autoneg),
    "MIB counters": ("mib_counters", None),
    "Phy Configuration :": ("phy_configuration", Configuration),
    "Phy Status :": ("phy_status", PhyStatus),
    "Host Configuration :": ("host_configuration", Configuration),
    "Fast retrain :": ("fast_retrain", Retrain),
    "Link Partner :": ("link_partner", Retrain),
}


def _settings(line: str) -> list[tuple[str, str]]:
    if row := re.fullmatch(
        r"link_state:\s*(.+?)\s+pcs_status:\s*(.+?)\s+high_ber:\s*(.+)", line
    ):
        return list(
            zip(("link_state", "pcs_status", "high_ber"), row.groups(), strict=True)
        )
    if row := re.fullmatch(r"get_state\s*=\s*(.+)", line):
        return [("get_state", row[1])]
    label, sep, value = line.rpartition(":")
    if not sep:
        raise ValueError(f"Invalid link detail: {line}")
    key = re.sub(r"[- ]+", "_", label.strip().lower())
    if key == "timer_resolution":
        return [("timer_resolution_ms", value.strip().removesuffix(" ms"))]
    return [(key, value.strip())]


def _read_row(section: dict, schema: type | None, line: str, seen: set[str]) -> None:
    if schema is None:
        label, sep, value = line.rpartition(":")
        label = label.strip()
        if not sep or not label.startswith(("TX ", "RX ")) or label in seen:
            raise ValueError(f"Invalid or repeated MIB counter: {line}")
        seen.add(label)
        if (count := counter_value(value.strip(), line)) is not None:
            section[label] = count
        return
    for key, value in _settings(line):
        kind = schema.__annotations__.get(key)
        if not kind or key in seen:
            raise ValueError(f"Unknown or repeated link detail: {line}")
        seen.add(key)
        if is_placeholder(value):
            continue
        if kind is int and not value.isdecimal():
            raise ValueError(f"Invalid number: {line}")
        section[key] = int(value) if kind is not str and value.isdecimal() else value


@register(
    OS.CISCO_IOSXE,
    r"show controllers ethernet-controller "
    rf"(?P<interface>{PORT_ARGUMENT}) link-status",
    doc_template="show controllers ethernet-controller <interface> link-status",
)
class ShowControllersEthernetControllerLinkStatusParser(
    BaseParser[
        ShowControllersEthernetControllerLinkStatusResult,
        "ShowControllersEthernetControllerLinkStatusResultWithNulls",
    ]
):
    """Parse show controllers ethernet-controller <interface> link-status."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowControllersEthernetControllerLinkStatusResult:
        """Read link-status output."""
        interface, if_id, lines = controller_lines(output)
        result: dict = {"interface": interface, "if_id": if_id}
        section = None
        schema = None
        seen: set[str] = set()
        while lines.rows:
            line = lines.rows.popleft()
            if SEPARATOR_DASH_RE.fullmatch(line):
                continue
            if re.fullmatch(r"\*+ (MAC|PHY|HOST) LINK STATUS \*+", line):
                section = None
            elif line.startswith("Port ="):
                add(result, "diagnostic", diagnostic(line), line)
                section = None
            elif line in _SECTIONS:
                key, schema = _SECTIONS[line]
                section = {}
                seen.clear()
                add(result, key, section, line)
            elif section is None:
                raise ValueError(f"Missing link section before: {line}")
            else:
                _read_row(section, schema, line, seen)
        if len(result) == 2:
            raise ValueError("Missing link status")
        return cast(ShowControllersEthernetControllerLinkStatusResult, result)
