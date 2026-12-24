"""Parse IOS-XR show isis [instance <instance>] protocol."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.cisco_iosxr._isis_overload import OverloadBit, overload_detail
from muninn.registry import register
from muninn.schema import (
    AddressFamily,
    InterfaceName,
    IsisInstance,
    SchemaDoc,
    VrfNameOrDefault,
)
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_isis_protocol import ResultWithNulls

LevelNumber = Annotated[str, SchemaDoc("IS-IS level number, such as `1` or `2`.")]
LevelName = Annotated[str, SchemaDoc("IS-IS level, such as `Level-2`.")]
LspLevel = Annotated[
    str, SchemaDoc("IS-IS level label, either `level-1` or `level-2`.")
]


class Level(TypedDict, total=False):
    """Topology level settings."""

    metric_style_generate: str
    metric_style_accept: str
    metric: int
    ispf_status: str


class Topology(TypedDict, total=False):
    """Address-family configuration."""

    rib_connected: bool
    levels: dict[LevelNumber, Level]
    redistributed_protocols: list[str]
    distance: int
    advertise_passive_only: str
    default_route_active_since: str


class Interface(TypedDict):
    """Operational and configured interface states."""

    running_state: str
    config_state: str


class Router(TypedDict, total=False):
    """IS-IS protocol settings."""

    system_id: str
    system_id_status: str
    instance_id: str
    is_levels: str
    manual_area_addresses: list[str]
    routing_area_addresses: list[str]
    lsp_mtu: int
    lsp_full: dict[LspLevel, str]
    non_stop_forwarding: str
    most_recent_startup_mode: str
    te_connection_status: str
    xtc_connection_status: str
    overload_bit: str
    overload_bit_levels: dict[LevelName, OverloadBit]
    maximum_metric: str
    topologies: dict[AddressFamily, Topology]
    srlb_allocated: bool
    srgb_allocated: bool
    srlb_start: int
    srlb_end: int
    srgb_start: int
    srgb_end: int
    interfaces: dict[InterfaceName, Interface]


class Result(TypedDict):
    """Routers by VRF and instance name."""

    vrfs: dict[VrfNameOrDefault, dict[IsisInstance, Router]]


def _setting(router: Router, line: str) -> None:
    label, _, value = line.partition(":")
    value = value.strip()
    key = label.lower().replace(" ", "_").replace("-", "_")
    if not value:
        return
    if label == "System Id":
        system, _, status = value.partition(" (")
        router["system_id"] = system
        if status:
            router["system_id_status"] = status.removesuffix(")")
    elif label == "LSP Full":
        router["lsp_full"] = dict(item.split(": ", 1) for item in value.split(", "))
    elif label.startswith("Overload Bit Level-"):
        levels = router.setdefault("overload_bit_levels", {})
        levels[label.split()[-1]] = OverloadBit(status=value)
    elif label == "LSP MTU":
        router["lsp_mtu"] = int(value)
    elif key in {
        "instance_id",
        "is_levels",
        "non_stop_forwarding",
        "most_recent_startup_mode",
        "te_connection_status",
        "xtc_connection_status",
        "overload_bit",
        "maximum_metric",
    }:
        cast(dict[str, str], router)[key] = value


def _attributes(router: Router, lines: list[str]) -> None:
    areas = None
    for line in lines:
        overload = list(router.get("overload_bit_levels", {}).values())
        if overload and overload_detail(overload[-1], line):
            continue
        if line == "Manual area address(es):":
            areas = router.setdefault("manual_area_addresses", [])
        elif line == "Routing for area address(es):":
            areas = router.setdefault("routing_area_addresses", [])
        elif areas is not None and re.fullmatch(r"[\da-fA-F]+(?:\.[\da-fA-F]+)+", line):
            areas.append(line)
        elif m := re.fullmatch(
            r"(SRLB|SRGB) (not allocated|allocated: (\d+) - (\d+))", line
        ):
            prefix = m[1].lower()
            fields = cast(dict[str, int | bool], router)
            fields[prefix + "_allocated"] = bool(m[3])
            if m[3]:
                fields[prefix + "_start"] = int(m[3])
                fields[prefix + "_end"] = int(m[4])
        elif m := re.fullmatch(r"(\S+) is (.+) \((.+) in configuration\)", line):
            name = canonical_interface_name(m[1], os=OS.CISCO_IOSXR)
            router.setdefault("interfaces", {})[name] = Interface(
                running_state=m[2], config_state=m[3]
            )
        else:
            _setting(router, line)


def _topology_field(topology: Topology, line: str) -> None:
    if line == "Rib connected":
        topology["rib_connected"] = True
    elif line == "No protocols redistributed":
        topology["redistributed_protocols"] = []
    elif line.startswith("Distance: "):
        topology["distance"] = int(line.split()[-1])
    elif line.startswith("Advertise Passive Interface Prefixes Only: "):
        topology["advertise_passive_only"] = line.split(": ", 1)[1]
    elif line.startswith("Originating default route active since "):
        topology["default_route_active_since"] = line.removeprefix(
            "Originating default route active since "
        )


def _topologies(router: Router, lines: list[str]) -> None:
    topology = None
    level = None
    for line in lines:
        if m := re.fullmatch(r"(IPv[46] .+?)(?: VRF .+)?", line):
            topology = router.setdefault("topologies", {}).setdefault(m[1], {})
            level = None
        elif topology is not None:
            if m := re.fullmatch(r"Level-(\d+)", line):
                level = topology.setdefault("levels", {}).setdefault(m[1], {})
            elif level is not None and line.startswith("Metric: "):
                level["metric"] = int(line[8:])
            elif level is not None and line.startswith("ISPF status: "):
                level["ispf_status"] = line[13:]
            elif level is not None and line.startswith(
                "Metric style (generate/accept): "
            ):
                level["metric_style_generate"], level["metric_style_accept"] = (
                    line.split(": ", 1)[1].split("/")
                )
            else:
                _topology_field(topology, line)


@register(
    OS.CISCO_IOSXR,
    r"show isis(?: instance (?P<instance>\S+))? protocol",
    doc_template="show isis [instance <instance>] protocol",
)
class ShowIsisProtocolParser(BaseParser[Result, "ResultWithNulls"]):
    """Read show isis [instance <instance>] protocol."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.ROUTING, ParserTag.ISIS}
    )

    @classmethod
    def parse(cls, output: str) -> Result:
        """Parse the command output."""
        result = Result(vrfs={})
        for block in re.split(r"(?m)^[ \t]*IS-IS Router: +", output)[1:]:
            name, *lines = map(str.strip, block.splitlines())
            vrf = next(
                (line[13:] for line in lines if line.startswith("VRF context: ")),
                "default",
            )
            router: Router = {}
            _attributes(router, lines)
            _topologies(router, lines)
            instances = result["vrfs"].setdefault(vrf, {})
            if not router or name in instances:
                raise ValueError(f"Invalid IS-IS router {name}")
            instances[name] = router
        if not result["vrfs"]:
            raise ValueError("Missing IS-IS router")
        return result
