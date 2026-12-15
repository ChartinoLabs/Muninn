"""Parse IOS-XR `show bgp all all process`."""

import re
from typing import ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.tags import ParserTag


class FamilySettings(TypedDict):
    """Settings and RIB status for a process address family."""

    dampening: NotRequired[bool]
    client_reflection: NotRequired[bool]
    dynamic_med: NotRequired[bool]
    prefix_limit_reached: NotRequired[bool]
    label_alloc_mode: NotRequired[str]
    external_distance: NotRequired[int]
    internal_distance: NotRequired[int]
    local_distance: NotRequired[int]


class ShowBgpAllAllProcessResult(TypedDict):
    """Global settings followed by address family sections."""

    router_id: str
    local_as: str
    cluster_id: NotRequired[str]
    fast_external_fallover: NotRequired[bool]
    neighbor_logging: NotRequired[bool]
    enforce_first_as: NotRequired[bool]
    default_local_preference: NotRequired[int]
    default_keepalive: NotRequired[int]
    graceful_restart: NotRequired[bool]
    restart_time: NotRequired[int]
    stale_path_timeout: NotRequired[int]
    rib_purge_timeout: NotRequired[int]
    update_delay: NotRequired[int]
    address_families: dict[str, FamilySettings]


def _enabled(value: str) -> bool:
    return value.lower().startswith("enabled")


def _family(body: str) -> FamilySettings:
    result: FamilySettings = {}
    for line in body.splitlines():
        line = line.strip()
        if line.startswith("Dampening is "):
            result["dampening"] = _enabled(line.removeprefix("Dampening is "))
        elif line.startswith("Client reflection is "):
            result["client_reflection"] = _enabled(
                line.removeprefix("Client reflection is ")
            )
        elif line.startswith("Dynamic MED is "):
            result["dynamic_med"] = _enabled(line.removeprefix("Dynamic MED is "))
        elif match := re.search(r"RIB table prefix-limit reached.*\[(Yes|No)\]", line):
            result["prefix_limit_reached"] = match[1] == "Yes"
        elif line.startswith("Label alloc mode: "):
            result["label_alloc_mode"] = line.split(": ")[1]
        elif match := re.match(
            r"Administrative Distance: external (\d+) internal (\d+) local (\d+)", line
        ):
            result["external_distance"] = int(match[1])
            result["internal_distance"] = int(match[2])
            result["local_distance"] = int(match[3])
    return result


def _parse_flags(header: str, result: ShowBgpAllAllProcessResult) -> None:
    for line in header.splitlines():
        if line.startswith("Fast external fallover "):
            result["fast_external_fallover"] = _enabled(
                line.removeprefix("Fast external fallover ")
            )
        elif line.startswith("Neighbor logging is "):
            result["neighbor_logging"] = _enabled(
                line.removeprefix("Neighbor logging is ")
            )
        elif line.startswith("Enforce first AS "):
            result["enforce_first_as"] = _enabled(
                line.removeprefix("Enforce first AS ")
            )
        elif line.startswith("Graceful restart "):
            result["graceful_restart"] = _enabled(
                line.removeprefix("Graceful restart ")
            )


@register(OS.CISCO_IOSXR, "show bgp all all process")
class ShowBgpAllAllProcessParser(BaseParser[ShowBgpAllAllProcessResult]):
    """Parse BGP process settings and per-family limits and distances."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpAllAllProcessResult:
        """Return BGP process settings and per-family limits and distances."""
        header, *sections = re.split(r"(?m)^Address family: ", output)
        values = dict(re.findall(r"(?m)^([^:\n]+): (\S+)", header))
        result: ShowBgpAllAllProcessResult = {
            "router_id": values["Router ID"],
            "local_as": values["Autonomous System"],
            "address_families": {},
        }
        if "Default Cluster ID" in values:
            result["cluster_id"] = values["Default Cluster ID"]
        if "Default local preference" in values:
            result["default_local_preference"] = int(values["Default local preference"])
        if "Default keepalive" in values:
            result["default_keepalive"] = int(values["Default keepalive"])
        if "Restart time" in values:
            result["restart_time"] = int(values["Restart time"])
        if "Stale path timeout time" in values:
            result["stale_path_timeout"] = int(values["Stale path timeout time"])
        if "RIB purge timeout time" in values:
            result["rib_purge_timeout"] = int(values["RIB purge timeout time"])
        if "Update delay" in values:
            result["update_delay"] = int(values["Update delay"])
        _parse_flags(header, result)
        for section in sections:
            name, _, body = section.partition("\n")
            name = name.strip()
            if name in result["address_families"]:
                raise ValueError(f"Duplicate BGP address family {name}")
            result["address_families"][name] = _family(body)
        return result
