"""Parse IOS-XR `show bgp all all process`."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_bgp_all_all_process import (
        ShowBgpAllAllProcessResultWithNulls,
    )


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
    address_families: NotRequired[dict[AddressFamily, FamilySettings]]


def _enabled(line: str, prefix: str) -> bool | None:
    if not line.startswith(prefix):
        return None
    value = line.removeprefix(prefix).strip().lower()
    if value.startswith("enabled"):
        return True
    if re.match(r"(?:disabled|not enabled|not set|not configured|off|no)\b", value):
        return False
    return None


def _family(body: str) -> FamilySettings:
    result: FamilySettings = {}
    for line in body.splitlines():
        line = line.strip()
        if (enabled := _enabled(line, "Dampening is ")) is not None:
            result["dampening"] = enabled
        elif (enabled := _enabled(line, "Client reflection is ")) is not None:
            result["client_reflection"] = enabled
        elif (enabled := _enabled(line, "Dynamic MED is ")) is not None:
            result["dynamic_med"] = enabled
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
        if (enabled := _enabled(line, "Fast external fallover ")) is not None:
            result["fast_external_fallover"] = enabled
        elif (enabled := _enabled(line, "Neighbor logging is ")) is not None:
            result["neighbor_logging"] = enabled
        elif (enabled := _enabled(line, "Enforce first AS ")) is not None:
            result["enforce_first_as"] = enabled
        elif (enabled := _enabled(line, "Graceful restart ")) is not None:
            result["graceful_restart"] = enabled


@register(OS.CISCO_IOSXR, "show bgp all all process")
class ShowBgpAllAllProcessParser(
    BaseParser[ShowBgpAllAllProcessResult, "ShowBgpAllAllProcessResultWithNulls"]
):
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
            families = result.setdefault("address_families", {})
            if name in families:
                raise ValueError(f"Duplicate BGP address family {name}")
            families[name] = _family(body)
        return result
