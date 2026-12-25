"""Parse IOS-XE BGP dampening parameters for address families and VRFs."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._bgp import NUMBER, bgp_lines
from muninn.registry import register
from muninn.schema import AddressFamily, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ip_bgp_all_dampening_parameters import (
        ShowIpBgpAllDampeningParametersResultWithNulls,
    )


class Dampening(TypedDict, total=False):
    """Dampening configuration and the corresponding decay and penalty values."""

    enabled: bool
    default: bool
    half_life_minutes: int
    decay_time_seconds: int
    max_suppress_penalty: int
    max_suppress_time_minutes: int
    suppress_penalty: int
    reuse_penalty: int


class Family(Dampening):
    """Base settings and optional per-VRF settings."""

    vrfs: NotRequired[dict[VrfName, Dampening]]


class ShowIpBgpAllDampeningParametersResult(TypedDict):
    """Dampening settings by address family."""

    address_families: dict[AddressFamily, Family]


_SETTINGS = (
    re.compile(
        rf"dampening (?P<half_life_minutes>{NUMBER}) (?P<reuse_penalty>{NUMBER}) "
        rf"(?P<suppress_penalty>{NUMBER}) (?P<max_suppress_time_minutes>{NUMBER})"
        r"(?: \(DEFAULT\))?"
    ),
    re.compile(
        rf"Half-life time\s*:\s*(?P<half_life_minutes>{NUMBER}) mins\s+"
        rf"Decay Time\s*:\s*(?P<decay_time_seconds>{NUMBER}) secs"
    ),
    re.compile(
        rf"Max suppress penalty:\s*(?P<max_suppress_penalty>{NUMBER})\s+"
        rf"Max suppress time:\s*(?P<max_suppress_time_minutes>{NUMBER}) mins"
    ),
    re.compile(
        rf"Suppress penalty\s*:\s*(?P<suppress_penalty>{NUMBER})\s+"
        rf"Reuse penalty\s*:\s*(?P<reuse_penalty>{NUMBER})"
    ),
)


def _setting(entry: Dampening, line: str, vrf: str | None, seen: set[str]) -> None:
    scope = f"vrf {vrf}" if vrf else "base"
    if line == f"% dampening not enabled for {scope}" and not seen:
        entry["enabled"] = False
        seen.add(line)
        return
    for pattern in _SETTINGS:
        if match := pattern.fullmatch(line):
            if pattern.pattern in seen or entry.get("enabled") is False:
                raise ValueError(f"Conflicting dampening parameters: {line}")
            seen.add(pattern.pattern)
            if line.startswith("dampening "):
                entry["enabled"] = True
                if line.endswith("(DEFAULT)"):
                    entry["default"] = True
            values = cast(dict[str, int], entry)
            for key, value in match.groupdict().items():
                if not value.isdigit():
                    continue
                if key in values and values[key] != int(value):
                    raise ValueError(f"Conflicting dampening parameters: {line}")
                values[key] = int(value)
            return
    raise ValueError(f"Invalid dampening parameters: {line}")


@register(OS.CISCO_IOSXE, "show ip bgp all dampening parameters")
class ShowIpBgpAllDampeningParametersParser(
    BaseParser[
        ShowIpBgpAllDampeningParametersResult,
        "ShowIpBgpAllDampeningParametersResultWithNulls",
    ]
):
    """Parse BGP dampening parameters."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.BGP, ParserTag.ROUTING, ParserTag.VRF}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIpBgpAllDampeningParametersResult:
        """Group each VRF under its most recent address family."""
        families: dict[str, Family] = {}
        family: Family | None = None
        target: Dampening | None = None
        vrf = None
        seen: set[str] = set()
        for line in map(str.strip, bgp_lines(output)):
            if match := re.fullmatch(r"For address family: (.+)", line):
                if match[1] in families:
                    raise ValueError(f"Duplicate address family: {line}")
                family = families[match[1]] = {}
                vrf = None
                seen.clear()
                target = family
            elif family is not None and (
                match := re.fullmatch(r"For vrf: (\S+)", line)
            ):
                vrfs = family.setdefault("vrfs", {})
                if match[1] in vrfs:
                    raise ValueError(f"Duplicate VRF: {line}")
                vrf = match[1]
                seen.clear()
                target = vrfs[vrf] = {}
            elif target is not None:
                _setting(target, line, vrf, seen)
        if not families:
            raise ValueError("No dampening parameters found")
        return {"address_families": families}
