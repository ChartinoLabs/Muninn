"""NX-OS BGP route flap dampening parameters."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.nxos._bgp import VRF_FAMILY
from muninn.parsers.nxos._cli import counts, insert, lines, placeholder
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc, VrfName
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.nxos.show_bgp_dampening_parameters import (
        ShowBgpDampeningParametersResultWithNulls,
    )

RouteDistinguisher = Annotated[str, SchemaDoc("BGP route distinguisher.")]


class Parameters(TypedDict, total=False):
    """Dampening settings with units only where the CLI prints them."""

    policy: str
    configured_values_in_use: bool
    half_life_time: int
    half_life_time_minutes: int
    suppress_penalty: int
    reuse_penalty: int
    max_suppress_time: int
    max_suppress_time_minutes: int
    max_suppress_penalty: int


class DistinguisherEntry(Parameters):
    """Dampening for an individual VPN."""

    rd_vrf: str


class AddressFamilyEntry(Parameters):
    """Dampening for a family or its individual route distinguishers."""

    route_distinguishers: NotRequired[dict[RouteDistinguisher, DistinguisherEntry]]


class VrfEntry(TypedDict):
    """Address families under a VRF."""

    address_families: dict[AddressFamily, AddressFamilyEntry]


class ShowBgpDampeningParametersResult(TypedDict):
    """Route flap dampening parameters by VRF."""

    vrfs: dict[VrfName, VrfEntry]


_HEADER = re.compile(
    r"Route Flap Dampening Parameters for VRF (\S+) Address family (.+):"
)
_RD = re.compile(r"Route Distinguisher:\s+(\S+)\s+\(VRF (\S+)\)")
_VALUE = re.compile(
    r"(Half-life time|Max suppress time|(?:Max suppress|Suppress|Reuse) penalty)"
    r"\s*:\s*(\S+)( mins)?"
)


def _parameter(entry: Parameters, line: str) -> None:
    if match := _VALUE.fullmatch(line):
        key = match[1].lower().replace(" ", "_").replace("-", "_")
        if match[3]:
            if not key.endswith("_time"):
                raise ValueError(f"Invalid penalty: {line}")
            key += "_minutes"
        for field, value in counts((key,), [match[2]], line).items():
            insert(cast(dict[str, object], entry), field, value, line)
    elif line == "Configured values in use:":
        insert(cast(dict[str, object], entry), "configured_values_in_use", True, line)
    elif match := re.fullmatch(r"Dampening policy configured: (.+)", line):
        if not placeholder(match[1]):
            insert(cast(dict[str, object], entry), "policy", match[1], line)
    else:
        raise ValueError(f"Invalid dampening parameter: {line}")


@register(
    OS.CISCO_NXOS,
    rf"{VRF_FAMILY} dampening parameters",
    doc_template="show bgp vrf <vrf> <address-family> dampening parameters",
)
class ShowBgpDampeningParametersParser(
    BaseParser[
        ShowBgpDampeningParametersResult, "ShowBgpDampeningParametersResultWithNulls"
    ]
):
    """Parse BGP dampening policy and configured values."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.BGP, ParserTag.ROUTING})

    @classmethod
    def parse(cls, output: str) -> ShowBgpDampeningParametersResult:
        """Scope each setting to its printed family or route distinguisher."""
        vrfs: dict[str, VrfEntry] = {}
        family: AddressFamilyEntry | None = None
        target: Parameters | None = None
        for line in lines(output, rf"{VRF_FAMILY} dampening parameters"):
            if match := _HEADER.fullmatch(line):
                vrf = vrfs.setdefault(match[1], {"address_families": {}})
                family = AddressFamilyEntry()
                insert(vrf["address_families"], match[2], family, line)
                target = family
            elif family is not None and (match := _RD.fullmatch(line)):
                rd = DistinguisherEntry(rd_vrf=match[2])
                insert(
                    family.setdefault("route_distinguishers", {}), match[1], rd, line
                )
                target = rd
            elif target is not None:
                _parameter(target, line)
            else:
                raise ValueError(f"Unexpected dampening line: {line}")
        return {"vrfs": vrfs}
