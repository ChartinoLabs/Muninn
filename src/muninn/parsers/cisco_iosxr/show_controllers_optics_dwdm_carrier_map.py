"""Parse IOS-XR show controllers optics <port> dwdm-carrier-map."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

from ._cli_lines import Lines, check_new, placeholder
from ._optics import aligned_cells, parse_ports

if TYPE_CHECKING:
    from muninn.nulls.cisco_iosxr.show_controllers_optics_dwdm_carrier_map import (
        ShowControllersOpticsDwdmCarrierMapResultWithNulls,
    )


ItuChannel = Annotated[str, SchemaDoc("MSA ITU channel number.")]


class Carrier(TypedDict, total=False):
    """G.694.1 channel and optical parameters."""

    g_694_1_channel_number: int
    frequency_thz: float
    wavelength_nm: float


class CarrierMap(TypedDict, total=False):
    """Supported channel range and reported carriers."""

    band: str
    msa_itu_channel_range_supported: str
    channels: dict[ItuChannel, Carrier]


def _parse_port(rows: list[str]) -> CarrierMap:
    lines = Lines("\n".join(rows))
    result: CarrierMap = {}
    band = lines.take(r"DWDM Carrier Band::\s*(.+)")
    supported = lines.take(r"MSA ITU channel range supported:\s*(.+)")
    if band and not placeholder(band[1]):
        result["band"] = band[1]
    if supported and not placeholder(supported[1]):
        result["msa_itu_channel_range_supported"] = supported[1]
    lines.require("DWDM Carrier Map table")
    header = lines.require(r"ITU Ch\s+G\.694\.1\s+Frequency\s+Wavelength")[0].replace(
        "ITU Ch", "ITU-Ch"
    )
    lines.require(r"Num\s+Ch Num\s+\(THz\)\s+\(nm\)")
    channels: dict[str, Carrier] = {}
    while lines.line:
        row = lines.require(r"\d+\s+.+")[0]
        channel, number, frequency, wavelength = aligned_cells(row, header)
        check_new(channels, channel, row)
        entry: Carrier = {}
        try:
            if number and not placeholder(number):
                entry["g_694_1_channel_number"] = int(number)
            if frequency and not placeholder(frequency):
                entry["frequency_thz"] = float(frequency)
            if wavelength and not placeholder(wavelength):
                entry["wavelength_nm"] = float(wavelength)
        except ValueError as exc:
            raise ValueError(f"Invalid carrier: {row}") from exc
        channels[channel] = entry
    if not channels:
        raise ValueError("No DWDM carriers")
    result["channels"] = channels
    return result


class ShowControllersOpticsDwdmCarrierMapResult(CarrierMap, total=False):
    """DWDM carrier maps for one port or grouped by port."""

    ports: dict[InterfaceName, CarrierMap]


@register(OS.CISCO_IOSXR, "show controllers optics * dwdm-carrier-map")
@register(
    OS.CISCO_IOSXR,
    r"show controllers? optics (?P<port>\d+(?:/\d+)+) dwdm-carrier-map",
    doc_template="show controllers optics <port> dwdm-carrier-map",
)
class ShowControllersOpticsDwdmCarrierMapParser(
    BaseParser[
        ShowControllersOpticsDwdmCarrierMapResult,
        "ShowControllersOpticsDwdmCarrierMapResultWithNulls",
    ]
):
    """Parse show controllers optics <port> dwdm-carrier-map."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(cls, output: str) -> ShowControllersOpticsDwdmCarrierMapResult:
        """Read show controllers optics dwdm-carrier-map output."""
        return cast(
            ShowControllersOpticsDwdmCarrierMapResult, parse_ports(output, _parse_port)
        )
