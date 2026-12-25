"""Parse IOS-XE show idprom interface output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._switching import reported
from muninn.patterns import INTERFACE_ARGUMENT, INTERFACE_NAME
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_idprom_interface import (
        ShowIdpromInterfaceResultWithNulls,
    )


Offset = Annotated[str, SchemaDoc("Hexadecimal SEEPROM byte offset.")]


class ShowIdpromInterfaceResult(TypedDict, total=False):
    """Single transceiver IDPROM, sometimes printed without a port name."""

    identifier: str
    extended_identifier: str
    compliance_10_40ge: str
    sonet_comp_code: str
    ge_comp_code: str
    link_length: str
    technology: str
    media: str
    speed: str
    length_9um_km: str
    length_9um: str
    length_50um_m: int
    length_62_5um_m: int
    length_copper: str
    wavelength_nm: float
    cc_base: str
    options: str
    br_max: str
    br_min: str
    diag_monitoring: str
    internally_calibrated: str
    externally_calibrated: str
    rx_power_measurement: str
    address_change: str
    cc_ext: str
    check_for_link_status: str
    flow_control_receive: str
    flow_control_send: str
    administrative_speed: str
    administrative_duplex: str
    operational_speed: str
    operational_duplex: str
    seeprom: dict[Offset, str]
    interface: str
    description: str
    transceiver_type: str
    product_identifier: str
    vendor_revision: str
    serial_number: str
    vendor_name: str
    vendor_oui: str
    clei_code: str
    cisco_part_number: str
    vendor_part_number: str
    device_state: str
    date_code: str
    connector_type: str
    encoding: str
    nominal_bitrate_class: str
    nominal_bitrate_mbps: int
    nominal_bitrate_per_channel_class: str
    nominal_bitrate_per_channel_mbps: int


_LABELS = {
    "Description": "description",
    "Transceiver Type:": "transceiver_type",
    "Product Identifier (PID)": "product_identifier",
    "Vendor Revision": "vendor_revision",
    "Serial Number (SN)": "serial_number",
    "Vendor Name": "vendor_name",
    "Vendor OUI (IEEE company ID)": "vendor_oui",
    "CLEI code": "clei_code",
    "Cisco part number": "cisco_part_number",
    "Vendor part number": "vendor_part_number",
    "Device State": "device_state",
    "Date code (yy/mm/dd)": "date_code",
    "Connector type": "connector_type",
    "Encoding": "encoding",
    "Nominal bitrate": "nominal_bitrate",
    "Nominal bitrate per channel": "nominal_bitrate_per_channel",
}


_SFP_LABELS = {
    "Identifier": "identifier",
    "Ext.Identifier": "extended_identifier",
    "Connector": "connector_type",
    "10/40GE Comp code": "compliance_10_40ge",
    "SONET Comp code": "sonet_comp_code",
    "GE Comp code": "ge_comp_code",
    "Link length": "link_length",
    "Technology": "technology",
    "Media": "media",
    "Speed": "speed",
    "Encoding": "encoding",
    "BR_Nominal": "nominal_bitrate_mbps",
    "Length(9um)-km": "length_9um_km",
    "Length(9um)": "length_9um",
    "Length(50um)": "length_50um_m",
    "Length(62.5um)": "length_62_5um_m",
    "Length(Copper)": "length_copper",
    "Vendor Name": "vendor_name",
    "Vendor Part Number": "vendor_part_number",
    "Vendor Revision": "vendor_revision",
    "Vendor Serial Number": "serial_number",
    "Wavelength": "wavelength_nm",
    "CC_BASE": "cc_base",
    "Options": "options",
    "BR, max": "br_max",
    "BR, min": "br_min",
    "Date code": "date_code",
    "Diag monitoring": "diag_monitoring",
    "Internally calibrated": "internally_calibrated",
    "Exeternally calibrated": "externally_calibrated",
    "Rx.Power measurement": "rx_power_measurement",
    "Address Change": "address_change",
    "CC_EXT": "cc_ext",
    "Chk for link status": "check_for_link_status",
    "Flow control Receive": "flow_control_receive",
    "Flow control Send": "flow_control_send",
    "Administrative Speed": "administrative_speed",
    "Administrative Duplex": "administrative_duplex",
    "Operational Speed": "operational_speed",
    "Operational Duplex": "operational_duplex",
}
_SFP_UNITS = {
    "nominal_bitrate_mbps": "Mbps",
    "length_50um_m": "m",
    "length_62_5um_m": "m",
    "wavelength_nm": "nm",
}


def _sfp_field(entry: dict[str, object], label: str, value: str, line: str) -> None:
    key = _SFP_LABELS.get(label)
    if not key:
        raise ValueError(f"Unexpected SFP row: {line}")
    if unit := _SFP_UNITS.get(key):
        raw = value.removesuffix(" " + unit)
        if not reported(raw):
            return
        numeric = r"\d+(?:\.\d+)?" if unit == "nm" else r"\d+"
        if raw == value or not re.fullmatch(numeric, raw):
            raise ValueError(f"Invalid SFP measurement: {line}")
        entry[key] = float(raw) if unit == "nm" else int(raw)
    elif reported(value):
        entry[key] = value


def _sfp(lines: Lines) -> ShowIdpromInterfaceResult:
    entry: dict[str, object] = {}
    seen: set[str] = set()
    while lines.rows and not lines.take(r"SEEPROM contents \(hex\):"):
        line = lines.rows.popleft()
        if re.fullmatch("-+", line) or line in {
            "Transceiver",
            "Extended ID Fields",
            "Other Information",
        }:
            continue
        label, sep, value = line.partition(":")
        label = label.strip()
        if not sep or label in seen:
            raise ValueError(f"Invalid or duplicate SFP row: {line}")
        seen.add(label)
        _sfp_field(entry, label, value.strip(), line)
    data: dict[str, str] = {}
    while row := lines.take(
        r"(0x[\dA-Fa-f]+):\s+([\dA-Fa-f]{2}(?: [\dA-Fa-f]{2}){15})"
    ):
        add(data, row[1], row[2], row[0])
    if data:
        entry["seeprom"] = data
        lines.take("-+")
    lines.finish()
    if not entry:
        raise ValueError("No SFP data")
    return cast(ShowIdpromInterfaceResult, entry)


def _field(entry: dict[str, object], label: str, value: str, line: str) -> None:
    if (value == "not specified" or not reported(value)) and re.fullmatch(
        r"(?:Minimum|Maximum) bit rate as % of nominal bit rate", label
    ):
        return
    key = _LABELS.get(label)
    if not key:
        raise ValueError(f"Unexpected IDPROM row: {line}")
    if not reported(value):
        return
    if not key.startswith("nominal_bitrate"):
        entry[key] = value
        return
    match = re.fullmatch(r"(?:(\S+)\s+)?\((\S+) Mbits/s\)", value)
    if not match:
        raise ValueError(f"Invalid nominal bitrate: {line}")
    if match[1] and reported(match[1]):
        entry[key + "_class"] = match[1]
    if reported(match[2]):
        if not match[2].isdecimal():
            raise ValueError(f"Invalid nominal bitrate: {line}")
        entry[key + "_mbps"] = int(match[2])


@register(
    OS.CISCO_IOSXE,
    rf"show idprom interface (?P<interface>{INTERFACE_ARGUMENT})",
    doc_template="show idprom interface <interface>",
)
class ShowIdpromInterfaceParser(
    BaseParser[ShowIdpromInterfaceResult, "ShowIdpromInterfaceResultWithNulls"]
):
    """Parse show idprom interface on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowIdpromInterfaceResult:
        """Read identification fields and the optional bitrate class."""
        lines = Lines("\n".join(cli_lines(output)))
        if lines.take("General SFP Information"):
            return _sfp(lines)
        header = lines.expect(rf"IDPROM for transceiver\s*({INTERFACE_NAME})?:")
        entry: dict[str, object] = {}
        seen: set[str] = set()
        for line in lines.rows:
            label, sep, value = line.partition("=")
            label = label.strip()
            if not sep or label in seen:
                raise ValueError(f"Invalid or duplicate IDPROM row: {line}")
            seen.add(label)
            _field(entry, label, value.strip(), line)
        if not entry:
            raise ValueError("Missing transceiver IDPROM data")
        if header[1]:
            entry["interface"] = canonical_interface_name(header[1], os=OS.CISCO_IOSXE)
        return cast(ShowIdpromInterfaceResult, entry)
