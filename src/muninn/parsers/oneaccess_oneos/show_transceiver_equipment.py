"""Parse OneAccess OneOS 'show transceiver equipment' output."""

import re
from collections.abc import Callable
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.oneaccess_oneos._oneos_fields import (
    blocks,
    cells,
    insert,
    lines,
    port,
    present,
    read_fields,
)
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.oneaccess_oneos.show_transceiver_equipment import (
        ShowTransceiverEquipmentResultWithNulls,
    )

Offset = Annotated[str, SchemaDoc("Flag register offset.")]


class Threshold(TypedDict):
    """Limits in the units of the parent measurement."""

    high_alarm: NotRequired[float]
    low_alarm: NotRequired[float]
    high_warning: NotRequired[float]
    low_warning: NotRequired[float]


class Module(TypedDict):
    """Optical transceiver."""

    physical_device: NotRequired[str]
    connector: NotRequired[str]
    vendor_name: NotRequired[str]
    vendor_id: NotRequired[str]
    part_number: NotRequired[str]
    revision: NotRequired[str]
    serial_number: NotRequired[str]
    date_code: NotRequired[str]
    sonet_oc48: NotRequired[str]
    sonet_oc12_3: NotRequired[str]
    ethernet_compliance_code: NotRequired[str]
    ethernet_10g_compliance_code: NotRequired[str]
    fiber_link_length: NotRequired[str]
    fiber_technology: NotRequired[str]
    fiber_tx_media: NotRequired[str]
    fiber_speed_mbytes_per_second: NotRequired[int]
    wavelength_nm: NotRequired[int]
    encoding: NotRequired[str]
    nominal_bit_rate_mbps: NotRequired[int]
    single_mode_m: NotRequired[int]
    multimode_50u_m: NotRequired[int]
    multimode_62_5u_m: NotRequired[int]
    copper_cable_m: NotRequired[int | str]
    options: NotRequired[list[str]]
    max_bit_rate: NotRequired[str]
    min_bit_rate: NotRequired[str]
    calibration: NotRequired[str]
    temperature_c: NotRequired[float]
    supply_voltage_v: NotRequired[float]
    tx_bias_ma: NotRequired[float]
    tx_output_mw: NotRequired[float]
    tx_output_dbm: NotRequired[float]
    rx_input_mw: NotRequired[float]
    rx_input_dbm: NotRequired[float]
    status_control_register: NotRequired[str]
    flag_registers: NotRequired[dict[Offset, str]]
    temperature_limits_c: NotRequired[Threshold]
    voltage_limits_v: NotRequired[Threshold]
    bias_limits_ma: NotRequired[Threshold]
    tx_power_limits_mw: NotRequired[Threshold]
    rx_power_limits_mw: NotRequired[Threshold]


class ShowTransceiverEquipmentResult(TypedDict):
    """SFP inventory, optical measurements, and alarm thresholds."""

    module: NotRequired[Module]
    interfaces: NotRequired[dict[InterfaceName, Module]]


_LABELS = {
    "Physical device": "physical_device",
    "connector": "connector",
    "name": "vendor_name",
    "id": "vendor_id",
    "partNumber": "part_number",
    "revision": "revision",
    "serialNumber": "serial_number",
    "dateCode": "date_code",
    "sonetOc48": "sonet_oc48",
    "sonetOc12_3": "sonet_oc12_3",
    "ethernetComplianceCode": "ethernet_compliance_code",
    "10G ethernetComplianceCode": "ethernet_10g_compliance_code",
    "fiberLinkLen": "fiber_link_length",
    "fiberTech": "fiber_technology",
    "fiberTxMedia": "fiber_tx_media",
    "encoding": "encoding",
    "Max bit rate": "max_bit_rate",
    "Min bit rate": "min_bit_rate",
    "min bit rate": "min_bit_rate",
    "Optional Status Control Reg": "status_control_register",
}
_MEASUREMENTS = {
    r"fiberSpeed\s*=\s*(\S+) MBytes/Sec": ("fiber_speed_mbytes_per_second",),
    r"wavelength\s*=\s*(\S+) nm": ("wavelength_nm",),
    r"nominalBitRate\s*=\s*(\S+) Mbps": ("nominal_bit_rate_mbps",),
    r"single fiber mode\s*=\s*(\S+) m": ("single_mode_m",),
    r"50u multi-mode fiber\s*=\s*(\S+) m": ("multimode_50u_m",),
    r"62\.5u multi-mode fiber\s*=\s*(\S+) m": ("multimode_62_5u_m",),
    r"copper cable\s*=\s*(.+?)(?: m)?": ("copper_cable_m",),
    r"Diagnostics calibration is (.+)": ("calibration",),
    r"Internally Measured Module Temperature\s*=\s*(\S+) C": ("temperature_c",),
    r"Internally Measured Supply Voltage\s*=\s*(\S+) V": ("supply_voltage_v",),
    r"Internally Measured Tx Bias Current\s*=\s*(\S+) mA": ("tx_bias_ma",),
    r"Measured Tx Output Power\s*=\s*(\S+) mW \((\S+) dBm\)": (
        "tx_output_mw",
        "tx_output_dbm",
    ),
    r"Measured Rx Input Power\s*=\s*(\S+) mW \((\S+) dBm\)": (
        "rx_input_mw",
        "rx_input_dbm",
    ),
}
_LIMITS = {
    "Temp": "temperature_limits_c",
    "Voltage": "voltage_limits_v",
    "Bias": "bias_limits_ma",
    "TX Power": "tx_power_limits_mw",
    "RX Power": "rx_power_limits_mw",
}
_CONVERT: dict[str, Callable[[str], object]] = {
    key: float for names in _MEASUREMENTS.values() for key in names
}
_CONVERT.update(
    dict.fromkeys(
        (
            "fiber_speed_mbytes_per_second",
            "wavelength_nm",
            "nominal_bit_rate_mbps",
            "single_mode_m",
            "multimode_50u_m",
            "multimode_62_5u_m",
        ),
        int,
    )
)
_CONVERT["calibration"] = str
_CONVERT["copper_cable_m"] = lambda v: int(v) if v.isdigit() else v


def _measurement(result: dict, row: str) -> None:
    if m := re.fullmatch(r"(.+) (High|Low) (Alarm|Warning)\s*=\s*(\S+) (\S+)", row):
        name = _LIMITS.get(m[1])
        if not name or not name.endswith("_" + m[5].lower()):
            raise ValueError(f"Invalid measurement: {row}")
        key = f"{m[2]}_{m[3]}".lower()
        if present(m[4]):
            value = cells(row, (key,), (m[4],), {key: float})
            insert(result.setdefault(name, {}), key, value[key], row)
    elif m := re.fullmatch(r"Alarm and Warning Flag Reg offset (\d+)\s*=\s*(\S+)", row):
        insert(result.setdefault("flag_registers", {}), m[1], m[2], row)
    else:
        read_fields(result, row, _MEASUREMENTS, _CONVERT)


def _module(rows: list[str]) -> Module:
    result: dict = {}
    for row in rows:
        if row in ("vendor:", "transceiver:", "Link length in:"):
            continue
        label, sep, value = row.partition("=")
        key = _LABELS.get(label.strip())
        if key and sep:
            if present(value.strip()) and value.strip() not in (
                "not available",
                "not specified",
                "unspecified",
            ):
                insert(result, key, value.strip(), row)
        elif label.strip() == "options" and sep:
            if present(value.strip()):
                insert(result, "options", [value.strip()], row)
        elif "options" in result and re.fullmatch(r"\S+ signal", row):
            result["options"].append(row)
        else:
            _measurement(result, row)
    if not result:
        raise ValueError("Missing SFP inventory")
    return cast(Module, result)


@register(OS.ONEACCESS_ONEOS, "show transceiver equipment")
class ShowTransceiverEquipmentParser(
    BaseParser[
        ShowTransceiverEquipmentResult, "ShowTransceiverEquipmentResultWithNulls"
    ]
):
    """Parse 'show transceiver equipment'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INVENTORY, ParserTag.INTERFACES}
    )

    @classmethod
    def parse(cls, output: str) -> ShowTransceiverEquipmentResult:
        """Read SFP inventory, optical measurements, and alarm thresholds."""
        result = ShowTransceiverEquipmentResult()
        for head, rows in blocks(
            lines(output, cls.command), r"SFP (module inventory information|\d+/\d+):"
        ):
            module = _module(rows)
            if head[1] == "module inventory information":
                insert(cast(dict, result), "module", module, head[0])
            else:
                insert(
                    result.setdefault("interfaces", {}),
                    port("SFP " + head[1]),
                    module,
                    head[0],
                )
        return result
