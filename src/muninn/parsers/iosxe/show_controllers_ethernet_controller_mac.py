"""Parse IOS-XE show controllers ethernet-controller <interface> mac output."""

import json
from typing import (
    TYPE_CHECKING,
    Annotated,
    ClassVar,
    NotRequired,
    TypedDict,
    cast,
    get_type_hints,
)

from muninn.nulls import _matches
from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ethernet_controller import (
    Diagnostic,
    controller_lines,
    diagnostic,
)
from muninn.parsers.iosxe._fields import add, is_placeholder
from muninn.parsers.iosxe._switching_ports import PORT_ARGUMENT
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_controllers_ethernet_controller_mac import (
        ShowControllersEthernetControllerMacResultWithNulls,
    )


ObjectName = Annotated[str, SchemaDoc("Object name printed in the DSC dump.")]
Field = Annotated[str, SchemaDoc("Diagnostic field or counter label.")]
SerdesId = Annotated[str, SchemaDoc("SerDes identifier.")]
Bank = Annotated[str, SchemaDoc("Register bank name.")]
RegisterKey = Annotated[str, SchemaDoc("Register address or SerDes identifier field.")]
Lane = Annotated[str, SchemaDoc("Lane index label.")]
Scalar = str | int | bool | float
Reading = Scalar | list[int] | list[bool]
Settings = dict[Field, Reading | dict[Field, int]]
RegisterSet = dict[RegisterKey, int | str]


class Transition(TypedDict):
    """A timestamped MAC state change in capture order."""

    new_state: str
    timestamp: str


class MacStatus(TypedDict, total=False):
    """Status and counters common to the MPP port and multiport PHY."""

    mac_state_histogram: dict[Field, int | dict[Field, int]]
    mac_port_config: Settings
    mac_port_status: dict[Field, Reading]
    mib_counters: dict[Field, int | list[int]]
    state_transition_history: NotRequired[list[Transition]]


class SerdesStatus(TypedDict, total=False):
    """SerDes readings, retaining lane order for anonymous RX and TX rows."""

    Firmware_Version: dict[Field, str]
    rx_status: list[dict[Field, Reading]]
    tx_status: list[dict[Field, int]]
    fw_rx_status: dict[SerdesId, dict[Field, int]]
    fir_shadow: dict[SerdesId, dict[Field, int]]


class MultiportPhy(MacStatus, total=False):
    """PHY settings and diagnostics, including register banks and eye data."""

    save_state_timestamp: NotRequired[str]
    device_info: dict[Field, str]
    mac_port_soft_state: dict[Field, Scalar]
    fec_status: NotRequired[
        dict[Field, bool | dict[Field, Reading | dict[Lane, dict[Field, Scalar]]]]
    ]
    test_mode: list[str]
    serdes_parameters: dict[Lane, dict[Field, int]]
    serdes_config: dict[Field, dict[SerdesId, dict[Field, Settings]]]
    serdes_status: SerdesStatus
    eye_capture: dict[Field, dict[SerdesId, dict[Field, Reading]]]
    reg_dump: dict[Bank, dict[SerdesId, RegisterSet] | list[RegisterSet]]


class ShowControllersEthernetControllerMacResult(TypedDict):
    """MAC dump and port diagnostics for one Ethernet interface."""

    interface: str
    if_id: int
    asic_instance: int
    port: int
    link: int
    command: int
    mpp_ports: NotRequired[dict[ObjectName, MacStatus]]
    multiport_phys: NotRequired[dict[ObjectName, MultiportPhy]]
    mac_ports: NotRequired[dict[ObjectName, dict[Field, dict[Field, Reading]]]]
    diagnostic: NotRequired[Diagnostic]


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    obj: dict = {}
    for name, value in pairs:
        if name in obj:
            raise ValueError(
                f"Repeated DSC field: {json.dumps(name)}: {json.dumps(value)}"
            )
        obj[name] = value
    # NONE selects a real MAC mode (for example, no flow control).
    return {
        name: value
        for name, value in obj.items()
        if value is not None
        and (
            not isinstance(value, str)
            or not is_placeholder(value)
            or (value == "NONE" and (name.endswith("_mode") or name == "fec_bypass"))
        )
    }


def _by_serdes(entries: list[dict], *, settings: bool = False) -> dict:
    if not isinstance(entries, list):
        raise ValueError(f"Invalid SerDes rows: {entries}")
    result: dict = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError(f"Invalid SerDes entry: {json.dumps(entry)}")
        record = entry.get("rx_settings") if settings else entry
        if not isinstance(record, dict) or "serdes_id" not in record:
            raise ValueError(f"Missing SerDes ID: {json.dumps(entry)}")
        identifier = str(record["serdes_id"])
        if identifier in result:
            raise ValueError(f"Duplicate SerDes entry: {json.dumps(entry)}")
        result[identifier] = entry
    return result


def _phy(data: dict) -> MultiportPhy:
    if "test_mode" in data:
        modes = data["test_mode"]
        if not isinstance(modes, dict) or any(v != {} for v in modes.values()):
            raise ValueError(f"Unexpected test mode data: {modes}")
        data["test_mode"] = list(modes)
    for section, name in (
        ("serdes_config", "serdes_settings"),
        ("serdes_status", "fw_rx_status"),
        ("serdes_status", "fir_shadow"),
        ("eye_capture", "veye_data"),
    ):
        group = data.get(section, {})
        if not isinstance(group, dict):
            raise ValueError(f"Invalid {section}: {group}")
        if name in group:
            group[name] = _by_serdes(group[name], settings=name == "serdes_settings")
    banks = data.get("reg_dump", {})
    if not isinstance(banks, dict):
        raise ValueError(f"Invalid register dump: {banks}")
    for bank, rows in banks.items():
        # Only the debug banks are anonymous, even for an empty bank.
        if not bank.startswith(("an_debug_", "lt_debug_")):
            data["reg_dump"][bank] = _by_serdes(rows)
    return cast(MultiportPhy, data)


def _validate_section(data: dict, schema: type) -> None:
    # JSON parsing verifies syntax only. Check the nested values after indexing.
    hints = get_type_hints(schema)
    for name, value in data.items():
        if name not in hints or not _matches(value, hints[name]):
            raise ValueError(f"Invalid DSC field: {name}: {json.dumps(value)}")


def _read_dump(
    rows: list[str], result: ShowControllersEthernetControllerMacResult
) -> None:
    try:
        dump = json.loads("\n".join(rows), object_pairs_hook=_unique_object)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid DSC dump near: {rows[exc.lineno - 1]}") from exc
    if not isinstance(dump, dict) or not dump:
        raise ValueError(f"Missing DSC object: {dump}")
    for name, data in dump.items():
        if not isinstance(data, dict):
            raise ValueError(f"Invalid DSC object: {name}: {data}")
        if name.startswith("mpp_port_"):
            _validate_section(data, MacStatus)
            result.setdefault("mpp_ports", {})[name] = cast(MacStatus, data)
        elif name.startswith("multiport_phy_"):
            result.setdefault("multiport_phys", {})[name] = _phy(data)
            _validate_section(data, MultiportPhy)
        elif name.startswith("mac_port_") and "." in name:
            port, _, section = name.partition(".")
            if not _matches(data, dict[Field, Reading]):
                raise ValueError(f"Invalid MAC section: {name}: {json.dumps(data)}")
            add(
                result.setdefault("mac_ports", {}).setdefault(port, {}),
                section,
                data,
                name,
            )
        else:
            raise ValueError(f"Unknown DSC object: {name}")


@register(
    OS.CISCO_IOSXE,
    rf"show controllers ethernet-controller (?P<interface>{PORT_ARGUMENT}) mac",
    doc_template="show controllers ethernet-controller <interface> mac",
)
class ShowControllersEthernetControllerMacParser(
    BaseParser[
        ShowControllersEthernetControllerMacResult,
        "ShowControllersEthernetControllerMacResultWithNulls",
    ]
):
    """Parse show controllers ethernet-controller <interface> mac."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.MAC}
    )

    @classmethod
    def parse(cls, output: str) -> ShowControllersEthernetControllerMacResult:
        """Read the MAC status object and the surrounding diagnostics."""
        interface, if_id, lines = controller_lines(output)
        lines.expect(r"\*+ MAC status - DSC DUMP \*+")
        data = lines.expect(
            r"npu_pdsf_procagent_get_eye_common : asic inst (\d+) "
            r"port (\d+) link (\d+) command (\d+)"
        )
        lines.expect("Get DSC Dump: Printing MPP status object")
        result = ShowControllersEthernetControllerMacResult(
            interface=interface,
            if_id=if_id,
            asic_instance=int(data[1]),
            port=int(data[2]),
            link=int(data[3]),
            command=int(data[4]),
        )
        if lines.rows and not lines.rows[-1].endswith("}"):
            result["diagnostic"] = diagnostic(lines.rows.pop())
        if not lines.rows:
            raise ValueError("Missing DSC dump")
        _read_dump(list(lines.rows), result)
        return result
