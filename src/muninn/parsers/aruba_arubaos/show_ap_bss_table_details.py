"""Parse ArubaOS 'show ap bss-table details' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.aruba_arubaos._arubaos_fields import (
    components,
    insert,
    interface,
    ipv4,
    join_names,
    lines,
    measurement,
    table,
    yes_no,
)
from muninn.patterns import MAC_ADDRESS_COLON_RE
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_arubaos.show_ap_bss_table_details import (
        ShowApBssTableDetailsResultWithNulls,
    )


Bssid = Annotated[str, SchemaDoc("BSS MAC address.")]


class BssEntry(TypedDict, total=False):
    """BSS service, radio settings, timers, and client counts."""

    ess: str
    port: str
    ip_address: str
    phy: str
    band_ghz: float
    ht_mode: str
    bandwidth_mhz: int
    channel: str
    eirp: float
    max_eirp: float
    type: str
    current_clients: int
    ap_name: str
    in_t_seconds: int
    total_time: str
    mtu: int
    acl_state: str
    acl: str
    forward_mode: str
    flags: str
    cluster: str
    aac_ip: str
    active_clients: int
    standby_clients: int
    datazone: bool


class ShowApBssTableDetailsResult(TypedDict):
    """Wireless services by BSSID."""

    bss: dict[Bssid, BssEntry]


_PREFIX = ["bss", "ess", "port", "ip"]
_PHY = ["phy", "type", "ch/EIRP/max-EIRP"]
_BAND = ["band/ht-mode/bandwidth", "ch/EIRP/max-EIRP", "type"]
_SUFFIX = [
    "cur-cl",
    "ap name",
    "in-t(s)",
    "tot-t",
    "mtu",
    "acl-state",
    "acl",
    "fm",
    "flags",
    "cluster",
    "active-clients",
    "standby-clients",
    "datazone",
]
_NOTES = re.compile(
    r"fm \(forward mode\): \S+-.+"
    r"|cluster \(cluster role\): \S+-.+"
    r'|Channel followed by "\*" indicates channel selected '
    r"due to unsupported configured channel\."
    r'|"Spectrum" followed by "\^" indicates Local Spectrum Override in effect\.'
)
_TIME = re.compile(r"(?:\d+[dhm]:)*\d+s")
_AAC = re.compile(r"\(AAC=([^)]+)\)")
_CELL = re.compile(r"\S+(?: \S+)*")
_COUNTS = {
    "cur-cl": "current_clients",
    "in-t(s)": "in_t_seconds",
    "mtu": "mtu",
    "active-clients": "active_clients",
    "standby-clients": "standby_clients",
}
_TEXT = {
    "ess": "ess",
    "ap name": "ap_name",
    "tot-t": "total_time",
    "type": "type",
    "phy": "phy",
    "acl-state": "acl_state",
    "acl": "acl",
    "fm": "forward_mode",
    "flags": "flags",
    "cluster": "cluster",
}


def _layout(lines: list[str]) -> tuple[list[str], str, list[str]]:
    rows = [line for line in lines if not _NOTES.fullmatch(line)]
    columns, data = table(rows, "Aruba AP BSS Table")
    if columns not in (_PREFIX + _PHY + _SUFFIX, _PREFIX + _BAND + _SUFFIX):
        raise ValueError(f"Unknown BSS heading: {rows[2]}")
    return columns, rows[2], join_names(data, columns.index("ap name"))


def _blank_column(
    row: str, heading: str, parts: list[re.Match[str]], *, has_aac: bool
) -> str:
    """Locate one blank between the forward mode and client counters."""
    span = parts[-3].start() - parts[-5].start()
    offset = parts[-4].start() - parts[-5].start()
    # An anonymized AAC address can change the width of the cluster cell.
    if has_aac or span == heading.index("active-clients") - heading.index("fm"):
        if offset == heading.index("cluster") - heading.index("fm"):
            return "flags"
        if offset == heading.index("flags") - heading.index("fm") and not has_aac:
            return "cluster"
    raise ValueError(f"Ambiguous BSS flags and cluster: {row}")


def _cells(row: str, heading: str, columns: list[str]) -> dict[str, str]:
    # Anonymization changes the widths of ESS and AP name. Use only local
    # offsets to distinguish flags from cluster when one is blank.
    parts = list(_CELL.finditer(row))
    if len(parts) < len(columns) - 2:
        raise ValueError(f"Short BSS row: {row}")
    aac = _AAC.fullmatch(parts[-4][0])
    if aac:
        parts.pop(-4)
    cells = [part[0] for part in parts]
    timer = columns.index("in-t(s)")
    if _TIME.fullmatch(cells[timer]) or (
        not populated(cells[timer])
        and parts[timer + 1].start() - parts[timer].start()
        == heading.index("mtu") - heading.index("tot-t")
    ):
        name_offset = parts[timer - 1].start() - parts[timer - 2].start()
        if name_offset != heading.index("ap name") - heading.index("cur-cl"):
            raise ValueError(f"Ambiguous AP name or timer: {row}")
        cells.insert(timer, "")
    if len(cells) == len(columns) - 1:
        blank = _blank_column(row, heading, parts, has_aac=aac is not None)
        cells.insert(columns.index(blank), "")
    if len(cells) != len(columns) or not MAC_ADDRESS_COLON_RE.fullmatch(cells[0]):
        raise ValueError(f"Invalid BSS row: {row}")
    fields = dict(zip(columns, cells, strict=True))
    if aac and ipv4(aac[1], row):
        fields["aac_ip"] = aac[1]
    return fields


def _radio(entry: BssEntry, cells: dict[str, str], row: str) -> None:
    details = cells.get("band/ht-mode/bandwidth")
    if populated(details):
        band, mode, bandwidth = components(details, 3, row)
        if populated(band.removesuffix("GHz")):
            entry["band_ghz"] = measurement(band, "GHz", row)
        if populated(mode):
            entry["ht_mode"] = mode
        if populated(bandwidth.removesuffix("MHz")):
            if not re.fullmatch(r"\d+MHz", bandwidth):
                raise ValueError(f"Invalid bandwidth: {row}")
            entry["bandwidth_mhz"] = int(bandwidth.removesuffix("MHz"))
    power = cells["ch/EIRP/max-EIRP"]
    if populated(power):
        channel, eirp, maximum = components(power, 3, row)
        if populated(channel):
            entry["channel"] = channel
        if populated(eirp):
            entry["eirp"] = measurement(eirp, "", row)
        if populated(maximum):
            entry["max_eirp"] = measurement(maximum, "", row)


def _entry(cells: dict[str, str], row: str) -> BssEntry:
    values: dict[str, str | int] = {
        field: value
        for label, field in _TEXT.items()
        if populated(value := cells.get(label))
    }
    for label, key in _COUNTS.items():
        value = cells[label]
        if populated(value):
            if not value.isdecimal():
                raise ValueError(f"Invalid BSS count: {row}")
            values[key] = int(value)
    entry = cast(BssEntry, values)
    if populated(cells["port"]):
        entry["port"] = interface(cells["port"])
    if ipv4(cells["ip"], row):
        entry["ip_address"] = cells["ip"]
    if populated(cells["datazone"]):
        entry["datazone"] = yes_no(cells["datazone"], row)
    if "aac_ip" in cells:
        entry["aac_ip"] = cells["aac_ip"]
    _radio(entry, cells, row)
    return entry


@register(OS.ARUBA_ARUBAOS, "show ap bss-table details")
class ShowApBssTableDetailsParser(
    BaseParser[ShowApBssTableDetailsResult, "ShowApBssTableDetailsResultWithNulls"]
):
    """Parse 'show ap bss-table details'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowApBssTableDetailsResult:
        """Read the PHY or band layout selected by the heading."""
        columns, heading, rows = _layout(lines(output, cls.command))
        result = ShowApBssTableDetailsResult(bss={})
        for row in rows:
            cells = _cells(row, heading, columns)
            insert(result["bss"], cells["bss"], _entry(cells, row), row)
        return result
