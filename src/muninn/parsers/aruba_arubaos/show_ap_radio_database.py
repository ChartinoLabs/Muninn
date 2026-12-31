"""Parse ArubaOS 'show ap radio-database' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.aruba_arubaos._ap_database import (
    ApAddress,
    ApFields,
    ApName,
    ap_row,
    database,
)
from muninn.parsers.aruba_arubaos._arubaos_fields import (
    components,
    insert,
    lines,
    measurement,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.aruba_arubaos.show_ap_radio_database import (
        ShowApRadioDatabaseResultWithNulls,
    )


RadioId = Annotated[str, SchemaDoc("Radio number in the column heading.")]


class Radio(TypedDict, total=False):
    """Mode and radio parameters for one reported band."""

    mode: str
    band_ghz: float
    channel: str
    ht_type: str
    eirp: float


class RadioAccessPoint(ApFields, total=False):
    """AP database entry with radio assignments."""

    radios: dict[RadioId, Radio]


class ShowApRadioDatabaseResult(TypedDict):
    """AP radio assignments by name and IP address."""

    aps: dict[ApName, dict[ApAddress, RadioAccessPoint]]


_HEADING = re.compile(r"Radio (\d+) Band/Chan/HT-Type/EIRP")


def _radio_ids(columns: list[str]) -> list[str]:
    ids = []
    for column in columns:
        match = _HEADING.fullmatch(column)
        if not match or match[1] in ids:
            raise ValueError(f"Invalid radio column: {column}")
        ids.append(match[1])
    if not ids:
        raise ValueError("Missing radio columns")
    return ids


def _radio(value: str, row: str) -> Radio:
    mode, separator, parameters = value.partition(":")
    if not separator or not mode:
        raise ValueError(f"Invalid radio details: {row}")
    band, channel, ht_type, eirp = components(parameters, 4, row)
    radio = Radio()
    if populated(band.removesuffix("GHz")):
        radio["band_ghz"] = measurement(band, "GHz", row)
    if populated(eirp):
        radio["eirp"] = measurement(eirp, "", row)
    if populated(mode):
        radio["mode"] = mode
    if populated(channel):
        radio["channel"] = channel
    if populated(ht_type):
        radio["ht_type"] = ht_type
    return radio


@register(OS.ARUBA_ARUBAOS, "show ap radio-database")
class ShowApRadioDatabaseParser(
    BaseParser[ShowApRadioDatabaseResult, "ShowApRadioDatabaseResultWithNulls"]
):
    """Parse 'show ap radio-database'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.WIRELESS})

    @classmethod
    def parse(cls, output: str) -> ShowApRadioDatabaseResult:
        """Pair radio cells with printed radio numbers before omitting placeholders."""
        rows_with_header = lines(output, cls.command)
        columns, rows = database(rows_with_header, "AP Radio Database")
        ids = _radio_ids(columns)
        result = ShowApRadioDatabaseResult(aps={})
        for row in rows:
            name, address, fields, tail = ap_row(row, len(ids), rows_with_header[2])
            radios = {
                key: _radio(value, row)
                for key, value in zip(ids, tail, strict=True)
                if populated(value)
            }
            entry = RadioAccessPoint(**fields)
            if radios:
                entry["radios"] = radios
            insert(result["aps"].setdefault(name, {}), address, entry, row)
        return result
