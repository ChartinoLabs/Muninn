"""Parse Huawei SmartAX display ont optical-info output."""

from typing import TYPE_CHECKING, ClassVar, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.huawei_smartax._smartax_fields import (
    OntId,
    cells,
    columns,
    insert,
    lines,
    number,
    table,
)
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.huawei_smartax.display_ont_optical_info import (
        DisplayOntOpticalInfoResultWithNulls,
    )


class OpticalInfo(TypedDict, total=False):
    """Power, operating conditions and distance reported for one ONT."""

    rx_power_dbm: float
    tx_power_dbm: float
    olt_rx_ont_power_dbm: float
    temperature_c: int
    voltage_v: float
    current_ma: int
    distance_m: int


class DisplayOntOpticalInfoResult(TypedDict):
    """Optical information per ONT."""

    onts: dict[OntId, OpticalInfo]


_READINGS = {
    "rx_power_dbm": float,
    "tx_power_dbm": float,
    "olt_rx_ont_power_dbm": float,
    "temperature_c": int,
    "voltage_v": float,
    "current_ma": int,
    "distance_m": int,
}


@register(
    OS.HUAWEI_SMARTAX,
    r"display ont optical-info (?P<port>\d+) all",
    doc_template="display ont optical-info <port> all",
)
class DisplayOntOpticalInfoParser(
    BaseParser[DisplayOntOpticalInfoResult, "DisplayOntOpticalInfoResultWithNulls"]
):
    """Parse display ont optical-info."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.ENVIRONMENT}
    )

    @classmethod
    def parse(cls, output: str) -> DisplayOntOpticalInfoResult:
        """Read the reported ont optical info data."""
        onts: dict[str, OpticalInfo] = {}
        rows = lines(output, aligned=True)
        data_rows = table(
            rows,
            "ONT Rx power Tx power OLT Rx ONT Temperature Voltage Current Distance",
            "ID (dBm) (dBm) power(dBm) (C) (V) (mA) (m)",
        )
        starts = [
            0,
            *(
                rows[0].index(label)
                for label in (
                    "Rx power",
                    "Tx power",
                    "OLT Rx",
                    "Temperature",
                    "Voltage",
                    "Current",
                    "Distance",
                )
            ),
        ]
        for row in data_rows:
            index, *readings = cells(row, starts)
            number(index, row)
            values = columns(row, readings, tuple(_READINGS), **_READINGS)
            insert(onts, index, cast(OpticalInfo, values), row)
        return {"onts": onts}
