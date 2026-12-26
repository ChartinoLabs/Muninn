"""Parse IOS-XE Ethernet controller preemption stats output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._ethernet_controller import preemption_lines
from muninn.parsers.iosxe._fields import CELL, counter_value
from muninn.parsers.iosxe._switching_ports import PORT_ARGUMENT
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_controllers_ethernet_controller_preemption_stats import (  # noqa: E501
        ShowControllersEthernetControllerPreemptionStatsResultWithNulls,
    )


CounterLabel = Annotated[
    str, SchemaDoc("Frame size range, fragment count, or total label.")
]


class FrameCounters(TypedDict):
    """Frame counters for one direction."""

    express: dict[CounterLabel, int]
    preemptable: dict[CounterLabel, int]


class ShowControllersEthernetControllerPreemptionStatsResult(TypedDict):
    """Counters for each direction of the preemptable MAC."""

    interface: str
    receive: NotRequired[FrameCounters]
    transmit: NotRequired[FrameCounters]


@register(
    OS.CISCO_IOSXE,
    r"show controllers ethernet-controller "
    rf"(?P<interface>{PORT_ARGUMENT}) preemption stats",
    doc_template="show controllers ethernet-controller <interface> preemption stats",
)
class ShowControllersEthernetControllerPreemptionStatsParser(
    BaseParser[
        ShowControllersEthernetControllerPreemptionStatsResult,
        "ShowControllersEthernetControllerPreemptionStatsResultWithNulls",
    ]
):
    """Parse show controllers ethernet-controller <interface> preemption stats."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.INTERFACES})

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowControllersEthernetControllerPreemptionStatsResult:
        """Read preemption stats output."""
        interface, lines = preemption_lines(
            output, r"Express counters\s+Preemptable counters"
        )
        lines.expect("-+")
        result = ShowControllersEthernetControllerPreemptionStatsResult(
            interface=interface
        )
        counters = None
        seen = set()
        while lines.rows and not lines.take("-+"):
            row = lines.expect(rf"(\S+(?: \S+)*)\s{{2,}}({CELL})(?:\s+({CELL}))?")
            label = row[1]
            if label in ("Total frames received", "Total frames transmitted"):
                key = "receive" if label.endswith("received") else "transmit"
                if key in result:
                    raise ValueError(f"Repeated direction: {row[0]}")
                counters = FrameCounters(express={}, preemptable={})
                result[key] = counters
                seen.clear()
            if counters is None or label in seen:
                raise ValueError(f"Unexpected frame counter: {row[0]}")
            seen.add(label)
            # Assign a lone reading to the closer heading (offsets 36 and 57).
            values = (
                ("", row[2])
                if not row[3] and row.start(2) > (36 + 57) // 2
                else (row[2], row[3] or "")
            )
            for column, value in zip(
                (counters["express"], counters["preemptable"]),
                values,
                strict=True,
            ):
                if (count := counter_value(value, row[0])) is not None:
                    column[label] = count
        lines.finish()
        if counters is None:
            raise ValueError("Missing frame counters")
        return result
