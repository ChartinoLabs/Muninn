"""Parse IOS-XE show performance-measurement interfaces."""

from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import InterfaceName
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

from ._mpls import MplsLines, has_value
from ._performance_measurement import (
    Measurements,
    SessionId,
    measurements,
    pm_lines,
    read_fields,
)
from ._segment_routing import check_key

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_performance_measurement_interfaces import (
        ShowPerformanceMeasurementInterfacesResultWithNulls,
    )


class Session(Measurements, total=False):
    """Measurements for one interface session."""

    profile_name: str


class Interface(TypedDict):
    """Interface status, addresses, and delay and loss sessions."""

    ifh: NotRequired[str]
    delay_measurement: NotRequired[str]
    loss_measurement: NotRequired[str]
    local_ipv4_address: NotRequired[str]
    local_ipv6_address: NotRequired[str]
    state: NotRequired[str]
    mpls_caps: NotRequired[str]
    delay_sessions: NotRequired[dict[SessionId, Session]]
    loss_sessions: NotRequired[dict[SessionId, Session]]


class ShowPerformanceMeasurementInterfacesResult(TypedDict):
    """Performance measurements by interface."""

    interfaces: dict[InterfaceName, Interface]


def _interface(lines: MplsLines, handle: str) -> Interface:
    entry = Interface()
    if has_value(handle):
        entry["ifh"] = handle
    read_fields(
        lines,
        entry,
        text={
            "Delay-Measurement": "delay_measurement",
            "Loss-Measurement": "loss_measurement",
            "Local IPV4 Address": "local_ipv4_address",
            "Local IPV6 Address": "local_ipv6_address",
            "State": "state",
            "MPLS Caps": "mpls_caps",
        },
    )
    while header := lines.accept("(Delay|Loss) Measurement session:"):
        sessions = (
            entry.setdefault("delay_sessions", {})
            if header[1] == "Delay"
            else entry.setdefault("loss_sessions", {})
        )
        sid = lines.take(r"Session ID\s*:\s*(\d+)")
        check_key(sessions, sid[1], sid[0])
        session = Session()
        read_fields(lines, session, text={"Profile name": "profile_name"})
        measurements(lines, session)
        sessions[sid[1]] = session
    return entry


@register(OS.CISCO_IOSXE, "show performance-measurement interfaces d p")
@register(OS.CISCO_IOSXE, "show performance-measurement interfaces detail private")
@register(OS.CISCO_IOSXE, "show performance-measurement interfaces")
class ShowPerformanceMeasurementInterfacesParser(
    BaseParser[
        ShowPerformanceMeasurementInterfacesResult,
        "ShowPerformanceMeasurementInterfacesResultWithNulls",
    ]
):
    """Parse show performance-measurement interfaces on IOS-XE."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.INTERFACES, ParserTag.TRACKING}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPerformanceMeasurementInterfacesResult:
        """Read delay and loss sessions under each interface."""
        lines = pm_lines(output)
        interfaces: dict[str, Interface] = {}
        while lines.line:
            row = lines.take(r"Interface Name: (\S+)(?: \(ifh: (\S+)\))?")
            handle = row[2] or lines.take(r"\(ifh: (\S+)\)")[1]
            name = canonical_interface_name(row[1], os=OS.CISCO_IOSXE)
            check_key(interfaces, name, row[0])
            interfaces[name] = _interface(lines, handle)
        if not interfaces:
            raise ValueError("Missing interface measurements")
        return {"interfaces": interfaces}
