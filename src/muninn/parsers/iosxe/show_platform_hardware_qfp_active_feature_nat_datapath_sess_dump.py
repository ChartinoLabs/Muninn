"""Parse IOS-XE QFP NAT sessions."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import add, cli_lines
from muninn.parsers.iosxe._nat64 import MISSING, NUMBER, match_row
from muninn.parsers.iosxe._qfp_nat import HEX, VrfId, fields
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_nat_datapath_sess_dump import (  # noqa: E501
        ShowPlatformHardwareQfpActiveFeatureNatDatapathSessDumpResultWithNulls,
    )


SessionId = Annotated[str, SchemaDoc("Hexadecimal NAT session ID.")]


class Session(TypedDict):
    """The first io/oo and it/ot pairs are addresses, the second are ports."""

    io_address: str
    oo_address: str
    io_port: NotRequired[int]
    oo_port: NotRequired[int]
    it_address: str
    ot_address: str
    it_port: NotRequired[int]
    ot_port: NotRequired[int]
    protocol: NotRequired[int | str]
    table_id: NotRequired[int]
    bck: NotRequired[int]
    in_if: NotRequired[int]
    out_if: NotRequired[int]
    ref: NotRequired[int]
    flags: NotRequired[str]
    ext_flags: NotRequired[str]
    in_packets: NotRequired[int]
    in_bytes: NotRequired[int]
    out_packets: NotRequired[int]
    out_bytes: NotRequired[int]
    flowdb_in2out_fh: NotRequired[str]
    flowdb_out2in_fh: NotRequired[str]
    rg: NotRequired[int]


class ShowPlatformHardwareQfpActiveFeatureNatDatapathSessDumpResult(TypedDict):
    """NAT sessions by VRF and session ID."""

    vrfs: dict[VrfId, dict[SessionId, Session]]


_SESSION = re.compile(
    rf"id (?P<id>{HEX}) "
    rf"io (?P<io_address>{IPV4_ADDRESS}) oo (?P<oo_address>{IPV4_ADDRESS}) "
    rf"io (?P<io_port>{NUMBER}) oo (?P<oo_port>{NUMBER}) "
    rf"it (?P<it_address>{IPV4_ADDRESS}) ot (?P<ot_address>{IPV4_ADDRESS}) "
    rf"it (?P<it_port>{NUMBER}) ot (?P<ot_port>{NUMBER}) "
    rf"pro (?P<protocol>{MISSING}|\S+) vrf (?P<vrf>\d+) tableid (?P<table_id>{NUMBER}) "
    rf"bck (?P<bck>{NUMBER}) in_if (?P<in_if>{NUMBER}) out_if (?P<out_if>{NUMBER}) "
    rf"ref (?P<ref>{NUMBER}) flags (?P<flags>{HEX}|{MISSING}) "
    rf"ext_flags (?P<ext_flags>{HEX}|{MISSING}) "
    rf"in_pkts (?P<in_packets>{NUMBER}) in_bytes (?P<in_bytes>{NUMBER}) "
    rf"out_pkts (?P<out_packets>{NUMBER}) out_bytes (?P<out_bytes>{NUMBER}) "
    rf"flowdb in2out fh (?P<flowdb_in2out_fh>{HEX}|{MISSING}) "
    rf"flowdb out2in fh (?P<flowdb_out2in_fh>{HEX}|{MISSING}) rg (?P<rg>{NUMBER})"
)


@register(
    OS.CISCO_IOSXE, "show platform hardware qfp active feature nat datapath sess-dump"
)
class ShowPlatformHardwareQfpActiveFeatureNatDatapathSessDumpParser(
    BaseParser[
        ShowPlatformHardwareQfpActiveFeatureNatDatapathSessDumpResult,
        "ShowPlatformHardwareQfpActiveFeatureNatDatapathSessDumpResultWithNulls",
    ]
):
    """Parse QFP NAT sessions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.NAT}
    )

    @classmethod
    def parse(
        cls, output: str
    ) -> ShowPlatformHardwareQfpActiveFeatureNatDatapathSessDumpResult:
        """Keep the two FlowDB handles and all four endpoint pairs separate."""
        vrfs: dict[str, dict[str, Session]] = {}
        for line in cli_lines(output):
            row = match_row(_SESSION, " ".join(line.split()))
            session = cast(Session, fields(row, exclude=("id", "vrf")))
            add(vrfs.setdefault(row["vrf"], {}), row["id"], session, line)
        if not vrfs:
            raise ValueError("Missing NAT sessions")
        return ShowPlatformHardwareQfpActiveFeatureNatDatapathSessDumpResult(vrfs=vrfs)
