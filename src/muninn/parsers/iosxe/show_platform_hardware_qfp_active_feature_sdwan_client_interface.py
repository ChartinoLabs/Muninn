"""Parse IOS-XE QFP SD-WAN client interface settings."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._fields import CELL, add, cli_lines, is_placeholder
from muninn.parsers.iosxe._qfp_fields import fields, flag
from muninn.parsers.iosxe._security import Lines
from muninn.parsers.iosxe._switching_ports import PORT_ARGUMENT
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_hardware_qfp_active_feature_sdwan_client_interface import (  # noqa: E501
        ShowQfpSdwanClientInterfaceResultWithNulls,
    )


ServiceName = Annotated[str, SchemaDoc("SD-WAN service name.")]


class ShowQfpSdwanClientInterfaceResult(TypedDict, total=False):
    """Interface settings and allowed services."""

    tloc_extension_output_uidb: str
    interface_color: str
    bfd_default_dscp: str
    interface_class_exmem_address: str
    interface_rewrite_exmem_address: str
    explicit_input_acl_cfg: bool | str
    wan_interface: bool | str
    sig_tun_src: bool | str
    standard_ipsec_tun_src: bool | str
    standard_ipsec_tun_all: bool | str
    standard_ssl_tun_all: bool | str
    interface_ip: str
    tloc_ext_gre_dst_ip: str
    path_monitor_send_num: int
    path_monitor_recv_num: int
    services: dict[ServiceName, bool | str]


@register(
    OS.CISCO_IOSXE,
    r"show platform hardware qfp active feature sdwan client interface "
    rf"(?P<interface>{PORT_ARGUMENT})",
    doc_template="show platform hardware qfp active "
    "feature sdwan client interface <interface>",
)
class ShowQfpSdwanClientInterfaceParser(
    BaseParser[
        ShowQfpSdwanClientInterfaceResult, "ShowQfpSdwanClientInterfaceResultWithNulls"
    ]
):
    """Parse QFP SD-WAN client interface settings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SDWAN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowQfpSdwanClientInterfaceResult:
        """Read client settings and the optional service table."""
        lines = Lines.from_rows(cli_lines(output))
        settings = []
        while lines.rows and not lines.next_line.startswith("Service "):
            settings.append(lines.rows.popleft())
        result = fields(settings, ShowQfpSdwanClientInterfaceResult)
        if lines.rows:
            lines.expect(r"Service\s+Allowed")
            lines.expect(r"-+\s+-+")
            services: dict[str, str] = {}
            while lines.rows:
                row = lines.expect(rf"(\S+)\s*:\s*({CELL}?)")
                add(services, row[1], row[2], row[0])
            if not services:
                raise ValueError("Missing SD-WAN service rows")
            result["services"] = {
                k: flag(v) for k, v in services.items() if not is_placeholder(v)
            }
        if not result:
            raise ValueError("Missing SD-WAN client settings")
        return result
