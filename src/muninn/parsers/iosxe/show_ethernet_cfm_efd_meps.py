"""Parse IOS-XE show ethernet cfm efd meps."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._etherchannel import VALUE
from ._fields import add, blocks, cli_lines
from ._lag import columns, interface, present
from ._mpls import PLACEHOLDER
from ._switching_ports import port_rows

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_ethernet_cfm_efd_meps import (
        ShowEthernetCfmEfdMepsResultWithNulls,
    )

DomainName = Annotated[str, SchemaDoc("CFM maintenance domain name.")]
ServiceNumber = Annotated[str, SchemaDoc("CFM service number.")]
MepId = Annotated[str, SchemaDoc("Maintenance endpoint ID.")]


class Mep(TypedDict, total=False):
    """Maintenance endpoint defect and trigger state."""

    interface: str
    service_instance: str
    defect: str
    threshold: str
    triggered: str


class CfmService(TypedDict):
    """Controller notification and Ethernet fault detection status."""

    notify: NotRequired[str]
    efd: NotRequired[str]
    meps: dict[MepId, Mep]


class ShowEthernetCfmEfdMepsResult(TypedDict):
    """CFM services and their maintenance endpoints."""

    domains: dict[DomainName, dict[ServiceNumber, CfmService]]


_SERVICE = r"\s*Domain (.+?), Service number (\d+): notify (.+?), EFD (.+)"
_HEADER = ("ID", "Interface", "SrvcInst", "Defect", "Threshold", "Triggered?")
_ROW = re.compile(
    rf"(\d+)\s+({INTERFACE_NAME}|{PLACEHOLDER})\s+{VALUE}\s+{VALUE}\s+{VALUE}\s+{VALUE}"
)


def _meps(lines: list[str]) -> dict[str, Mep]:
    meps: dict[str, Mep] = {}
    for match in port_rows(lines, _HEADER, _ROW):
        line = match[0]
        fields = columns(
            line,
            list(match.groups()[1:]),
            {
                "interface": interface,
                "service_instance": str,
                "defect": str,
                "threshold": str,
                "triggered": str,
            },
        )
        add(meps, match[1], cast(Mep, fields), line)
    return meps


@register(OS.CISCO_IOSXE, "show ethernet cfm efd meps")
class ShowEthernetCfmEfdMepsParser(
    BaseParser[ShowEthernetCfmEfdMepsResult, "ShowEthernetCfmEfdMepsResultWithNulls"]
):
    """Parse show ethernet cfm efd meps."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SWITCHING, ParserTag.L2VPN}
    )

    @classmethod
    def parse(cls, output: str) -> ShowEthernetCfmEfdMepsResult:
        """Preserve the service status even when its MEP table is empty."""
        domains: dict[str, dict[str, CfmService]] = {}
        for header, body in blocks(cli_lines(output, aligned=True), _SERVICE):
            service = CfmService(meps=_meps(body))
            if present(header[3]):
                service["notify"] = header[3]
            if present(header[4]):
                service["efd"] = header[4]
            add(domains.setdefault(header[1], {}), header[2], service, header[0])
        if not domains:
            raise ValueError("Missing CFM services")
        return {"domains": domains}
