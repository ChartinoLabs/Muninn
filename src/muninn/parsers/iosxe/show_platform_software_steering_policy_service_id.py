"""Parse IOS-XE steering service details and RLOCs."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.patterns import IPV4_ADDRESS
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._cli import NUMBER as COUNT, PLACEHOLDER
from ._fields import add, cli_lines
from ._l2vpn import match_columns
from ._security import Lines, counters
from .show_platform_software_steering_policy_service_all import (
    Service,
    ServiceId,
    ServiceVrf,
    service_fields,
)

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_steering_policy_service_id import (
        ShowPlatformSoftwareSteeringPolicyServiceIdResultWithNulls,
    )


RlocAddress = Annotated[str, SchemaDoc("RLOC IP address.")]


class Rloc(TypedDict, total=False):
    """Priority, weightage, and VNID of a routing locator."""

    priority: int
    weightage: int
    vnid: int


class ServiceDetail(Service):
    """Service metadata and the RLOC table when present."""

    rlocs: NotRequired[dict[RlocAddress, Rloc]]


class ShowPlatformSoftwareSteeringPolicyServiceIdResult(TypedDict):
    """Service details by service VRF and ID."""

    vrfs: dict[ServiceVrf, dict[ServiceId, ServiceDetail]]


def _rlocs(lines: Lines, heading: str) -> dict[str, Rloc]:
    lines.expect(r"\s*-+")
    result: dict[str, Rloc] = {}
    starts = [0, *(heading.index(word) for word in ("Weightage", "VNID", "RLOC"))]
    pattern = re.compile(rf"\s*({COUNT})\s+({COUNT})\s+({COUNT})\s+({IPV4_ADDRESS})")
    while lines.rows:
        line = lines.rows.popleft()
        row = match_columns(pattern, line, starts)
        entry = counters(row[0], priority=row[1], weightage=row[2], vnid=row[3])
        add(result, row[4], cast(Rloc, entry), row[0])
    return result


@register(
    OS.CISCO_IOSXE,
    r"show platform software steering-policy forwarding-manager switch "
    r"(?P<switch>[^\s|]+) r0 service-id (?P<service_id>\d+)",
    doc_template="show platform software steering-policy forwarding-manager switch "
    "<switch> r0 service-id <service-id>",
)
@register(
    OS.CISCO_IOSXE,
    r"show platform software steering-policy forwarding-manager r0 "
    r"service-id (?P<service_id>\d+)",
    doc_template="show platform software steering-policy forwarding-manager r0 "
    "service-id <service-id>",
)
class ShowPlatformSoftwareSteeringPolicyServiceIdParser(
    BaseParser[
        ShowPlatformSoftwareSteeringPolicyServiceIdResult,
        "ShowPlatformSoftwareSteeringPolicyServiceIdResultWithNulls",
    ]
):
    """Parse steering service details and RLOCs."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.SECURITY}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareSteeringPolicyServiceIdResult:
        """Read steering service details and RLOCs."""
        lines = Lines.from_rows(cli_lines(output, aligned=True))
        lines.expect("Forwarding Manager policy-defn Redirect action metadata")
        header = lines.expect(
            r"Service ID:\s*(\d+),\s*Service VRF ID:\s*(\d+),\s*Firewall mode:\s*(.+)"
        )
        selector = lines.take(
            rf"Service Selector:\s*({COUNT}),"
            rf"\s*Service IP address:\s*({IPV4_ADDRESS}|{PLACEHOLDER})"
        )
        count = lines.value(rf"Number of RLOCs:\s*({COUNT})")
        entry = ServiceDetail(
            **service_fields(
                header[3],
                selector[1] if selector else "",
                selector[2] if selector else "",
                count or "",
            )
        )
        if heading := lines.take(r"\s*Priority\s+Weightage\s+VNID\s+RLOC IP address"):
            entry["rlocs"] = _rlocs(lines, heading[0])
            if not entry["rlocs"] and entry.get("number_of_rlocs") != 0:
                raise ValueError("Missing RLOC rows")
        lines.finish()
        return ShowPlatformSoftwareSteeringPolicyServiceIdResult(
            vrfs={header[2]: {header[1]: entry}}
        )
