"""Parse IOS-XE show system integrity all compliance nonce <nonce> output."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._security import Lines, has_value
from muninn.parsers.iosxe._system_integrity import (
    Chassis,
    Location,
    Signature,
    Slot,
    locations,
    signature,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_system_integrity_all_compliance_nonce import (
        ShowSystemIntegrityAllComplianceNonceResultWithNulls,
    )


Register = Annotated[str, SchemaDoc("Platform configuration register name.")]


class Compliance(TypedDict):
    """Compliance settings and disabled flags by register."""

    secure_boot: NotRequired[bool | str]
    tam_service: NotRequired[str]
    ldwm_envelope: NotRequired[bool | str]
    num_btlstage: NotRequired[int]
    bivlen: NotRequired[int]
    register_disabled: NotRequired[dict[Register, bool | str]]


class ComplianceReport(Location):
    """Signed compliance settings for one FRU."""

    compliance: Compliance
    signature: Signature


def _state(value: str) -> bool | str:
    return {"true": True, "false": False}.get(value, value)


def _read_compliance(lines: Lines, location: Location) -> ComplianceReport:
    lines.expect("Compliance:")
    settings = Compliance()
    if boot := lines.value(r"secure_boot:\s+(.+)"):
        settings["secure_boot"] = _state(boot)
    if service := lines.value(r"tam_service:\s+(.+)"):
        settings["tam_service"] = service
    if envelope := lines.value(r"ldwm_envelope:\s+(.+)"):
        settings["ldwm_envelope"] = _state(envelope)
    if (stages := lines.number(r"num_btlstage:\s+(.+)")) is not None:
        settings["num_btlstage"] = stages
    if (length := lines.number(r"bivlen:\s+(.+)")) is not None:
        settings["bivlen"] = length
    seen = set()
    while row := lines.take(r"register\.(\S+)\.disabled:\s+(.+)"):
        if row[1] in seen:
            raise ValueError(f"Duplicate register: {row[0]}")
        seen.add(row[1])
        if has_value(row[2]):
            settings.setdefault("register_disabled", {})[row[1]] = _state(row[2])
    if not settings:
        raise ValueError(f"Missing compliance settings: {lines.next_line}")
    return ComplianceReport(**location, compliance=settings, signature=signature(lines))


class ShowSystemIntegrityAllComplianceNonceResult(TypedDict):
    """Integrity data by chassis and slot."""

    chassis: dict[Chassis, dict[Slot, ComplianceReport]]


@register(
    OS.CISCO_IOSXE,
    r"show system integrity all compliance nonce (?P<nonce>\d+)",
    doc_template="show system integrity all compliance nonce <nonce>",
)
class ShowSystemIntegrityAllComplianceNonceParser(
    BaseParser[
        ShowSystemIntegrityAllComplianceNonceResult,
        "ShowSystemIntegrityAllComplianceNonceResultWithNulls",
    ]
):
    """Parse show system integrity all compliance nonce <nonce>."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowSystemIntegrityAllComplianceNonceResult:
        """Read show system integrity all compliance nonce <nonce> output."""
        return {"chassis": locations(output, _read_compliance)}
