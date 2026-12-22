"""Parse ``show orchestrator local-properties`` on a Cisco SD-WAN Validator."""

from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.viptela._common import EMPTY, key_values, tables
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.viptela.show_orchestrator_local_properties import (
        ShowOrchestratorLocalPropertiesResultWithNulls,
    )

Instance = Annotated[str, SchemaDoc("Orchestrator instance number.")]


class OrchestratorInstance(TypedDict):
    """One orchestrator instance and the controllers it serves."""

    index: int
    port: int
    vsmarts: int
    vmanages: int
    state: str


class ShowOrchestratorLocalPropertiesResult(TypedDict):
    """Identity and certificates of the Validator, and its instances."""

    personality: NotRequired[str]
    sp_organization_name: NotRequired[str]
    organization_name: NotRequired[str]
    system_ip: NotRequired[str]
    certificate_status: NotRequired[str]
    root_ca_chain_status: NotRequired[str]
    root_ca_crl_status: NotRequired[str]
    certificate_validity: NotRequired[str]
    certificate_not_valid_before: NotRequired[str]
    certificate_not_valid_after: NotRequired[str]
    chassis_number: NotRequired[str]
    serial_number: NotRequired[str]
    number_active_wan_interfaces: NotRequired[int]
    protocol: NotRequired[str]
    instances: NotRequired[dict[Instance, OrchestratorInstance]]


_RENAME = {"chassis-num/unique-id": "chassis_number", "serial-num": "serial_number"}
_FIELDS = frozenset(ShowOrchestratorLocalPropertiesResult.__annotations__)


@register(OS.CISCO_VIPTELA, "show orchestrator local-properties")
class ShowOrchestratorLocalPropertiesParser(
    BaseParser[
        ShowOrchestratorLocalPropertiesResult,
        "ShowOrchestratorLocalPropertiesResultWithNulls",
    ]
):
    """Read the Validator's properties and its orchestrator instances."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SYSTEM})

    @classmethod
    def parse(cls, output: str) -> ShowOrchestratorLocalPropertiesResult:
        """Map each property line, then the instance table."""
        result: dict[str, object] = {}
        for key, value in key_values(output).items():
            name = _RENAME.get(key, key.replace("-", "_"))
            if name not in _FIELDS or value in EMPTY:
                continue
            if name == "number_active_wan_interfaces":
                if value.isdigit():
                    result[name] = int(value)
            else:
                result[name] = value
        for header, rows in tables(output):
            if "VSMARTS" in header and "VMANAGES" in header:
                instances = {
                    row[0]: OrchestratorInstance(
                        index=int(row[1]),
                        port=int(row[2]),
                        vsmarts=int(row[3]),
                        vmanages=int(row[4]),
                        state=row[5],
                    )
                    for row in rows
                    if len(row) == 6
                }
                result["instances"] = instances
        if "personality" not in result and "system_ip" not in result:
            raise ValueError("No orchestrator properties in the output")
        return cast("ShowOrchestratorLocalPropertiesResult", result)
