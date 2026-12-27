"""Parse IOS-XE FED interface policy bindings."""

import re
from typing import TYPE_CHECKING, ClassVar, NotRequired, TypedDict, cast

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._cli import NUMBER
from muninn.parsers.iosxe._fed_ifm import interface_name
from muninn.parsers.iosxe._fields import cli_lines, labeled_fields, named_blocks
from muninn.registry import register
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_platform_software_fed_acl_if_id import (
        ShowPlatformSoftwareFedAclIfIdResultWithNulls,
    )


class Interface(TypedDict, total=False):
    """Interface identity and policy binding handles."""

    intf_type: str
    interface: str
    mac: str
    intfinfo: str
    interface_handle: str
    interface_type: str
    if_id: str
    direction: str
    protocol_type: str
    policy_intface_handle: str
    policy_handle: str


class Policy(TypedDict, total=False):
    """Policy identifiers, protocol, feature, and ACL count."""

    policy_handle: str
    policy_name: str
    id: str
    protocol_id: str
    protocol: str
    feature_id: str
    feature: str
    number_of_acls: int


class ShowPlatformSoftwareFedAclIfIdResult(TypedDict):
    """Interface binding and the associated policy."""

    interface_info: Interface
    policy: NotRequired[Policy]


def _interface(lines: list[str]) -> Interface:
    labels = {
        "INTF_TYPE": "intf_type",
        "INTERFACE": "interface",
        "MAC": "mac",
        "intfinfo": "intfinfo",
        "Interface handle": "interface_handle",
        "Interface Type": "interface_type",
        "if-id": "if_id",
        "Direction": "direction",
        "Protocol Type": "protocol_type",
        "Policy Intface Handle": "policy_intface_handle",
        "Policy Handle": "policy_handle",
    }
    fields = []
    for line in lines:
        if match := re.fullmatch(r"##\s+INTFACE INFO:\s+\((INTF_TYPE: .+)\)", line):
            fields.append(match[1])
        elif line.startswith("MAC "):
            fields.append("MAC: " + line[4:])
        else:
            fields.append(line)
    result = cast(Interface, labeled_fields(fields, labels))
    if "interface" in result and " " not in result["interface"]:
        result["interface"] = interface_name(result["interface"])
    return result


def _policy(lines: list[str]) -> Policy:
    labels = {
        "Policy handle": "policy_handle",
        "Policy name": "policy_name",
        "ID": "id",
        "Protocol": "protocol",
        "Feature": "feature",
        "Protocol ID": "protocol_id",
        "Feature ID": "feature_id",
        "Number of ACLs": "number_of_acls",
    }
    fields = []
    for line in lines:
        if match := re.fullmatch(
            rf"(Protocol|Feature)\s*:\s*\[({NUMBER})\]\s*(.*)", line
        ):
            fields.extend([f"{match[1]} ID: {match[2]}", f"{match[1]}: {match[3]}"])
        elif re.match(r"(Protocol|Feature)\s*:\s*\[", line):
            raise ValueError(f"Invalid policy identifier: {line}")
        else:
            fields.append(line)
    return cast(Policy, labeled_fields(fields, labels, {"number_of_acls"}))


@register(
    OS.CISCO_IOSXE,
    r"show platform software fed switch (?P<switch>[^\s|]+) "
    r"(?P<mode>(?!(?:ifm|vt)\b)[^\s|]+) if-id (?P<if_id>(?:0x[\da-f]+|\d+))",
    doc_template="show platform software fed switch <switch> <mode> if-id <if-id>",
)
class ShowPlatformSoftwareFedAclIfIdParser(
    BaseParser[
        ShowPlatformSoftwareFedAclIfIdResult,
        "ShowPlatformSoftwareFedAclIfIdResultWithNulls",
    ]
):
    """Read FED interface policy bindings."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.PLATFORM, ParserTag.ACL}
    )

    @classmethod
    def parse(cls, output: str) -> ShowPlatformSoftwareFedAclIfIdResult:
        """Parse interface policy bindings."""
        rows = [
            line for line in cli_lines(output) if not re.fullmatch(r"[# ]+|-+", line)
        ]
        parts = named_blocks(
            rows, re.compile(r"#+\s*(Printing Interface Info|Policy information)\s*#+")
        )
        if not parts.get("Printing Interface Info"):
            raise ValueError(f"Missing interface information: {rows}")
        result = ShowPlatformSoftwareFedAclIfIdResult(
            interface_info=_interface(parts["Printing Interface Info"])
        )
        if "Policy information" in parts:
            result["policy"] = _policy(parts["Policy information"])
        return result
