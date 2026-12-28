"""Parse IOS-XE show cts role-based permissions output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, NotRequired, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import AddressFamily, SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cts_role_based_permissions import (
        ShowCtsRoleBasedPermissionsResultWithNulls,
    )

SourceGroup = Annotated[
    str, SchemaDoc("Source security group tag with an optional name or `Unknown`.")
]
DestinationGroup = Annotated[
    str, SchemaDoc("Destination security group tag with an optional name or `Unknown`.")
]


class Permission(TypedDict):
    """Ordered ACLs applied to a group pair or default policy."""

    configured: NotRequired[bool]
    acls: list[str]


class Family(TypedDict):
    """Permissions by source group and destination group."""

    default: NotRequired[Permission]
    groups: NotRequired[dict[SourceGroup, dict[DestinationGroup, Permission]]]


class ShowCtsRoleBasedPermissionsResult(TypedDict):
    """CTS permissions by IP family and RBACL monitoring settings."""

    families: dict[AddressFamily, Family]
    monitor_dynamic: NotRequired[str]
    monitor_configured: NotRequired[str]


_HEADER = re.compile(
    r"(IPv[46]) Role-based permissions "
    r"(?:default|from group (\S+) to group (\S+?))( \(configured\))?:"
)
_MONITOR = re.compile(
    r"RBACL Monitor All for (Dynamic|Configured) Policies\s*:\s*(\S+)"
)


def _permission(result: ShowCtsRoleBasedPermissionsResult, line: str) -> Permission:
    header = _HEADER.fullmatch(line)
    if not header:
        raise ValueError(f"Malformed permission: {line}")
    version, source, dest, configured = header.groups()
    family = result["families"].setdefault(version, {})
    policy = Permission(acls=[])
    if configured:
        policy["configured"] = True
    if source:
        destinations = family.setdefault("groups", {}).setdefault(source, {})
        if dest in destinations:
            raise ValueError(f"Repeated group pair: {line}")
        destinations[dest] = policy
    else:
        if "default" in family:
            raise ValueError(f"Repeated default: {line}")
        family["default"] = policy
    return policy


@register(
    OS.CISCO_IOSXE,
    r"show cts role-based permissions from (?P<source_sgt>\d+) "
    r"(?:to (?P<destination_sgt>\d+) )?(?P<family>ipv4|ipv6)",
    doc_template="show cts role-based permissions from <source-sgt> "
    "[to <destination-sgt>] <family>",
)
@register(
    OS.CISCO_IOSXE,
    r"show cts role-based permissions (?P<family>ipv4|ipv6)",
    doc_template="show cts role-based permissions <family>",
)
@register(OS.CISCO_IOSXE, "show cts role-based permissions default")
@register(
    OS.CISCO_IOSXE,
    r"show cts role-based permissions "
    r"from (?P<source_sgt>\d+) to (?P<destination_sgt>\d+)",
)
@register(OS.CISCO_IOSXE, r"show cts role-based permissions")
class ShowCtsRoleBasedPermissionsParser(
    BaseParser[
        ShowCtsRoleBasedPermissionsResult, "ShowCtsRoleBasedPermissionsResultWithNulls"
    ]
):
    """Parse show cts role-based permissions."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCtsRoleBasedPermissionsResult:
        """Extract show cts role-based permissions data."""
        result = ShowCtsRoleBasedPermissionsResult(families={})
        current: Permission | None = None
        in_footer = False
        for raw in output.splitlines():
            line = raw.strip()
            if re.match(r"IPv[46] Role-based permissions", line):
                if current and not current["acls"]:
                    raise ValueError("Missing policy ACLs")
                current = _permission(result, line)
                in_footer = False
            elif monitor := _MONITOR.fullmatch(line):
                in_footer = True
                if monitor[1] == "Dynamic":
                    result["monitor_dynamic"] = monitor[2]
                else:
                    result["monitor_configured"] = monitor[2]
            elif (
                current
                and not in_footer
                and raw[:1].isspace()
                and re.fullmatch(r"[\w.-]+(?: [\w.-]+)?", line)
            ):
                current["acls"].append(line)
        if current and not current["acls"]:
            raise ValueError("Missing policy ACLs")
        if not current and not in_footer:
            raise ValueError("Missing role-based permissions")
        return result
