"""CISP interface registrations on IOS-XE."""

from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers.iosxe._command_output import command_body
from muninn.parsers.iosxe._fields import add
from muninn.parsers.iosxe._security import Lines
from muninn.patterns import INTERFACE_NAME
from muninn.registry import register
from muninn.schema import InterfaceName, SchemaDoc
from muninn.tags import ParserTag
from muninn.utils import canonical_interface_name

if TYPE_CHECKING:
    from muninn.nulls.iosxe.show_cisp_registrations import (
        ShowCispRegistrationsResultWithNulls,
    )

RegisteredUser = Annotated[str, SchemaDoc("CISP registered user name.")]


class Registration(TypedDict):
    """A user's role on the interface."""

    role: str


class ShowCispRegistrationsResult(TypedDict):
    """CISP registrations by interface and user."""

    interfaces: dict[InterfaceName, dict[RegisteredUser, Registration]]


@register(OS.CISCO_IOSXE, "show cisp registrations")
class ShowCispRegistrationsParser(
    BaseParser[ShowCispRegistrationsResult, "ShowCispRegistrationsResultWithNulls"]
):
    """Parse 'show cisp registrations'."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SECURITY})

    @classmethod
    def parse(cls, output: str) -> ShowCispRegistrationsResult:
        """Read all registered users following each interface name."""
        lines = Lines(command_body(output, "show cisp registrations"))
        lines.expect(r"Interface\(s\) with CISP registered user\(s\):")
        lines.expect("-+")
        result: ShowCispRegistrationsResult = {"interfaces": {}}
        while lines.rows:
            name = lines.expect(INTERFACE_NAME)[0]
            interface = canonical_interface_name(name, os=OS.CISCO_IOSXE)
            users: dict[str, Registration] = {}
            add(result["interfaces"], interface, users, name)
            while row := lines.take(r"(.+?)\s+\(([^)]+)\)"):
                add(users, row[1], {"role": row[2]}, row[0])
            if not users:
                raise ValueError(f"Expected user for {name}: {lines.next_line}")
        if not result["interfaces"]:
            raise ValueError("No CISP registrations")
        return result
