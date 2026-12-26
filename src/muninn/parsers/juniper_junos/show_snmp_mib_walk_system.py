"""Parse Junos 'show snmp mib walk system' output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.parsers._fields import populated
from muninn.parsers.juniper_junos._output import (
    insert,
    output_lines,
)
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

if TYPE_CHECKING:
    from muninn.nulls.juniper_junos.show_snmp_mib_walk_system import (
        ShowSnmpMibWalkSystemResultWithNulls,
    )


ObjectName = Annotated[
    str, SchemaDoc("SNMP system object name including instance suffix.")
]


class ShowSnmpMibWalkSystemResult(TypedDict):
    """System MIB values indexed by the printed object identifier."""

    objects: dict[ObjectName, str | int]


@register(OS.JUNIPER_JUNOS, "show snmp mib walk system")
class ShowSnmpMibWalkSystemParser(
    BaseParser[ShowSnmpMibWalkSystemResult, "ShowSnmpMibWalkSystemResultWithNulls"]
):
    """Parse a system MIB walk."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset({ParserTag.SNMP})

    @classmethod
    def parse(cls, output: str) -> ShowSnmpMibWalkSystemResult:
        """Keep text objects intact, including numeric system names."""
        objects: dict[str, str | int] = {}
        for line in output_lines(output, cls.command):
            row = re.fullmatch(r"(\S+\.\d+)\s*=\s*(.*)", line)
            if not row:
                raise ValueError(f"Invalid MIB object: {line}")
            name, value = row.groups()
            if populated(value):
                numeric = name.startswith(("sysUpTime.", "sysServices."))
                insert(
                    objects,
                    name,
                    int(value) if numeric and value.isdecimal() else value,
                    line,
                )
        if not objects:
            raise ValueError("Missing system objects")
        return {"objects": objects}
