"""Parse Linux vim-cmd vmsvc/getallvms output."""

import re
from typing import TYPE_CHECKING, Annotated, ClassVar, TypedDict

from muninn.os import OS
from muninn.parser import BaseParser
from muninn.registry import register
from muninn.schema import SchemaDoc
from muninn.tags import ParserTag

from ._shell_output import command_lines

if TYPE_CHECKING:
    from muninn.nulls.linux.vim_cmd_vmsvc_getallvms import (
        VimCmdVmsvcGetallvmsResultWithNulls,
    )

VmId = Annotated[str, SchemaDoc("Virtual machine ID.")]


class VirtualMachine(TypedDict):
    """Virtual machine inventory row."""

    name: str
    datastore: str
    file: str
    guest_os: str
    version: str


class VimCmdVmsvcGetallvmsResult(TypedDict):
    """Virtual machines keyed by ID."""

    vms: dict[VmId, VirtualMachine]


_ROW = re.compile(r"(\d+)\s+(.+\S|\S)\s+\[([^\]]+)\]\s+(.+\.vmx)\s+(\S+)\s+(\S+)")


@register(OS.LINUX, "vim-cmd vmsvc/getallvms")
class VimCmdVmsvcGetallvmsParser(
    BaseParser[VimCmdVmsvcGetallvmsResult, "VimCmdVmsvcGetallvmsResultWithNulls"]
):
    """Parse vim-cmd vmsvc/getallvms on Linux."""

    tags: ClassVar[frozenset[ParserTag]] = frozenset(
        {ParserTag.SYSTEM, ParserTag.INVENTORY}
    )

    @classmethod
    def parse(cls, output: str) -> VimCmdVmsvcGetallvmsResult:
        """Read the CLI output."""
        vms: dict[str, VirtualMachine] = {}
        for line in command_lines(output, "vim-cmd vmsvc/getallvms"):
            if not (m := _ROW.fullmatch(line)) or m[1] in vms:
                raise ValueError(line)
            vms[m[1]] = VirtualMachine(
                name=m[2], datastore=m[3], file=m[4], guest_os=m[5], version=m[6]
            )
        if not vms:
            raise ValueError("Missing virtual machines")
        return {"vms": vms}
