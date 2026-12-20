"""Output without data raises the same exception however it is parsed."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from muninn import (
    CommandRejectedError,
    EmptyOutputError,
    FeatureNotEnabledError,
    Muninn,
    MuninnError,
    ParseError,
)
from muninn.models.iosxe.show_ip_interface import ShowIpInterfaceModel
from muninn.parser import BaseParser
from muninn.parsers.iosxe.show_cdp import ShowCdpParser
from muninn.parsers.iosxe.show_ip_interface import ShowIpInterfaceParser
from muninn.registry import register

FIXTURES = Path(__file__).parent / "parsers"
REJECTED = "% Invalid input detected at '^' marker."


@pytest.fixture(scope="module")
def runtime() -> Muninn:
    """Shared runtime instance with built-in parsers loaded."""
    return Muninn()


def _raised(parse: Callable[..., Any], *args: str) -> type[Exception]:
    with pytest.raises(MuninnError) as error:
        parse(*args)
    return error.type


def _direct(runtime: Muninn, os: str, command: str) -> type[BaseParser[Any, Any]]:
    runtime.load_builtin_parsers()
    return runtime.registry.get_parser_candidates(os, command)[0].parser_cls


@pytest.mark.parametrize(
    ("os", "fixture"),
    [
        ("ios", "show_archive/002_not_enabled"),
        ("ios", "show_lldp_interface/002_lldp_not_enabled"),
        ("ios", "show_snmp_view/001_basic"),
        ("iosxe", "show_archive/003_disabled"),
        ("iosxe", "show_bgp_ipv6_unicast/003_bgp_not_active"),
        ("iosxe", "show_cdp_neighbors/008_not_enabled"),
        ("iosxe", "show_lldp_interface/002_lldp_not_enabled"),
        ("iosxe", "show_lldp_neighbors/004_not_enabled"),
    ],
)
def test_feature_not_enabled(runtime: Muninn, os: str, fixture: str) -> None:
    """Captures that only say the feature is off raise, with or without a prompt."""
    command = fixture.partition("/")[0].replace("_", " ")
    output = (FIXTURES / os / fixture / "input.txt").read_text()
    parser = _direct(runtime, os, command)
    for text in (output, f"R1#{command}\n{output}\n\nR1#"):
        assert _raised(runtime.parse, os, command, text) is FeatureNotEnabledError
        assert _raised(parser.parse, text) is FeatureNotEnabledError


def test_status_command_returns_the_disabled_state() -> None:
    """A command whose job is to report the feature's status returns it."""
    assert ShowCdpParser.parse("% CDP is not enabled")["cdp_enabled"] is False


def test_another_feature_is_not_this_command(runtime: Muninn) -> None:
    """A reply about a feature the command doesn't name is unrecognized."""
    raised = _raised(runtime.parse, "iosxe", "show version", "% CDP is not enabled")
    assert raised is ParseError


@pytest.mark.parametrize(
    ("output", "expected"),
    [
        ("", EmptyOutputError),
        (" \n", EmptyOutputError),
        (REJECTED, CommandRejectedError),
        (
            f"R1#show ip interfacee\n              ^\n{REJECTED}\n\nR1#",
            CommandRejectedError,
        ),
        ("% Incomplete command.", CommandRejectedError),
        ('% Ambiguous command:  "show ip int"', CommandRejectedError),
        ("unrecognized", ParseError),
        # Text that also has data is not a rejection.
        ("a\nb\nc\nd\n" + REJECTED, ParseError),
    ],
)
def test_every_way_to_parse_raises_the_same(
    runtime: Muninn, output: str, expected: type[Exception]
) -> None:
    """``Muninn``, the parser and the model agree."""
    args = ("iosxe", "show ip interface", output)
    assert _raised(runtime.parse, *args) is expected
    assert _raised(runtime.parse_with_nulls, *args) is expected
    assert _raised(ShowIpInterfaceParser.parse, output) is expected
    assert _raised(ShowIpInterfaceParser.parse_with_nulls, output) is expected
    assert _raised(ShowIpInterfaceModel.parse, output) is expected


def test_parse_from_a_mixin_is_checked_too(runtime: Muninn) -> None:
    """``show inventory`` gets its ``parse`` from a class that isn't a parser."""
    parser = _direct(runtime, "ios", "show inventory")
    assert _raised(parser.parse, "") is EmptyOutputError
    assert _raised(parser.parse, "unrecognized") is ParseError


def test_direct_call_keeps_data_that_one_os_calls_empty(runtime: Muninn) -> None:
    """The parser serves IOS too, where ``Muninn`` treats this table as empty."""
    case = FIXTURES / "iosxe/show_cdp_neighbors/009_no_neighbors/input.txt"
    parser = _direct(runtime, "iosxe", "show cdp neighbors")
    assert parser.parse(case.read_text()) == {"neighbors": {}, "total_entries": 0}


def test_broader_exceptions_still_catch() -> None:
    """Code that catches the older exceptions keeps working."""
    assert issubclass(FeatureNotEnabledError, EmptyOutputError)
    assert issubclass(CommandRejectedError, ParseError)


def test_direct_call_keeps_the_cause() -> None:
    """The parser's own error is still there to debug with."""
    with pytest.raises(ParseError) as error:
        ShowIpInterfaceParser.parse("unrecognized")
    assert isinstance(error.value.__cause__, ValueError)


def test_parsers_can_call_each_other() -> None:
    """A parser that calls another one still sees its original error."""

    @register("iosxe", "show inner")
    class Inner(BaseParser[dict[str, str]]):
        @classmethod
        def parse(cls, output: str) -> dict[str, str]:
            raise ValueError(output)

    @register("iosxe", "show outer")
    class Outer(BaseParser[dict[str, str]]):
        @classmethod
        def parse(cls, output: str) -> dict[str, str]:
            try:
                return Inner.parse(output)
            except ValueError:
                return {"inner": "failed"}

    assert Outer.parse("text") == {"inner": "failed"}
    with pytest.raises(ParseError):
        Inner.parse("text")


def test_parser_can_raise_for_its_own_output() -> None:
    """``Muninn`` doesn't turn a parser's specific exception into ParseError."""

    @register("iosxe", "show thing")
    class Thing(BaseParser[dict[str, str]]):
        @classmethod
        def parse(cls, output: str) -> dict[str, str]:
            raise FeatureNotEnabledError("cisco_iosxe", "show thing", output)

    runtime = Muninn(autoload_builtins=False)
    runtime.registry.register_parser("iosxe", "show thing", Thing, "local")
    args = ("iosxe", "show thing", "thing: off")
    assert _raised(runtime.parse, *args) is FeatureNotEnabledError
    assert _raised(Thing.parse, "thing: off") is FeatureNotEnabledError
