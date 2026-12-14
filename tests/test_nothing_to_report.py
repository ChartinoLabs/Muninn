"""IOS-XR replies that mean a feature is not configured."""

import time

import pytest

from muninn import EmptyOutputError, Muninn, ParseError

TIMESTAMP = "Mon Dec 14 13:19:28.014 UTC\n"


@pytest.fixture(scope="module")
def runtime() -> Muninn:
    """Return a runtime with the built-in parsers."""
    muninn = Muninn()
    muninn.load_builtin_parsers()
    return muninn


@pytest.mark.parametrize("timestamp", ["", TIMESTAMP, "\n" + TIMESTAMP])
@pytest.mark.parametrize(
    ("command", "reply"),
    [
        ("show isis neighbors", "No IS-IS instances found\n"),
        ("show bgp vpnv4 unicast summary", "% BGP instance 'default' not active\n"),
        (
            "show bgp vrf EMPTY summary",
            "% None of the requested address families are configured"
            " for instance 'default'(40600)\n",
        ),
        ("show route ipv4 isis", "% No matching routes found\n"),
        ("show mpls interfaces", "\n"),
    ],
)
def test_iosxr_unconfigured_feature_is_empty_output(
    runtime: Muninn, timestamp: str, command: str, reply: str
) -> None:
    """A lone status line or timestamp counts as empty output."""
    with pytest.raises(EmptyOutputError):
        runtime.parse("ios-xr", command, timestamp + reply)


@pytest.mark.parametrize("extra", ["garbage\n", "% Invalid input detected\n"])
def test_iosxr_other_text_still_fails_to_parse(runtime: Muninn, extra: str) -> None:
    """Text beyond the known reply is not silently treated as empty."""
    with pytest.raises(ParseError):
        runtime.parse(
            "ios-xr", "show isis neighbors", "No IS-IS instances found\n" + extra
        )


def test_other_systems_are_unaffected(runtime: Muninn) -> None:
    """The IOS-XR replies mean nothing on other systems."""
    with pytest.raises(ParseError):
        runtime.parse("ios-xe", "show version", "No IS-IS instances found\n")


def test_long_whitespace_is_matched_quickly(runtime: Muninn) -> None:
    """Blank space around the output doesn't slow the check down."""
    output = TIMESTAMP + " \n" * 5000 + "garbage\n"
    start = time.perf_counter()
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", "show isis neighbors", output)
    with pytest.raises(ParseError):
        runtime.parse("ios-xr", "show isis neighbors", " \n" * 5000 + "garbage\n")
    assert time.perf_counter() - start < 1
