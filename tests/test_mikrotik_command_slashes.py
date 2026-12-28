"""RouterOS menu paths can be written with slashes."""

import pytest

from muninn.exceptions import ParserNotFoundError
from muninn.runtime import MuninnRuntime


@pytest.fixture(scope="module")
def runtime() -> MuninnRuntime:
    """Share one runtime with the built-in parsers."""
    runtime = MuninnRuntime()
    runtime.load_builtin_parsers()
    return runtime


@pytest.mark.parametrize(
    ("typed", "plain"),
    [
        ("/ip address print", "ip address print"),
        ("/ip/address/print", "ip address print"),
        ("ip/address/print", "ip address print"),
        ("/IP/address/print without-paging", "ip address print without-paging"),
        ("/tool/speed-test 192.0.2.1", "tool speed-test 192.0.2.1"),
        (
            "/interface/ethernet/monitor sfp1/1 once",
            "interface ethernet monitor sfp1/1 once",
        ),
    ],
)
def test_slash_forms_find_the_same_parser(
    runtime: MuninnRuntime, typed: str, plain: str
) -> None:
    """Slashes in the menu path don't change which parser is found."""
    find = runtime.registry.get_parser_candidates
    assert find("mikrotik_routeros", typed) == find("mikrotik_routeros", plain)


@pytest.mark.parametrize(
    ("os", "command"),
    [
        ("iosxe", "/show/version"),
        ("mikrotik_routeros", "/"),
        ("mikrotik_routeros", "/ip/address/print 10.0.0.0/24"),
    ],
)
def test_other_slashes_are_not_menu_paths(
    runtime: MuninnRuntime, os: str, command: str
) -> None:
    """Other platforms and arguments keep their slashes."""
    with pytest.raises(ParserNotFoundError):
        runtime.registry.get_parser_candidates(os, command)
