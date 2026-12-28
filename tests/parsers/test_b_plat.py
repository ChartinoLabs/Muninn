"""Check IOS-XE platform variants against shared captures."""

import json
import re
from pathlib import Path

import pytest

from muninn import EmptyOutputError, Muninn, ParseError, ParserNotFoundError

_ROOT = Path(__file__).parent / "iosxe"
_FED = "show platform software fed "
_CPM = "show platform software cpm switch active "
_TCAM = "show platform hardware fed switch active fwd-asic resource tcam table "
_FASTPATH = "show platform software infrastructure thread fastpath"
_MACS = "0011.2233.4455 00aa.bbcc.ddee"
_V4 = "192.0.2.1 198.51.100.2 17"
_V6 = "2001:db8::1 2001:db8::2 42 6"


@pytest.mark.parametrize(
    ("command", "fixture"),
    [
        ("show firmware version switch 7 fantray", "show_firmware_version_fantray"),
        ("show power inline consumption Gi1/4", "show_power_inline_consumption/002*"),
        ("show hw-module subslot 1 attribute", "show_hw-module_subslot_1_0_attribute"),
        (_FASTPATH, _FASTPATH.replace(" ", "_")),
        ("show platform sudi certificate", "show_platform_sudi_certificate_sign"),
        ("show idprom tan", "show_idprom_tan_switch_all/001_stack"),
        ("show post switch 2", "show_post/002_modules"),
        (
            "show diagnostic result module 1 test 1-3 detail",
            "show_diagnostic_result_switch_1_module_1_test_all_detail",
        ),
        *[
            (
                f"show logging onboard rp standby {section} detail",
                f"show_logging_onboard_rp_active_{section}_detail",
            )
            for section in ("counter", "clilog", "environment", "message")
        ],
        (_TCAM + "sghash asic_no all", (_TCAM + "sghash all").replace(" ", "_")),
        (
            _FED + "active ip route summary",
            "show_platform_software_fed_switch_active_ip_route_summary",
        ),
        *[
            (
                _CPM + "BP active counters " + name,
                (_CPM + "b0 counters " + name).replace(" ", "_"),
            )
            for name in ("drop", "interface lacp", "interface isis")
        ],
    ],
)
def test_shared_table(runtime: Muninn, command: str, fixture: str) -> None:
    """The alternate invocation and its echo leave every field unchanged."""
    path = next(_ROOT.glob(f"{fixture}/**/input.txt"))
    directory = path.parent.parent
    override = directory / "command.txt"
    original = (
        override.read_text().strip()
        if override.exists()
        else directory.name.replace("_", " ")
    )
    (released,) = runtime.registry.get_parser_candidates("iosxe", original)
    (variant,) = runtime.registry.get_parser_candidates("iosxe", command)
    assert variant.parser_cls is released.parser_cls

    text = path.read_text()
    echo = (
        command.replace(" ", "  ")
        if command.startswith((_CPM, "show diagnostic", "show post"))
        else command
    )
    if command.startswith("show post"):
        echo = echo.replace("show", "sh", 1)
    output = f"sw#{echo}\n" + text.removeprefix(original + "\n") + "\nsw#"
    expected = json.loads(path.with_name("expected.json").read_text())
    assert runtime.parse("iosxe", original, text) == expected
    assert runtime.parse("iosxe", command, output) == expected


def test_empty_echoes(runtime: Muninn) -> None:
    """Command spacing and prompts must not turn an empty reply into data."""
    post = (
        (_ROOT / "show_post/003_mixed/input.txt").read_text().partition("Switch 2")[0]
    )
    log = next(_ROOT.glob("show_logging_onboard_rp_active_clilog_detail/*/input.txt"))
    empty = re.sub(
        r"(?:^ +\d+ +show .*\n)+",
        "No summary data to display\n",
        log.read_text(),
        flags=re.M,
    )
    empty = re.sub(r"(?:^ +\d+/.*\n)+", "No continuous data\n", empty, flags=re.M)
    for command, reply in (
        ("show post switch 1", post),
        ("show logging onboard rp standby clilog detail", empty),
    ):
        echo = command.replace(" ", "  ")
        with pytest.raises(EmptyOutputError):
            runtime.parse("iosxe", command, f"sw#{echo}\r\n{reply}\r\nsw#")


@pytest.mark.parametrize(
    ("method", "args"),
    [
        ("mac-vlanid", "42"),
        ("mac-ip-protocol-v4", _V4),
        ("mac-ip-protocol-port-v4", _V4 + " 53 49152"),
        ("mac-ip-fl-nh-v6", _V6),
        ("mac-ip-fl-nh-port-v6", _V6 + " 443 49152"),
        ("mac-vlan-ip-protocol-v4", "42 " + _V4),
        ("mac-vlan-ip-protocol-port-v4", "42 " + _V4 + " 53 49152"),
        ("mac-vlan-ip-fl-nh-v6", "42 " + _V6),
        ("mac-vlan-ip-fl-nh-port-v6", "42 " + _V6 + " 443 49152"),
    ],
)
def test_load_balance(runtime: Muninn, method: str, args: str) -> None:
    """Both MAC argument counts resolve uniquely with the same result."""
    output = next(_ROOT.glob("*etherchannel*mac-ip-protocol-v4*/001_*/input.txt"))
    prefix = _FED + f"switch 3 etherchannel 22 load-balance {method} "
    original = f"{prefix}{_MACS.split()[0]} {args}"
    command = f"{prefix}{_MACS} {args}"
    (released,) = runtime.registry.get_parser_candidates("iosxe", original)
    (variant,) = runtime.registry.get_parser_candidates("iosxe", command)
    assert variant.parser_cls is released.parser_cls
    expected = {"dest_port": "GigabitEthernet1/0/2"}
    assert runtime.parse("iosxe", original, output.read_text()) == expected
    assert runtime.parse("iosxe", command, output.read_text()) == expected
    for invalid in (
        command.rsplit(" ", 1)[0],
        command.replace("switch 3", "switch detail"),
        command.replace(_MACS.split()[0], "interface"),
        command.rsplit(" ", 1)[0] + " summary",
    ):
        with pytest.raises(ParserNotFoundError):
            runtime.parse("iosxe", invalid, output.read_text())


def test_invalid_diagnostic_row(runtime: Muninn) -> None:
    """The released diagnostic parser rejects unreadable test fields."""
    path = next(_ROOT.glob("show_diagnostic_result_module*Fantray*/*/input.txt"))
    text = path.read_text().replace("Total run count", "broken row", 1)
    with pytest.raises(ParseError, match="broken row"):
        runtime.parse(
            "iosxe", "show diagnostic result module 1 test TestFantray detail", text
        )


def test_diagnostic_state(runtime: Muninn) -> None:
    """A new result symbol survives with its printed meaning."""
    command = "show diagnostic result module 5 test TestFantray detail"
    path = next(_ROOT.glob("show_diagnostic_result_module*Fantray*/*/input.txt"))
    text = path.read_text().replace("U = Untested", "S = Skipped").replace("> .", "> S")
    result = runtime.parse("iosxe", command, text)
    assert result["tests"]["2"]["result"] == "S"
    assert result["legend"]["S"] == "Skipped"


@pytest.mark.parametrize(
    "command",
    [
        "show post switch all",
        "show power inline consumption detail",
        "show power inline consumption Gi1/4|count",
        "show diagnostic result module 2 test summary detail",
        _TCAM.replace("switch active", "switch all") + "sghash asic_no all",
        _FED + "Any ip route summary",
        _FED + "standby active vp summary interface if_id 183",
        "show logging onboard rp active message continuous continuous",
        "show logging onboard switch switch_num rp active uptime detail",
    ],
)
def test_invalid_arguments(runtime: Muninn, command: str) -> None:
    """Reject misplaced keywords, filters, and literal argument placeholders."""
    with pytest.raises(ParserNotFoundError):
        runtime.registry.get_parser_candidates("iosxe", command)
