"""The documentation catalog reports the release that added each command."""

import runpy
from pathlib import Path

_SCRIPT = Path(__file__).parent.parent / "scripts" / "generate_catalog.py"


def test_added_in_is_the_oldest_release_with_the_command() -> None:
    """Respelled arguments keep their release; unreleased commands have none."""
    add_release_versions = runpy.run_path(str(_SCRIPT))["add_release_versions"]

    def entry(command: str) -> dict[str, object]:
        return {"os": "cisco_ios", "command": command}

    catalogs = {
        "v0.10.0": [entry("show ip route <prefix>"), entry("show clock")],
        "v0.9.0": [entry(r"show ip route (?P<address>\S+(?:/\d+)?)")],
        "main": [
            entry("show ip route <prefix>"),
            entry("show clock"),
            entry("show ntp status"),
        ],
    }
    add_release_versions(catalogs, ["v0.10.0", "v0.9.0"])

    assert [e.get("added_in") for e in catalogs["main"]] == ["v0.9.0", "v0.10.0", None]
    assert catalogs["v0.10.0"][0]["added_in"] == "v0.9.0"
