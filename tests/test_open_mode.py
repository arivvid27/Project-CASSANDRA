"""Open mode: with no valid license CASSANDRA still runs, with everything on; a good license is still honoured."""
import pytest

import main
from core import license as lic


@pytest.fixture(autouse=True)
def open_mode(monkeypatch, licensed):
    monkeypatch.delenv(lic.REQUIRE_ENV, raising=False)
    monkeypatch.delenv("CASSANDRA_LICENSE", raising=False)
    lic.reset_for_tests()


def test_no_license_file_runs_with_every_feature():
    status = lic.activate()
    assert status.valid and status.open_mode and "no license file" in status.reason
    for feature in lic.FEATURES:
        assert lic.require(feature) is lic.OPEN_LICENSE
    lic.check_agent_count(10_000)  # no cap


def test_summary_says_open_and_why():
    text = lic.summary(lic.activate())
    assert text.startswith("OPEN") and "all features" in text


def test_garbage_license_falls_back_to_open(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("not json")
    status = lic.activate(bad)
    assert status.valid and status.open_mode and "not valid" in status.reason


def test_expired_license_falls_back_to_open(licensed):
    path = licensed(expires="2001-01-01", install=False)
    status = lic.activate(path)
    assert status.valid and status.open_mode and "expired" in status.reason


def test_valid_license_is_still_honoured_including_its_cap(licensed):
    licensed(max_agents=2, features=["tui"])
    status = lic.activate()
    assert status.valid and not status.open_mode and status.license.licensee == "Test Co"
    with pytest.raises(lic.LicenseError):
        lic.check_agent_count(3)
    with pytest.raises(lic.LicenseError):
        lic.require("ebpf")


def test_strict_gate_can_be_switched_back_on(monkeypatch):
    monkeypatch.setenv(lic.REQUIRE_ENV, "1")
    lic.reset_for_tests()
    assert not lic.activate().valid
    with pytest.raises(lic.LicenseError):
        lic.require()


def test_cli_license_info_and_gate_pass_without_a_license(capsys):
    assert main.main(["--license-info"]) == 0
    assert capsys.readouterr().out.startswith("OPEN")
    assert main.license_gate(main.parse_args(["--pid", "1", "--telemetry", "x", "--intent", "i"]), "ebpf") is None
