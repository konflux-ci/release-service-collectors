import importlib
import json
import os
import sys
from collections import namedtuple
from unittest.mock import MagicMock

import pytest

# Mock the diffused module before importing the collector
sys.modules['diffused'] = MagicMock()
sys.modules['diffused.report'] = MagicMock()

# Import module (no hyphen in the name, but keep the importlib pattern for consistency)
cve = importlib.import_module("lib.cve")

ExternalCommands = cve.ExternalCommands
read_json = cve.read_json
validate_resource_name = cve.validate_resource_name
extract_nested_string = cve.extract_nested_string
get_snapshot_name = cve.get_snapshot_name
get_snapshot_namespace = cve.get_snapshot_namespace
get_components_from_snapshot = cve.get_components_from_snapshot
validate_container_image = cve.validate_container_image
scan_component = cve.scan_component
collect = cve.collect
gating_records = cve.gating_records
fetch_errata = cve.fetch_errata
build_rhsa_summary = cve.build_rhsa_summary
summarize = cve.summarize


MockCompletedProcess = namedtuple('MockCompletedProcess', ['returncode', 'stdout', 'stderr'])
MockResponse = namedtuple('MockResponse', ['status_code', 'json', 'text'])


mock_release_data = {
    "spec": {"snapshot": "test-snapshot"},
    "metadata": {"namespace": "test-namespace"}
}

mock_snapshot_data = {
    "spec": {
        "components": [
            {"name": "component1", "containerImage": "registry.io/image1:v1@sha256:abc123"},
            {"name": "component2", "containerImage": "registry.io/image2:v1@sha256:def456"}
        ]
    }
}

# A trimmed ACS raw_result with a couple of vulnerability entries.
mock_raw_result = {
    "result": {
        "summary": {"CRITICAL": 1, "IMPORTANT": 1},
        "vulnerabilities": [
            {
                "cveId": "CVE-2024-1234",
                "cveSeverity": "IMPORTANT",
                "cveCVSS": 7.5,
                "cveInfo": "https://access.redhat.com/security/cve/CVE-2024-1234",
                "advisoryId": "RHSA-2024:1234",
                "advisoryInfo": "https://access.redhat.com/errata/RHSA-2024:1234",
                "componentName": "some-package",
                "componentVersion": "1.0.0-1.el8",
                "componentFixedVersion": "0:1.0.0-2.el8",
            },
            {
                "cveId": "CVE-2024-5678",
                "cveSeverity": "CRITICAL",
                "cveCVSS": 9.1,
                "cveInfo": "https://access.redhat.com/security/cve/CVE-2024-5678",
                "advisoryId": "",
                "advisoryInfo": "",
                "componentName": "another-package",
                "componentVersion": "2.0.0",
                "componentFixedVersion": "",
            },
        ],
    }
}


# ExternalCommands

def test_run_kubectl_success(monkeypatch):
    def mock_subprocess_run(cmd, check, capture_output, text, timeout):
        assert cmd[0] == "kubectl"
        assert cmd[1:] == ["get", "pods"]
        assert timeout == cve.KUBECTL_TIMEOUT_SECONDS  # kubectl is bounded by a timeout
        return MockCompletedProcess(returncode=0, stdout='{"items": []}', stderr="")

    monkeypatch.setattr("subprocess.run", mock_subprocess_run)
    assert ExternalCommands().run_kubectl(["get", "pods"]) == '{"items": []}'


def test_run_command_surfaces_stderr_as_runtime_error(monkeypatch):
    import subprocess

    def mock_subprocess_run(cmd, check, capture_output, text, timeout):
        raise subprocess.CalledProcessError(
            returncode=1, cmd=cmd, stderr="Error from server (Forbidden)"
        )

    monkeypatch.setattr("subprocess.run", mock_subprocess_run)
    with pytest.raises(RuntimeError, match="Error from server \\(Forbidden\\)"):
        ExternalCommands().run_kubectl(["get", "snapshot", "x"])


def test_run_kubectl_timeout_as_runtime_error(monkeypatch):
    import subprocess

    def mock_subprocess_run(cmd, check, capture_output, text, timeout):
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)

    monkeypatch.setattr("subprocess.run", mock_subprocess_run)
    with pytest.raises(RuntimeError, match="timed out"):
        ExternalCommands().run_kubectl(["get", "snapshot", "x"])


# validate_resource_name

def test_validate_resource_name_ok():
    assert validate_resource_name("my-snapshot-1.2", "snapshot") == "my-snapshot-1.2"


@pytest.mark.parametrize("bad", ["--server=https://evil", "-n", "a b", "UPPER", "a/b", "", "x" * 254])
def test_validate_resource_name_rejects(bad):
    with pytest.raises(ValueError, match="must be a DNS-1123 name"):
        validate_resource_name(bad, "snapshot")


# read_json

def test_read_json_valid(tmp_path):
    f = tmp_path / "data.json"
    f.write_text(json.dumps({"a": 1}))
    assert read_json(str(f)) == {"a": 1}


def test_read_json_invalid(tmp_path):
    f = tmp_path / "data.json"
    f.write_text("not json")
    assert read_json(str(f)) is None


# extract_nested_string / snapshot accessors

def test_get_snapshot_name_and_namespace():
    assert get_snapshot_name(mock_release_data) == "test-snapshot"
    assert get_snapshot_namespace(mock_release_data) == "test-namespace"


def test_extract_nested_string_missing_key():
    with pytest.raises(ValueError):
        extract_nested_string({"spec": {}}, "spec", "snapshot")


def test_extract_nested_string_missing_intermediate_key():
    with pytest.raises(ValueError, match="Missing 'spec' key"):
        extract_nested_string({}, "spec", "snapshot")


def test_extract_nested_string_intermediate_not_dict():
    with pytest.raises(ValueError, match="must be a dictionary"):
        extract_nested_string({"spec": "oops"}, "spec", "snapshot")


def test_extract_nested_string_not_a_string():
    with pytest.raises(ValueError, match="must be a string"):
        extract_nested_string({"spec": {"snapshot": 123}}, "spec", "snapshot")


def test_extract_nested_string_empty():
    with pytest.raises(ValueError, match="cannot be empty"):
        extract_nested_string({"spec": {"snapshot": "  "}}, "spec", "snapshot")


# get_snapshot_data / get_components_from_snapshot

def test_get_snapshot_data_parses_kubectl_output():
    runner = MagicMock()
    runner.run_kubectl.return_value = json.dumps(mock_snapshot_data)
    data = cve.get_snapshot_data("ns", "snap", runner)
    assert data == mock_snapshot_data
    # "--" ends option parsing; the snapshot name is passed positionally after it
    runner.run_kubectl.assert_called_once_with(
        ["get", "snapshot", "-n", "ns", "-ojson", "--", "snap"]
    )


def test_get_snapshot_data_rejects_flag_like_snapshot():
    runner = MagicMock()
    with pytest.raises(ValueError, match="must be a DNS-1123 name"):
        cve.get_snapshot_data("ns", "--server=https://evil.example", runner)
    runner.run_kubectl.assert_not_called()


def test_get_snapshot_data_rejects_flag_like_namespace():
    runner = MagicMock()
    with pytest.raises(ValueError, match="must be a DNS-1123 name"):
        cve.get_snapshot_data("--server=https://evil.example", "snap", runner)
    runner.run_kubectl.assert_not_called()


def test_get_components_from_snapshot_returns_components():
    runner = MagicMock()
    runner.run_kubectl.return_value = json.dumps(mock_snapshot_data)
    components = get_components_from_snapshot("ns", "snap", runner)
    assert [c["name"] for c in components] == ["component1", "component2"]


def test_get_components_from_snapshot_no_components():
    runner = MagicMock()
    runner.run_kubectl.return_value = json.dumps({"spec": {}})
    assert get_components_from_snapshot("ns", "snap", runner) == []


# validate_container_image

def test_validate_container_image_ok():
    assert validate_container_image("registry.io/img:v1", "comp") == "registry.io/img:v1"


@pytest.mark.parametrize("bad", [None, "", "   ", 123])
def test_validate_container_image_fails_closed(bad):
    with pytest.raises(ValueError):
        validate_container_image(bad, "comp")


# scan_component

def test_scan_component_passes_through_and_tags(monkeypatch):
    report = MagicMock()
    report.raw_result = mock_raw_result
    scan_report = MagicMock(return_value=report)
    monkeypatch.setattr(cve, "ScanReport", scan_report)

    records = scan_component("my-component", "registry.io/img:v1")

    # the scan target/scanner/type must be exactly what we intend to run
    scan_report.assert_called_once_with(
        image="registry.io/img:v1", scanner="acs", scan_type="image", timeout=None
    )
    assert len(records) == 2
    # original scanner fields are preserved verbatim, plus konfluxComponent is added
    assert records[0]["cveId"] == "CVE-2024-1234"
    assert records[0]["advisoryId"] == "RHSA-2024:1234"
    assert records[0]["konfluxComponent"] == "my-component"
    assert all(r["konfluxComponent"] == "my-component" for r in records)


def test_scan_component_forwards_timeout(monkeypatch):
    report = MagicMock()
    report.raw_result = mock_raw_result
    scan_report = MagicMock(return_value=report)
    monkeypatch.setattr(cve, "ScanReport", scan_report)

    scan_component("my-component", "registry.io/img:v1", timeout=120)
    scan_report.assert_called_once_with(
        image="registry.io/img:v1", scanner="acs", scan_type="image", timeout=120
    )


def test_scan_component_preserves_unexpected_fields(monkeypatch):
    report = MagicMock()
    report.raw_result = {"result": {"vulnerabilities": [{"cveId": "CVE-1", "newAcsField": "x"}]}}
    monkeypatch.setattr(cve, "ScanReport", MagicMock(return_value=report))

    records = scan_component("comp", "img")
    assert records == [{"cveId": "CVE-1", "newAcsField": "x", "konfluxComponent": "comp"}]


def test_scan_component_no_vulnerabilities(monkeypatch):
    # clean / unsupported image: ACS returns a "result" with a summary and no
    # "vulnerabilities" key (real shape observed from a Fedora image scan)
    report = MagicMock()
    report.raw_result = {"result": {"summary": {
        "CRITICAL": 0, "IMPORTANT": 0, "LOW": 0, "MODERATE": 0,
        "TOTAL-COMPONENTS": 0, "TOTAL-VULNERABILITIES": 0,
    }}}
    monkeypatch.setattr(cve, "ScanReport", MagicMock(return_value=report))

    assert scan_component("comp", "img") == []


@pytest.mark.parametrize("raw", [{}, {"result": None}, {"result": "oops"}, {"summary": {}}])
def test_scan_component_fails_closed_on_malformed_result(monkeypatch, raw):
    # a successful (non-None) response that is not a scan report must fail closed,
    # not be reported as a clean image
    report = MagicMock()
    report.raw_result = raw
    monkeypatch.setattr(cve, "ScanReport", MagicMock(return_value=report))

    with pytest.raises(RuntimeError, match="missing 'result' object"):
        scan_component("comp", "img")


def test_scan_component_fails_closed(monkeypatch):
    # ScanReport.raw_result raises on scan failure (e.g. ACS unreachable)
    report = MagicMock()
    type(report).raw_result = property(lambda self: (_ for _ in ()).throw(RuntimeError("ACS unreachable")))
    monkeypatch.setattr(cve, "ScanReport", MagicMock(return_value=report))

    with pytest.raises(RuntimeError, match="ACS unreachable"):
        scan_component("comp", "img")


# collect

def _patch_collect(monkeypatch, argv, release_exists=True, components=None, roxctl=True):
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(cve.os.path, "isfile", lambda p: release_exists)
    monkeypatch.setattr(cve, "read_json", lambda p: mock_release_data)
    monkeypatch.setattr(
        cve, "get_components_from_snapshot",
        lambda ns, name, runner: components if components is not None else mock_snapshot_data["spec"]["components"]
    )
    monkeypatch.setattr(cve.shutil, "which", lambda c: "/usr/bin/roxctl" if roxctl else None)


def test_collect_aggregates_all_components(monkeypatch):
    _patch_collect(monkeypatch, ["cve.py", "tenant", "--release", "r.json"])

    calls = []

    def fake_scan(name, image):
        calls.append((name, image))
        return [{"cveId": f"CVE-{name}", "konfluxComponent": name}]

    monkeypatch.setattr(cve, "scan_component", fake_scan)

    result = collect(cmd_runner=MagicMock())
    comps = {r["konfluxComponent"] for r in result["cves"]}
    assert comps == {"component1", "component2"}
    assert len(result["cves"]) == 2
    # each component is scanned with its own containerImage
    assert calls == [
        ("component1", "registry.io/image1:v1@sha256:abc123"),
        ("component2", "registry.io/image2:v1@sha256:def456"),
    ]


def test_collect_defaults_cmd_runner(monkeypatch):
    # when no cmd_runner is passed, collect() builds its own ExternalCommands
    _patch_collect(monkeypatch, ["cve.py", "--release", "r.json"])
    monkeypatch.setattr(cve, "scan_component", lambda name, image: [])
    built = MagicMock()
    monkeypatch.setattr(cve, "ExternalCommands", MagicMock(return_value=built))

    result = collect()
    assert result == {"cves": []}
    cve.ExternalCommands.assert_called_once_with()


def test_collect_empty_release_file(monkeypatch):
    _patch_collect(monkeypatch, ["cve.py", "--release", "r.json"])
    monkeypatch.setattr(cve, "read_json", lambda p: {})
    with pytest.raises(ValueError, match="Empty release file"):
        collect(cmd_runner=MagicMock())


def test_collect_runs_without_previous_release(monkeypatch):
    # previousRelease is accepted but never read; collection still happens
    _patch_collect(monkeypatch, ["cve.py", "--release", "r.json", "--previousRelease", "prev.json"])
    monkeypatch.setattr(cve, "scan_component", lambda name, image: [])

    result = collect(cmd_runner=MagicMock())
    assert result == {"cves": []}


def test_collect_missing_release_file(monkeypatch):
    _patch_collect(monkeypatch, ["cve.py", "--release", "nope.json"], release_exists=False)
    with pytest.raises(FileNotFoundError):
        collect(cmd_runner=MagicMock())


def test_collect_no_components(monkeypatch):
    _patch_collect(monkeypatch, ["cve.py", "--release", "r.json"], components=[])
    with pytest.raises(ValueError, match="No components"):
        collect(cmd_runner=MagicMock())


def test_collect_roxctl_missing(monkeypatch):
    _patch_collect(monkeypatch, ["cve.py", "--release", "r.json"], roxctl=False)
    with pytest.raises(RuntimeError, match="roxctl"):
        collect(cmd_runner=MagicMock())


def test_collect_fails_closed_on_scan_error(monkeypatch):
    _patch_collect(monkeypatch, ["cve.py", "--release", "r.json"])

    def boom(name, image):
        raise RuntimeError("ACS unreachable")

    monkeypatch.setattr(cve, "scan_component", boom)
    with pytest.raises(RuntimeError, match="ACS unreachable"):
        collect(cmd_runner=MagicMock())


def test_collect_fails_closed_on_missing_image(monkeypatch):
    _patch_collect(
        monkeypatch, ["cve.py", "--release", "r.json"],
        components=[{"name": "component1"}]  # no containerImage
    )
    with pytest.raises(ValueError, match="containerImage"):
        collect(cmd_runner=MagicMock())


# filtering: gating_records / fetch_errata / build_rhsa_summary / summarize

def _record(severity="IMPORTANT", advisory="RHSA-2024:1234", cve="CVE-2024-1", component="comp"):
    return {
        "cveId": cve,
        "cveSeverity": severity,
        "advisoryId": advisory,
        "konfluxComponent": component,
    }


def _errata(rhsa, released_on="2024-08-03T14:37:22Z"):
    return {"RHSA": rhsa, "released_on": released_on, "severity": "important"}


def _mock_get(payload, status_code=200):
    def mock_get(url, timeout=None):
        return MockResponse(status_code=status_code, json=lambda: payload, text="")
    return mock_get


def test_gating_records_keeps_critical_and_important_with_rhsa():
    cves = [
        _record(severity="CRITICAL", advisory="RHSA-2024:1"),
        _record(severity="IMPORTANT", advisory="RHSA-2024:2"),
    ]
    assert [r["advisoryId"] for r in gating_records(cves)] == ["RHSA-2024:1", "RHSA-2024:2"]


@pytest.mark.parametrize("severity", ["MODERATE", "LOW", "UNKNOWN"])
def test_gating_records_drops_non_gating_severity(severity):
    assert gating_records([_record(severity=severity)]) == []


@pytest.mark.parametrize("advisory", ["", "RHBA-2024:1", "RHEA-2024:1", "whatever"])
def test_gating_records_drops_non_rhsa_advisory(advisory):
    assert gating_records([_record(advisory=advisory)]) == []


def test_gating_records_normalizes_whitespace():
    assert gating_records([_record(advisory="  RHSA-2024:1234  ")])[0]["advisoryId"] == "RHSA-2024:1234"


@pytest.mark.parametrize("advisory", ["RHSA-24:1", "RHSA-2024-1", "RHSA-2024:", "rhsa-2024:1x"])
def test_gating_records_raises_on_malformed_rhsa(advisory):
    with pytest.raises(ValueError, match="malformed RHSA"):
        gating_records([_record(advisory=advisory)])


def test_gating_records_ignores_non_string_advisory():
    rec = _record()
    rec["advisoryId"] = None
    assert gating_records([rec]) == []


def test_fetch_errata_empty_returns_empty():
    assert fetch_errata([]) == {}


def test_fetch_errata_keys_by_rhsa(monkeypatch):
    payload = [_errata("RHSA-2024:1"), _errata("RHSA-2024:2")]
    monkeypatch.setattr(cve.requests, "get", _mock_get(payload))
    errata = fetch_errata(["RHSA-2024:2", "RHSA-2024:1", "RHSA-2024:1"])
    assert set(errata) == {"RHSA-2024:1", "RHSA-2024:2"}


def test_fetch_errata_batches_unique_sorted(monkeypatch):
    seen = {}

    def mock_get(url, timeout=None):
        seen["url"] = url
        return MockResponse(
            status_code=200, json=lambda: [_errata("RHSA-2024:1"), _errata("RHSA-2024:2")], text=""
        )

    monkeypatch.setattr(cve.requests, "get", mock_get)
    fetch_errata(["RHSA-2024:2", "RHSA-2024:1", "RHSA-2024:2"])
    assert seen["url"].endswith("rhsa_ids=RHSA-2024:1,RHSA-2024:2")


def test_fetch_errata_fails_closed_on_missing(monkeypatch):
    monkeypatch.setattr(cve.requests, "get", _mock_get([]))
    with pytest.raises(RuntimeError, match="no Security Data API entry for: RHSA-2024:1"):
        fetch_errata(["RHSA-2024:1"])


def test_fetch_errata_raises_on_non_200(monkeypatch):
    monkeypatch.setattr(cve.requests, "get", _mock_get([], status_code=503))
    with pytest.raises(RuntimeError, match="503"):
        fetch_errata(["RHSA-2024:1"])


def test_fetch_errata_raises_on_non_list(monkeypatch):
    monkeypatch.setattr(cve.requests, "get", _mock_get({"error": "x"}))
    with pytest.raises(ValueError, match="unexpected"):
        fetch_errata(["RHSA-2024:1"])


@pytest.mark.parametrize("exc", [
    cve.requests.exceptions.Timeout,
    cve.requests.exceptions.ConnectionError,
    cve.requests.exceptions.SSLError,
])
def test_fetch_errata_wraps_transport_errors_as_runtime_error(monkeypatch, exc):
    def boom(url, timeout=None):
        raise exc("boom")

    monkeypatch.setattr(cve.requests, "get", boom)
    with pytest.raises(RuntimeError, match="Security Data API request failed"):
        fetch_errata(["RHSA-2024:1"])


def test_fetch_errata_fails_closed_on_entry_missing_rhsa_key(monkeypatch):
    # a 200 list whose object omits the RHSA key must not raise KeyError; the gating
    # RHSA is then simply absent -> the named missing-id RuntimeError (exit 1)
    monkeypatch.setattr(cve.requests, "get", _mock_get([{"released_on": "2024-01-01T00:00:00Z"}]))
    with pytest.raises(RuntimeError, match="no Security Data API entry for: RHSA-2024:1"):
        fetch_errata(["RHSA-2024:1"])


def test_build_rhsa_summary_groups_and_dedupes():
    records = [
        _record(severity="IMPORTANT", advisory="RHSA-2024:1", cve="CVE-2", component="b"),
        _record(severity="IMPORTANT", advisory="RHSA-2024:1", cve="CVE-1", component="a"),
        _record(severity="IMPORTANT", advisory="RHSA-2024:1", cve="CVE-1", component="a"),
    ]
    summary = build_rhsa_summary(records, {"RHSA-2024:1": _errata("RHSA-2024:1")})
    assert summary["rhsa"]["CRITICAL"] == []
    assert summary["rhsa"]["IMPORTANT"] == [{
        "advisory": "RHSA-2024:1",
        "released_on": "2024-08-03T14:37:22Z",
        "cves": ["CVE-1", "CVE-2"],
        "components": ["a", "b"],
    }]


def test_build_rhsa_summary_most_severe_bucket():
    # an RHSA referenced by both an IMPORTANT and a CRITICAL CVE lands in CRITICAL
    records = [
        _record(severity="IMPORTANT", advisory="RHSA-2024:1", cve="CVE-1"),
        _record(severity="CRITICAL", advisory="RHSA-2024:1", cve="CVE-2"),
    ]
    summary = build_rhsa_summary(records, {"RHSA-2024:1": _errata("RHSA-2024:1")})
    assert [e["advisory"] for e in summary["rhsa"]["CRITICAL"]] == ["RHSA-2024:1"]
    assert summary["rhsa"]["IMPORTANT"] == []


def test_build_rhsa_summary_released_on_verbatim():
    errata = {"RHSA-2024:1": _errata("RHSA-2024:1", released_on="2024-01-02T03:04:05Z")}
    summary = build_rhsa_summary([_record(advisory="RHSA-2024:1")], errata)
    assert summary["rhsa"]["IMPORTANT"][0]["released_on"] == "2024-01-02T03:04:05Z"


def test_build_rhsa_summary_missing_released_on_fails():
    with pytest.raises(ValueError, match="missing released_on"):
        build_rhsa_summary([_record(advisory="RHSA-2024:1")], {"RHSA-2024:1": {"RHSA": "RHSA-2024:1"}})


def test_build_rhsa_summary_empty_both_buckets():
    assert build_rhsa_summary([], {}) == {"rhsa": {"CRITICAL": [], "IMPORTANT": []}}


def test_summarize_end_to_end(monkeypatch):
    cves = [
        _record(severity="CRITICAL", advisory="RHSA-2024:9", cve="CVE-9", component="x"),
        _record(severity="MODERATE", advisory="RHSA-2024:5", cve="CVE-5"),  # dropped: severity
        _record(severity="IMPORTANT", advisory="", cve="CVE-0"),            # dropped: no RHSA
    ]
    monkeypatch.setattr(cve.requests, "get", _mock_get([_errata("RHSA-2024:9")]))
    assert summarize(cves) == {"rhsa": {
        "CRITICAL": [{
            "advisory": "RHSA-2024:9",
            "released_on": "2024-08-03T14:37:22Z",
            "cves": ["CVE-9"],
            "components": ["x"],
        }],
        "IMPORTANT": [],
    }}


# __main__ entry block (executed in-process via runpy to drive the exit codes)

CVE_SCRIPT = os.path.realpath(os.path.join(os.path.dirname(__file__), "..", "lib", "cve.py"))


def _fake_kubectl_run(snapshot):
    """Return a subprocess.run replacement that answers kubectl with a snapshot."""
    def fake_run(cmd, check=False, capture_output=False, text=False, timeout=None):
        return MockCompletedProcess(returncode=0, stdout=json.dumps(snapshot), stderr="")
    return fake_run


def _run_main(monkeypatch, argv):
    import runpy
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(SystemExit) as exc:
        runpy.run_path(CVE_SCRIPT, run_name="__main__")
    return exc.value.code


def test_main_success_exit_0(monkeypatch, tmp_path, capsys):
    release = tmp_path / "release.json"
    release.write_text(json.dumps(mock_release_data))

    monkeypatch.setattr("subprocess.run", _fake_kubectl_run(mock_snapshot_data))
    monkeypatch.setattr("shutil.which", lambda c: "/usr/bin/roxctl")
    report = MagicMock()
    report.raw_result = mock_raw_result
    sys.modules['diffused.report'].ScanReport = MagicMock(return_value=report)
    # mock_raw_result has one gating record (IMPORTANT, RHSA-2024:1234); the empty-advisory
    # CRITICAL is dropped by the filter, so only RHSA-2024:1234 needs an errata entry
    monkeypatch.setattr(cve.requests, "get", _mock_get([_errata("RHSA-2024:1234")]))

    code = _run_main(monkeypatch, ["cve.py", "tenant", "--release", str(release)])
    assert code == 0
    # the filtered RHSA summary is printed to stdout as JSON
    summary = json.loads(capsys.readouterr().out)
    assert summary["rhsa"]["IMPORTANT"][0]["advisory"] == "RHSA-2024:1234"
    assert summary["rhsa"]["CRITICAL"] == []


def test_main_fail_closed_success_omits_cve_scan(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("CVE_FAIL_OPEN", "false")
    release = tmp_path / "release.json"
    release.write_text(json.dumps(mock_release_data))

    monkeypatch.setattr("subprocess.run", _fake_kubectl_run(mock_snapshot_data))
    monkeypatch.setattr("shutil.which", lambda c: "/usr/bin/roxctl")
    report = MagicMock()
    report.raw_result = mock_raw_result
    sys.modules['diffused.report'].ScanReport = MagicMock(return_value=report)
    monkeypatch.setattr(cve.requests, "get", _mock_get([_errata("RHSA-2024:1234")]))

    code = _run_main(monkeypatch, ["cve.py", "tenant", "--release", str(release)])
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["rhsa"]["IMPORTANT"][0]["advisory"] == "RHSA-2024:1234"
    # fail-closed mode must not emit the cve_scan diagnostics key
    assert "cve_scan" not in out


def test_main_expected_error_exit_1(monkeypatch):
    # missing release file -> FileNotFoundError -> exit(1)
    monkeypatch.setenv("CVE_FAIL_OPEN", "false")
    code = _run_main(monkeypatch, ["cve.py", "--release", "/no/such/file.json"])
    assert code == 1


def test_main_fails_closed_on_missing_rhsa_exit_1(monkeypatch, tmp_path):
    monkeypatch.setenv("CVE_FAIL_OPEN", "false")
    release = tmp_path / "release.json"
    release.write_text(json.dumps(mock_release_data))

    monkeypatch.setattr("subprocess.run", _fake_kubectl_run(mock_snapshot_data))
    monkeypatch.setattr("shutil.which", lambda c: "/usr/bin/roxctl")
    report = MagicMock()
    report.raw_result = mock_raw_result
    sys.modules['diffused.report'].ScanReport = MagicMock(return_value=report)
    # Security Data API has no entry for the gating RHSA -> RuntimeError -> exit 1 (fail closed)
    monkeypatch.setattr(cve.requests, "get", _mock_get([]))

    code = _run_main(monkeypatch, ["cve.py", "tenant", "--release", str(release)])
    assert code == 1


def test_main_fails_closed_on_api_transport_error_exit_1(monkeypatch, tmp_path):
    monkeypatch.setenv("CVE_FAIL_OPEN", "false")
    release = tmp_path / "release.json"
    release.write_text(json.dumps(mock_release_data))

    monkeypatch.setattr("subprocess.run", _fake_kubectl_run(mock_snapshot_data))
    monkeypatch.setattr("shutil.which", lambda c: "/usr/bin/roxctl")
    report = MagicMock()
    report.raw_result = mock_raw_result
    sys.modules['diffused.report'].ScanReport = MagicMock(return_value=report)

    def boom(url, timeout=None):
        raise cve.requests.exceptions.ConnectionError("no route to host")

    # a transport failure to the Security Data API maps to exit 1, not an exit-2 traceback
    monkeypatch.setattr(cve.requests, "get", boom)

    code = _run_main(monkeypatch, ["cve.py", "tenant", "--release", str(release)])
    assert code == 1


def test_main_unexpected_error_exit_2(monkeypatch, tmp_path):
    monkeypatch.setenv("CVE_FAIL_OPEN", "false")
    release = tmp_path / "release.json"
    release.write_text(json.dumps(mock_release_data))

    # component without a 'name' key -> KeyError -> generic handler -> exit(2)
    broken_snapshot = {"spec": {"components": [{"containerImage": "registry.io/img:v1"}]}}
    monkeypatch.setattr("subprocess.run", _fake_kubectl_run(broken_snapshot))
    monkeypatch.setattr("shutil.which", lambda c: "/usr/bin/roxctl")

    code = _run_main(monkeypatch, ["cve.py", "--release", str(release)])
    assert code == 2


# fail-open flag / time budget helpers

def test_fail_open_enabled_default_true(monkeypatch):
    monkeypatch.delenv("CVE_FAIL_OPEN", raising=False)
    assert cve.fail_open_enabled() is True


@pytest.mark.parametrize("val", ["false", "False", "0", "no", "off", " FALSE "])
def test_fail_open_disabled_values(monkeypatch, val):
    monkeypatch.setenv("CVE_FAIL_OPEN", val)
    assert cve.fail_open_enabled() is False


@pytest.mark.parametrize("val", ["true", "1", "yes", "typo"])
def test_fail_open_enabled_for_non_disabling_values(monkeypatch, val):
    monkeypatch.setenv("CVE_FAIL_OPEN", val)
    assert cve.fail_open_enabled() is True


def test_time_budget_default(monkeypatch):
    monkeypatch.delenv("CVE_TIME_BUDGET_SECONDS", raising=False)
    assert cve.time_budget_seconds() == 800.0


def test_time_budget_custom(monkeypatch):
    monkeypatch.setenv("CVE_TIME_BUDGET_SECONDS", "123")
    assert cve.time_budget_seconds() == 123.0


def test_time_budget_invalid_falls_back(monkeypatch):
    monkeypatch.setenv("CVE_TIME_BUDGET_SECONDS", "notanumber")
    assert cve.time_budget_seconds() == 800.0


@pytest.mark.parametrize("val", ["inf", "-inf", "nan", "0", "-5", "-0.1"])
def test_time_budget_rejects_non_finite_and_non_positive(monkeypatch, val):
    # inf/nan parse as valid floats but would break the deadline math; zero/negative would
    # silently disable scanning. All must fall back to the default.
    monkeypatch.setenv("CVE_TIME_BUDGET_SECONDS", val)
    assert cve.time_budget_seconds() == 800.0


# fail-open collect(): per-component resilience, status, time budget

def test_collect_fail_open_all_scanned_complete(monkeypatch):
    _patch_collect(monkeypatch, ["cve.py", "--release", "r.json"])  # 2 default components
    monkeypatch.setattr(cve, "scan_component", lambda n, i, timeout=None: [])
    status = collect(cmd_runner=MagicMock(), fail_open=True)["scan_status"]
    assert status["status"] == "complete"
    assert status["components_requested"] == 2
    assert status["components_scanned"] == 2
    assert status["errors"] == []


def test_collect_fail_open_skips_failing_component(monkeypatch):
    comps = [
        {"name": "good", "containerImage": "img1"},
        {"name": "bad", "containerImage": "img2"},
    ]
    _patch_collect(monkeypatch, ["cve.py", "--release", "r.json"], components=comps)

    def scan(name, image, timeout=None):
        if name == "bad":
            raise RuntimeError("scan failed: status=401")
        return [{"cveId": "CVE-good", "konfluxComponent": name}]

    monkeypatch.setattr(cve, "scan_component", scan)
    result = collect(cmd_runner=MagicMock(), fail_open=True)
    assert [r["konfluxComponent"] for r in result["cves"]] == ["good"]
    status = result["scan_status"]
    assert status["status"] == "partial"
    assert status["components_scanned"] == 1
    assert status["components_requested"] == 2
    assert status["errors"] == [{"component": "bad", "message": "scan failed: status=401"}]


def test_collect_fail_open_skips_missing_image(monkeypatch):
    comps = [{"name": "noimg"}, {"name": "ok", "containerImage": "img"}]
    _patch_collect(monkeypatch, ["cve.py", "--release", "r.json"], components=comps)
    monkeypatch.setattr(cve, "scan_component", lambda n, i, timeout=None: [{"konfluxComponent": n}])
    status = collect(cmd_runner=MagicMock(), fail_open=True)["scan_status"]
    assert status["components_scanned"] == 1
    assert status["status"] == "partial"
    assert status["errors"][0]["component"] == "noimg"
    assert "containerImage" in status["errors"][0]["message"]


def test_collect_fail_open_all_fail_status_failed(monkeypatch):
    _patch_collect(monkeypatch, ["cve.py", "--release", "r.json"])  # 2 default components

    def boom(name, image, timeout=None):
        raise RuntimeError("ACS unreachable")

    monkeypatch.setattr(cve, "scan_component", boom)
    result = collect(cmd_runner=MagicMock(), fail_open=True)
    assert result["cves"] == []
    status = result["scan_status"]
    assert status["status"] == "failed"
    assert status["components_scanned"] == 0
    assert len(status["errors"]) == 2


def test_collect_fail_open_no_components_does_not_raise(monkeypatch):
    _patch_collect(monkeypatch, ["cve.py", "--release", "r.json"], components=[])
    result = collect(cmd_runner=MagicMock(), fail_open=True)
    assert result["cves"] == []
    status = result["scan_status"]
    assert status["status"] == "failed"
    assert status["components_requested"] == 0
    assert status["components_scanned"] == 0


def test_collect_fail_open_time_budget_skips_remaining(monkeypatch):
    comps = [
        {"name": "c1", "containerImage": "img1"},
        {"name": "c2", "containerImage": "img2"},
    ]
    _patch_collect(monkeypatch, ["cve.py", "--release", "r.json"], components=comps)
    monkeypatch.setattr(cve, "scan_component", lambda n, i, timeout=None: [{"konfluxComponent": n}])
    # one monotonic() per component guard: first under the deadline, second past it
    times = iter([0.0, 100.0])
    monkeypatch.setattr(cve.time, "monotonic", lambda: next(times))

    result = collect(cmd_runner=MagicMock(), fail_open=True, deadline=50.0)
    status = result["scan_status"]
    assert status["components_scanned"] == 1
    assert status["status"] == "partial"
    assert status["errors"][0]["component"] == "c2"
    assert "time budget" in status["errors"][0]["message"]


def test_collect_fail_open_bounds_scan_to_remaining_budget(monkeypatch):
    # A scan that starts under the deadline but would run past it is bounded to the
    # remaining budget: diffused times it out, so it is recorded as an error and the
    # overall budget stays an upper bound (this is what the between-iteration guard alone
    # could not guarantee).
    comps = [
        {"name": "c1", "containerImage": "img1"},
        {"name": "c2", "containerImage": "img2"},
    ]
    _patch_collect(monkeypatch, ["cve.py", "--release", "r.json"], components=comps)

    clock = {"t": 0.0}
    monkeypatch.setattr(cve.time, "monotonic", lambda: clock["t"])
    calls = []

    def scan(name, image, timeout=None):
        calls.append((name, timeout))
        duration = 500  # each scan would take 500s
        if timeout is not None and duration > timeout:
            clock["t"] += timeout  # diffused kills it at the timeout
            raise RuntimeError("ACS Image scan timed out")
        clock["t"] += duration
        return [{"cveId": f"CVE-{name}", "konfluxComponent": name}]

    monkeypatch.setattr(cve, "scan_component", scan)

    result = collect(cmd_runner=MagicMock(), fail_open=True, deadline=800.0)
    # c1: remaining 800 -> runs 500 and succeeds; c2: remaining 300 -> timed out at 300
    assert [r["konfluxComponent"] for r in result["cves"]] == ["c1"]
    assert calls == [("c1", 800), ("c2", 300)]
    status = result["scan_status"]
    assert status["status"] == "partial"
    assert status["components_scanned"] == 1
    assert status["errors"][0]["component"] == "c2"


def test_collect_fail_open_skips_when_remaining_below_minimum(monkeypatch):
    # Remaining budget below MIN_SCAN_BUDGET_SECONDS -> skip without starting a scan.
    comps = [{"name": "c1", "containerImage": "img1"}]
    _patch_collect(monkeypatch, ["cve.py", "--release", "r.json"], components=comps)
    monkeypatch.setattr(cve.time, "monotonic", lambda: 0.0)
    called = []
    monkeypatch.setattr(cve, "scan_component", lambda *a, **k: called.append(a) or [])

    result = collect(cmd_runner=MagicMock(), fail_open=True, deadline=0.5)
    assert called == []  # scan never started
    status = result["scan_status"]
    assert status["status"] == "failed"
    assert status["components_scanned"] == 0
    assert "time budget" in status["errors"][0]["message"]


# fail-open main(): always exit 0, emits rhsa + cve_scan

def test_main_fail_open_success(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("CVE_FAIL_OPEN", "true")
    release = tmp_path / "release.json"
    release.write_text(json.dumps(mock_release_data))

    monkeypatch.setattr("subprocess.run", _fake_kubectl_run(mock_snapshot_data))
    monkeypatch.setattr("shutil.which", lambda c: "/usr/bin/roxctl")
    report = MagicMock()
    report.raw_result = mock_raw_result
    sys.modules['diffused.report'].ScanReport = MagicMock(return_value=report)
    monkeypatch.setattr(cve.requests, "get", _mock_get([_errata("RHSA-2024:1234")]))

    code = _run_main(monkeypatch, ["cve.py", "tenant", "--release", str(release)])
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["rhsa"]["IMPORTANT"][0]["advisory"] == "RHSA-2024:1234"
    status = out["cve_scan"]
    assert status["status"] == "complete"
    assert status["components_requested"] == 2
    assert status["components_scanned"] == 2
    assert status["errors"] == []


def test_main_fail_open_missing_release_file(monkeypatch, capsys):
    monkeypatch.setenv("CVE_FAIL_OPEN", "true")
    code = _run_main(monkeypatch, ["cve.py", "--release", "/no/such/file.json"])
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["rhsa"] == {"CRITICAL": [], "IMPORTANT": []}
    status = out["cve_scan"]
    assert status["status"] == "failed"
    assert status["components_scanned"] == 0
    assert status["errors"][0]["component"] is None


def test_main_fail_open_component_scan_failure_is_partial(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("CVE_FAIL_OPEN", "true")
    release = tmp_path / "release.json"
    release.write_text(json.dumps(mock_release_data))

    monkeypatch.setattr("subprocess.run", _fake_kubectl_run(mock_snapshot_data))
    monkeypatch.setattr("shutil.which", lambda c: "/usr/bin/roxctl")

    good = MagicMock()
    good.raw_result = mock_raw_result

    def scanreport(**kwargs):
        if kwargs["image"].endswith("def456"):  # component2
            raise RuntimeError("scan failed: status=404")
        return good

    sys.modules['diffused.report'].ScanReport = MagicMock(side_effect=scanreport)
    monkeypatch.setattr(cve.requests, "get", _mock_get([_errata("RHSA-2024:1234")]))

    code = _run_main(monkeypatch, ["cve.py", "tenant", "--release", str(release)])
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    status = out["cve_scan"]
    assert status["status"] == "partial"
    assert status["components_scanned"] == 1
    assert any(e["component"] == "component2" and "404" in e["message"] for e in status["errors"])


def test_main_fail_open_summary_failure_is_partial(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("CVE_FAIL_OPEN", "true")
    release = tmp_path / "release.json"
    release.write_text(json.dumps(mock_release_data))

    monkeypatch.setattr("subprocess.run", _fake_kubectl_run(mock_snapshot_data))
    monkeypatch.setattr("shutil.which", lambda c: "/usr/bin/roxctl")
    report = MagicMock()
    report.raw_result = mock_raw_result
    sys.modules['diffused.report'].ScanReport = MagicMock(return_value=report)
    # Security Data API returns no entry for the gating RHSA -> summarize() raises
    monkeypatch.setattr(cve.requests, "get", _mock_get([]))

    code = _run_main(monkeypatch, ["cve.py", "tenant", "--release", str(release)])
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["rhsa"] == {"CRITICAL": [], "IMPORTANT": []}
    status = out["cve_scan"]
    # scanning itself completed (2 components) but summary building failed -> partial
    assert status["status"] == "partial"
    assert status["components_scanned"] == 2
    assert any("summary failed" in e["message"] for e in status["errors"])


def test_main_fail_open_time_budget_wired_through(monkeypatch, tmp_path, capsys):
    # A budget below MIN_SCAN_BUDGET_SECONDS means no component ever has enough time to
    # start, so every one is skipped. This fails if _run_fail_open stops threading the
    # deadline into collect(). (0 is rejected by time_budget_seconds, so use a small value.)
    monkeypatch.setenv("CVE_FAIL_OPEN", "true")
    monkeypatch.setenv("CVE_TIME_BUDGET_SECONDS", "1")
    release = tmp_path / "release.json"
    release.write_text(json.dumps(mock_release_data))

    monkeypatch.setattr("subprocess.run", _fake_kubectl_run(mock_snapshot_data))
    monkeypatch.setattr("shutil.which", lambda c: "/usr/bin/roxctl")
    # ScanReport must never be constructed because no scan should start
    sys.modules['diffused.report'].ScanReport = MagicMock(
        side_effect=AssertionError("no scan should start when the budget is exhausted")
    )

    code = _run_main(monkeypatch, ["cve.py", "tenant", "--release", str(release)])
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["rhsa"] == {"CRITICAL": [], "IMPORTANT": []}
    status = out["cve_scan"]
    assert status["status"] == "failed"
    assert status["components_scanned"] == 0
    assert status["components_requested"] == 2
    assert all("time budget" in e["message"] for e in status["errors"])
    assert {e["component"] for e in status["errors"]} == {"component1", "component2"}


def test_main_fail_open_invalid_args(monkeypatch, capsys):
    # argparse raises SystemExit (a BaseException); fail-open must still exit 0 with a summary
    monkeypatch.setenv("CVE_FAIL_OPEN", "true")
    code = _run_main(monkeypatch, ["cve.py", "tenant"])  # missing required --release
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["rhsa"] == {"CRITICAL": [], "IMPORTANT": []}
    status = out["cve_scan"]
    assert status["status"] == "failed"
    assert any("invalid invocation" in e["message"] for e in status["errors"])


def test_main_fail_closed_invalid_args_exit_2(monkeypatch):
    # fail-closed still surfaces a bad invocation as a non-zero exit
    monkeypatch.setenv("CVE_FAIL_OPEN", "false")
    code = _run_main(monkeypatch, ["cve.py", "tenant"])  # missing required --release
    assert code == 2
