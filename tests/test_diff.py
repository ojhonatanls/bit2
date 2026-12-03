import json

import pytest

from bit2.diff import compare_reports, format_diff, load_reports
from bit2.cli import main


def _report(ip, results):
    return {"ip": ip, "results": results}


def _result(port, state, service=None, banner=None, proto="tcp", confidence=0.0):
    return {
        "port": port,
        "proto": proto,
        "state": state,
        "service": service,
        "banner": banner,
        "confidence": confidence,
    }


def test_compare_added_removed_and_changed_ports():
    previous = [
        _report(
            "192.0.2.10",
            [
                _result(22, "open", "SSH", "SSH-2.0-old", confidence=1.0),
                _result(80, "open", "HTTP"),
                _result(443, "closed"),
            ],
        )
    ]
    current = [
        _report(
            "192.0.2.10",
            [
                _result(22, "open", "SSH", "SSH-2.0-new", confidence=1.0),
                _result(443, "open", "HTTPS"),
                _result(8080, "open", "HTTP"),
            ],
        )
    ]

    diff = compare_reports(previous, current)

    assert [entry[0][2] for entry in diff["added"]] == [8080]
    assert [entry[0][2] for entry in diff["removed"]] == [80]
    assert [entry[0][2] for entry in diff["changed"]] == [22, 443]
    formatted = format_diff(diff)
    assert '+ 192.0.2.10:8080/tcp open service="HTTP"' in formatted
    assert '- 192.0.2.10:80/tcp open service="HTTP"' in formatted
    assert (
        '~ 192.0.2.10:22/tcp open service="SSH" banner="SSH-2.0-old" confidence=1.00 -> '
        'open service="SSH" banner="SSH-2.0-new" confidence=1.00'
    ) in formatted


def test_compare_keys_udp_separately_and_reports_identical():
    reports = [_report("192.0.2.10", [_result(53, "open", "DNS", proto="udp")])]

    assert compare_reports(reports, reports) == {"added": [], "removed": [], "changed": []}
    assert format_diff(compare_reports(reports, reports)) == "Nenhuma diferenca entre os scans."


def test_loads_single_report_and_multi_report_json(tmp_path):
    one = tmp_path / "one.json"
    one.write_text(json.dumps(_report("192.0.2.10", [_result(80, "open")])))
    many = tmp_path / "many.json"
    many.write_text(json.dumps({"reports": [_report("192.0.2.10", [_result(80, "open")])]}))

    assert len(load_reports(one)) == 1
    assert len(load_reports(many)) == 1


def test_rejects_invalid_report_and_duplicate_ports(tmp_path):
    malformed = tmp_path / "invalid.json"
    malformed.write_text('{"reports": "not-a-list"}')
    with pytest.raises(ValueError, match="reports.*lista"):
        load_reports(malformed)

    duplicate = _report("192.0.2.10", [_result(80, "open"), _result(80, "closed")])
    with pytest.raises(ValueError, match="duplicada"):
        compare_reports([duplicate], [])

    invalid_ip = tmp_path / "invalid-ip.json"
    invalid_ip.write_text(json.dumps(_report("bad\nip", [])))
    with pytest.raises(ValueError, match="IP invalido"):
        load_reports(invalid_ip)

    invalid_confidence_path = tmp_path / "invalid-confidence.json"
    invalid_confidence_path.write_text(
        json.dumps(_report("192.0.2.10", [_result(80, "open", confidence=1.5)]))
    )
    with pytest.raises(ValueError, match="confidence invalida"):
        load_reports(invalid_confidence_path)


def test_diff_escapes_control_characters_in_service_names():
    before = [_report("192.0.2.10", [_result(80, "open", service="web")])]
    after = [_report("192.0.2.10", [_result(80, "open", service="\x1b[2J")])]

    rendered = format_diff(compare_reports(before, after))

    assert "\x1b" not in rendered
    assert "\\u001b" in rendered


def test_cli_diff_compares_files_without_scanning(tmp_path, capsys):
    old_path = tmp_path / "old.json"
    new_path = tmp_path / "new.json"
    old_path.write_text(json.dumps(_report("192.0.2.10", [])))
    new_path.write_text(json.dumps(_report("192.0.2.10", [_result(443, "open", "HTTPS")])))

    main(["--diff", str(old_path), str(new_path)])

    assert '+ 192.0.2.10:443/tcp open service="HTTPS"' in capsys.readouterr().out


def test_cli_diff_missing_file_reports_error(tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--diff", str(tmp_path / "missing.json"), str(tmp_path / "other.json")])

    assert exc.value.code == 1
    assert "nao foi possivel ler relatorio" in capsys.readouterr().err


def test_cli_diff_rejects_scan_options(tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--diff", "old.json", "new.json", "-p", "80"])

    assert exc.value.code == 2
    assert "modo offline" in capsys.readouterr().err
