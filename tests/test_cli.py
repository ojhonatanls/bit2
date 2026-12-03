import pytest

from bit2.cli import (
    _choose_ports,
    _load_lines,
    _save_json,
    build_parser,
    main,
    print_progress,
    scan_single_target,
)
from bit2.signatures import UDP_TOP_PORTS


@pytest.mark.parametrize("value", ["0", "-1", "abc"])
def test_threads_precisam_ser_inteiras_positivas(value):
    with pytest.raises(SystemExit):
        build_parser().parse_args(["-t", value, "127.0.0.1"])


def test_progress_usa_clock_monotonico(monkeypatch, capsys):
    monkeypatch.setattr("bit2.cli.time.time", lambda: 1000.0)
    monkeypatch.setattr("bit2.cli.time.monotonic", lambda: 12.0)

    print_progress(done=1, total=2, start=10.0)

    assert "  2.0s" in capsys.readouterr().err


def test_scan_single_target_processa_lote_grande_sem_perdas(monkeypatch):
    states = ("open", "closed", "filtered", "open|filtered")

    def fake_dispatch(job):
        return {
            "port": job[3],
            "proto": job[0],
            "state": states[job[3] % len(states)],
            "service": None,
            "banner": None,
            "confidence": 0.0,
        }

    monkeypatch.setattr("bit2.cli._dispatch", fake_dispatch)
    args = build_parser().parse_args(["-t", "32", "-p", "1-5000", "127.0.0.1"])
    jobs = [("tcp", "127.0.0.1", "127.0.0.1", port, args.timeout, False, 0) for port in range(1, 5001)]

    report = scan_single_target("127.0.0.1", "127.0.0.1", jobs, args, "tcp", False)

    assert report["scanned"] == 5000
    assert [result["port"] for result in report["results"]] == list(range(1, 5001))
    assert report["open"] + report["closed"] + report["filtered"] + report["open_filtered"] == 5000


@pytest.mark.parametrize("failure_point", ["worker", "wait", "submit"])
def test_scan_cancela_jobs_pendentes_apos_falha_ou_interrupcao(monkeypatch, failure_point):
    class FakeFuture:
        def __init__(self, should_fail):
            self.should_fail = should_fail
            self.cancelled = False

        def result(self):
            if self.should_fail:
                raise OSError("resource failure")

        def cancel(self):
            self.cancelled = True

    class FakeExecutor:
        instance = None

        def __init__(self, max_workers):
            self.futures = []
            FakeExecutor.instance = self

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def submit(self, *_args):
            if failure_point == "submit" and self.futures:
                raise KeyboardInterrupt
            future = FakeFuture(should_fail=failure_point == "worker" and not self.futures)
            self.futures.append(future)
            return future

    def interrupt_wait(_futures):
        raise KeyboardInterrupt

    monkeypatch.setattr("bit2.cli.ThreadPoolExecutor", FakeExecutor)
    if failure_point in ("wait", "submit"):
        monkeypatch.setattr("bit2.cli.as_completed", interrupt_wait)
        expected_error = KeyboardInterrupt
    else:
        monkeypatch.setattr(
            "bit2.cli.as_completed",
            lambda futures: iter([next(iter(futures))]),
        )
        expected_error = OSError

    args = build_parser().parse_args(["-t", "1", "-p", "80,81,82", "127.0.0.1"])
    jobs = [("tcp", "127.0.0.1", "127.0.0.1", port, args.timeout, False, 0) for port in (80, 81, 82)]

    with pytest.raises(expected_error):
        scan_single_target("127.0.0.1", "127.0.0.1", jobs, args, "tcp", False)

    expected_submissions = 1 if failure_point == "submit" else 3
    assert len(FakeExecutor.instance.futures) == expected_submissions
    assert all(future.cancelled for future in FakeExecutor.instance.futures)


@pytest.mark.parametrize("value", ["0", "-0.5", "nan", "inf", "-inf", "abc"])
def test_timeout_precisa_ser_finito_e_positivo(value):
    with pytest.raises(SystemExit):
        build_parser().parse_args(["-T", value, "127.0.0.1"])


def test_arquivo_de_entrada_que_nao_pode_ser_lido_mostra_erro(tmp_path, capsys):
    with pytest.raises(SystemExit):
        _load_lines(str(tmp_path))

    assert "nao foi possivel ler arquivo" in capsys.readouterr().err


def test_erro_ao_salvar_json_e_explicito(tmp_path, capsys):
    with pytest.raises(SystemExit):
        _save_json(str(tmp_path), {})

    assert "nao foi possivel salvar JSON" in capsys.readouterr().err


def test_salva_json_valido(tmp_path):
    destination = tmp_path / "report.json"
    payload = {"ok": True}

    _save_json(destination, payload)

    assert destination.read_text() == '{\n  "ok": true\n}'


def test_cidr_ipv6_mostra_erro_da_cli(capsys):
    with pytest.raises(SystemExit):
        main(["--top", "::1/128"])

    assert "IPv6 nao e suportado" in capsys.readouterr().err


def test_discovery_sem_portas_validas_mostra_erro(capsys):
    with pytest.raises(SystemExit):
        main(["--discovery-ports", "70000", "-p", "80", "127.0.0.1"])

    assert "nenhuma porta valida" in capsys.readouterr().err


def test_udp_puro_usa_somente_portas_udp():
    args = build_parser().parse_args(["-sU", "127.0.0.1"])
    tcp_ports, udp_ports = _choose_ports(args, None)
    assert tcp_ports == []
    assert udp_ports == UDP_TOP_PORTS


def test_udp_e_tcp_com_portas_explicitas():
    args = build_parser().parse_args(["-sU", "--also-tcp", "-p", "53,80", "127.0.0.1"])
    tcp_ports, udp_ports = _choose_ports(args, [53, 80])
    assert tcp_ports == [53, 80]
    assert udp_ports == [53, 80]


def test_ipv6_literal_mostra_erro_da_cli(capsys):
    with pytest.raises(SystemExit):
        main(["--top", "::1"])

    assert "IPv6 nao e suportado" in capsys.readouterr().err


def test_open_only_suprime_contagens_nao_abertas_mesmo_com_verbose(monkeypatch, capsys):
    states = {80: "open", 81: "filtered", 82: "closed"}

    def fake_dispatch(job):
        return {
            "port": job[3],
            "proto": "tcp",
            "state": states[job[3]],
            "service": None,
            "banner": None,
            "confidence": 0.0,
        }

    monkeypatch.setattr("bit2.cli._dispatch", fake_dispatch)
    args = build_parser().parse_args(
        ["--no-color", "--open-only", "--verbose", "-p", "80,81,82", "127.0.0.1"]
    )
    jobs = [("tcp", "127.0.0.1", "127.0.0.1", port, args.timeout, False, 0) for port in states]

    scan_single_target("127.0.0.1", "127.0.0.1", jobs, args, "tcp", True)

    output = capsys.readouterr().out
    assert "80/tcp" in output
    assert "81/tcp" not in output
    assert "82/tcp" not in output
    assert "filtradas" not in output
    assert "fechadas" not in output


def test_socket_failure_exibe_erro_sem_traceback(monkeypatch, capsys):
    def fail_dispatch(_job):
        raise OSError("socket limit reached")

    monkeypatch.setattr("bit2.cli._dispatch", fail_dispatch)
    with pytest.raises(SystemExit) as exc:
        main(["--no-color", "-p", "80", "127.0.0.1"])

    assert exc.value.code == 1
    error = capsys.readouterr().err
    assert "falha local durante o scan" in error
    assert "Traceback" not in error


def test_interrupcao_do_scan_retorna_codigo_130(monkeypatch, capsys):
    def interrupt_scan(*_args):
        raise KeyboardInterrupt

    monkeypatch.setattr("bit2.cli.scan_single_target", interrupt_scan)
    with pytest.raises(SystemExit) as exc:
        main(["--no-color", "-p", "80", "127.0.0.1"])

    assert exc.value.code == 130
    assert "abortado" in capsys.readouterr().err


def test_falha_ao_criar_worker_e_retorno_claro(monkeypatch, capsys):
    def fail_thread_start(_thread):
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr("threading.Thread.start", fail_thread_start)
    monkeypatch.setattr(
        "bit2.cli._dispatch",
        lambda _job: pytest.fail("nao deve executar job se worker nao iniciar"),
    )

    with pytest.raises(SystemExit) as exc:
        main(["--no-color", "-p", "80", "127.0.0.1"])

    assert exc.value.code == 1
    error = capsys.readouterr().err
    assert "falha local durante o scan" in error
    assert "threads para o scan" in error
    assert "Traceback" not in error


def test_multi_target_open_only_esconde_status_nao_abertos(monkeypatch, capsys):
    states = {"127.0.0.1": "open|filtered", "127.0.0.2": "closed"}
    monkeypatch.setattr(
        "bit2.cli.parse_targets",
        lambda _spec: [("127.0.0.1", "127.0.0.1"), ("127.0.0.2", "127.0.0.2")],
    )

    def fake_dispatch(job):
        return {
            "port": job[3],
            "proto": "tcp",
            "state": states[job[2]],
            "service": None,
            "banner": None,
            "confidence": 0.0,
        }

    monkeypatch.setattr("bit2.cli._dispatch", fake_dispatch)
    main(
        [
            "--no-color",
            "--open-only",
            "--verbose",
            "--skip-discovery",
            "-p",
            "80",
            "192.0.2.1,192.0.2.2",
        ]
    )

    output = capsys.readouterr().out
    assert "indeterminadas" not in output
    assert "fechadas" not in output
    assert "filtradas" not in output


def test_discovery_socket_failure_is_reported_without_traceback(monkeypatch, capsys):
    monkeypatch.setattr(
        "bit2.cli.parse_targets",
        lambda _spec: [("127.0.0.1", "127.0.0.1"), ("127.0.0.2", "127.0.0.2")],
    )

    def fail_discovery(*_args):
        raise OSError("socket limit reached")

    monkeypatch.setattr("bit2.cli.discover_hosts", fail_discovery)
    with pytest.raises(SystemExit) as exc:
        main(["--no-color", "-p", "80", "192.0.2.1,192.0.2.2"])

    assert exc.value.code == 1
    error = capsys.readouterr().err
    assert "falha de socket durante host discovery" in error
    assert "Traceback" not in error


def test_print_result_sanitiza_banner_para_terminal(capsys):
    from bit2.cli import print_result

    print_result(
        {
            "port": 22,
            "proto": "tcp",
            "state": "open",
            "service": "SSH\x1b[2J",
            "banner": "line1\r\nline2\x07",
        }
    )

    output = capsys.readouterr().out
    assert "\x1b" not in output
    assert "\r" not in output
    assert "\x07" not in output
