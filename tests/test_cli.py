import pytest

from bit2.cli import _choose_ports, _load_lines, _save_json, build_parser, main
from bit2.signatures import UDP_TOP_PORTS


@pytest.mark.parametrize("value", ["0", "-1", "abc"])
def test_threads_precisam_ser_inteiras_positivas(value):
    with pytest.raises(SystemExit):
        build_parser().parse_args(["-t", value, "127.0.0.1"])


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
