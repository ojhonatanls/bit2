import pytest

from bit2.cli import _load_lines, _save_json, build_parser, main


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
