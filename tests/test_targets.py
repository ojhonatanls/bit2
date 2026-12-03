# testes de parsing de alvos e portas

import errno

import pytest

from bit2.scanner import probe_host
from bit2.targets import discover_hosts, parse_ports, parse_targets


class TestParsePorts:
    def test_porta_unica(self):
        assert parse_ports("80") == [80]

    def test_lista_simples(self):
        assert parse_ports("80,443") == [80, 443]

    def test_range(self):
        assert parse_ports("1-5") == [1, 2, 3, 4, 5]

    def test_range_invertido(self):
        assert parse_ports("5-1") == [1, 2, 3, 4, 5]

    def test_misturado(self):
        assert parse_ports("22,80,8000-8002") == [22, 80, 8000, 8001, 8002]

    def test_deduplica(self):
        assert parse_ports("80,80,80") == [80]

    def test_ordena(self):
        assert parse_ports("443,80,22") == [22, 80, 443]

    def test_ignora_porta_invalida(self):
        assert parse_ports("0,80,70000") == [80]

    def test_string_vazia(self):
        assert parse_ports("") == []

    def test_input_invalido(self):
        with pytest.raises(ValueError):
            parse_ports("abc")

    def test_input_misto_invalido(self):
        with pytest.raises(ValueError):
            parse_ports("80,abc,443")

    @pytest.mark.parametrize("spec", ["80-", "-1-80", "80-abc"])
    def test_range_malformado_rejeitado(self, spec):
        with pytest.raises(ValueError):
            parse_ports(spec)

    def test_range_fora_do_limite_nao_expande(self):
        assert parse_ports("65536-999999999999999999999999999999") == []

    def test_range_limitado_as_portas_validas(self):
        assert parse_ports("65534-65537") == [65534, 65535]


class TestParseTargets:
    def test_cidr_30(self):
        result = parse_targets("192.168.0.0/30")
        ips = [ip for _, ip in result]
        assert ips == ["192.168.0.1", "192.168.0.2"]

    def test_cidr_slash32(self):
        result = parse_targets("10.0.0.1/32")
        assert len(result) == 1
        assert result == [("10.0.0.1", "10.0.0.1")]

    def test_cidr_slash31_contem_os_dois_hosts(self):
        result = parse_targets("10.0.0.0/31")
        assert result == [
            ("10.0.0.0", "10.0.0.0"),
            ("10.0.0.1", "10.0.0.1"),
        ]

    def test_range_ip_completo(self):
        result = parse_targets("10.0.0.1-10.0.0.3")
        ips = [ip for _, ip in result]
        assert ips == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]

    def test_range_ultimo_octeto(self):
        result = parse_targets("10.0.0.10-12")
        ips = [ip for _, ip in result]
        assert ips == ["10.0.0.10", "10.0.0.11", "10.0.0.12"]

    def test_lista_com_virgula(self):
        result = parse_targets("10.0.0.1,10.0.0.2,10.0.0.3")
        assert len(result) == 3

    def test_host_unico_ip(self):
        result = parse_targets("127.0.0.1")
        assert len(result) == 1
        assert result[0][1] == "127.0.0.1"

    def test_string_vazia(self):
        assert parse_targets("") == []

    def test_cidr_invalido_ignorado(self):
        result = parse_targets("999.999.999.999/33")
        assert result == []

    def test_cidr_muito_grande_rejeitado(self):
        with pytest.raises(ValueError, match="limite de 4096"):
            parse_targets("0.0.0.0/0")

    def test_limite_exato_de_alvos(self):
        ips = [f"10.0.{index // 256}.{index % 256}" for index in range(4096)]
        spec = ",".join(ips)

        assert len(parse_targets(spec)) == 4096
        with pytest.raises(ValueError, match="limite de 4096"):
            parse_targets(spec + ",10.0.16.0")

    def test_cidr_ipv6_rejeitado(self):
        with pytest.raises(ValueError, match="IPv6 nao e suportado"):
            parse_targets("::1/128")

    def test_ipv6_literal_rejeitado(self):
        with pytest.raises(ValueError, match="IPv6 nao e suportado"):
            parse_targets("::1")


def test_host_discovery_propaga_erro_de_socket(monkeypatch):
    def fail_probe(*_args):
        raise OSError("socket limit reached")

    monkeypatch.setattr("bit2.targets.probe_host", fail_probe)
    with pytest.raises(OSError, match="socket limit reached"):
        discover_hosts([("localhost", "127.0.0.1")], 1.0, 1, [80])


@pytest.mark.parametrize(
    "connect_result",
    [0, errno.ECONNREFUSED, getattr(errno, "ECONNRESET", errno.ECONNREFUSED)],
)
def test_host_discovery_considera_conexao_aceita_ou_recusada_como_host_vivo(
    monkeypatch, connect_result
):
    class FakeSocket:
        def settimeout(self, _timeout):
            pass

        def connect_ex(self, _address):
            return connect_result

        def close(self):
            pass

    monkeypatch.setattr("bit2.scanner.socket.socket", lambda *_args: FakeSocket())
    assert probe_host("127.0.0.1", [80], 0.1) is True


def test_host_discovery_nao_considera_timeout_como_host_vivo(monkeypatch):
    class FakeSocket:
        def settimeout(self, _timeout):
            pass

        def connect_ex(self, _address):
            return errno.ETIMEDOUT

        def close(self):
            pass

    monkeypatch.setattr("bit2.scanner.socket.socket", lambda *_args: FakeSocket())
    assert probe_host("192.0.2.1", [80], 0.1) is False


def test_host_discovery_trata_oserror_connection_refused_como_host_vivo(monkeypatch):
    class FakeSocket:
        def settimeout(self, _timeout):
            pass

        def connect_ex(self, _address):
            raise OSError(errno.ECONNREFUSED, "connection refused")

        def close(self):
            pass

    monkeypatch.setattr("bit2.scanner.socket.socket", lambda *_args: FakeSocket())
    assert probe_host("127.0.0.1", [80], 0.1) is True


@pytest.mark.parametrize("error_number", [errno.EMFILE, errno.ENOBUFS, errno.EADDRNOTAVAIL])
def test_host_discovery_propaga_erro_local_retornado_por_connect_ex(monkeypatch, error_number):
    class FakeSocket:
        def settimeout(self, _timeout):
            pass

        def connect_ex(self, _address):
            return error_number

        def close(self):
            pass

    monkeypatch.setattr("bit2.scanner.socket.socket", lambda *_args: FakeSocket())
    with pytest.raises(OSError) as exc:
        probe_host("127.0.0.1", [80], 0.1)

    assert exc.value.errno == error_number
