# testes do motor UDP
# mocka socket pra simular open / closed / open|filtered

import errno
import socket
from unittest.mock import MagicMock, patch

import pytest

from bit2.udp import scan_udp_port


class TestScanUdpPort:
    @patch("bit2.udp.socket.socket")
    def test_service_detect_com_banner_udp(self, mock_socket):
        instance = MagicMock()
        instance.recv.return_value = b"SSH-2.0-OpenSSH_9.0"
        mock_socket.return_value = instance

        r = scan_udp_port("127.0.0.1", 22, 0.5, service_detect=True)

        assert r["state"] == "open"
        assert r["service"] == "SSH"
        assert r["confidence"] == 1.00

    @patch("bit2.udp.socket.socket")
    def test_resposta_vira_open(self, mock_socket):
        instance = MagicMock()
        instance.recv.return_value = b"hello-udp"
        mock_socket.return_value = instance

        r = scan_udp_port("127.0.0.1", 5353, 0.5, service_detect=False)

        assert r["port"] == 5353
        assert r["proto"] == "udp"
        assert r["state"] == "open"
        assert r["banner"] == "hello-udp"

    @patch("bit2.udp.socket.socket")
    def test_timeout_vira_open_filtered(self, mock_socket):
        instance = MagicMock()
        instance.recv.side_effect = socket.timeout()
        mock_socket.return_value = instance

        r = scan_udp_port("127.0.0.1", 123, 0.5, service_detect=False)

        assert r["state"] == "open|filtered"

    @patch("bit2.udp.socket.socket")
    def test_connection_refused_vira_closed(self, mock_socket):
        instance = MagicMock()
        instance.recv.side_effect = ConnectionRefusedError()
        mock_socket.return_value = instance

        r = scan_udp_port("127.0.0.1", 9999, 0.5, service_detect=False)

        assert r["state"] == "closed"

    @patch("bit2.udp.socket.socket")
    def test_erro_local_de_file_descriptor_propaga(self, mock_socket):
        instance = MagicMock()
        instance.connect.side_effect = OSError(errno.EMFILE, "too many open files")
        mock_socket.return_value = instance

        with pytest.raises(OSError) as exc:
            scan_udp_port("127.0.0.1", 9999, 0.5)

        assert exc.value.errno == errno.EMFILE

    @patch("bit2.udp.socket.socket")
    def test_connection_refused_durante_connect_e_fechada(self, mock_socket):
        instance = MagicMock()
        instance.connect.side_effect = ConnectionRefusedError()
        mock_socket.return_value = instance

        result = scan_udp_port("127.0.0.1", 9999, 0.5)

        assert result["state"] == "closed"

    @patch("bit2.udp.socket.socket")
    def test_erro_local_ao_enviar_nao_e_mascarado(self, mock_socket):
        instance = MagicMock()
        instance.send.side_effect = OSError(errno.ENOBUFS, "no buffer space")
        mock_socket.return_value = instance

        with pytest.raises(OSError) as exc:
            scan_udp_port("127.0.0.1", 9999, 0.5)

        assert exc.value.errno == errno.ENOBUFS

    @patch("bit2.udp.socket.socket")
    def test_oserror_errno_111_vira_closed(self, mock_socket):
        instance = MagicMock()
        err = OSError("connection refused")
        err.errno = 111
        instance.recv.side_effect = err
        mock_socket.return_value = instance

        r = scan_udp_port("127.0.0.1", 9999, 0.5, service_detect=False)

        assert r["state"] == "closed"

    @patch("bit2.udp.socket.socket")
    def test_connect_chamado(self, mock_socket):
        instance = MagicMock()
        instance.recv.side_effect = socket.timeout()
        mock_socket.return_value = instance

        scan_udp_port("127.0.0.1", 53, 0.5, service_detect=False)

        instance.connect.assert_called_once_with(("127.0.0.1", 53))
