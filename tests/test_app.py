import json

import app
from app import report_rows, report_summary


def test_report_rows_sort_and_format_fields():
    report = {
        "results": [
            {
                "port": 53,
                "proto": "udp",
                "state": "open",
                "service": "DNS",
                "banner": "response",
                "confidence": 0.75,
            },
            {
                "port": 80,
                "proto": "tcp",
                "state": "open",
                "service": None,
                "banner": None,
                "confidence": 0.0,
            },
        ]
    }

    assert report_rows(report) == [
        (80, "tcp", "open", "", "", ""),
        (53, "udp", "open", "DNS", "0.75", "response"),
    ]


def test_report_rows_sanitize_control_characters():
    report = {
        "results": [
            {
                "port": 23,
                "proto": "tcp",
                "state": "open",
                "service": "Telnet\x1b",
                "banner": "line1\nline2",
                "confidence": 0.9,
            }
        ]
    }

    row = report_rows(report)[0]

    assert row[3] == "Telnet "
    assert row[5] == "line1 line2"


def test_report_summary_uses_scan_counts():
    report = {
        "host": "router",
        "ip": "192.0.2.1",
        "proto": "tcp+udp",
        "scanned": 12,
        "open": 2,
        "open_filtered": 1,
        "closed": 5,
        "filtered": 4,
        "results": [],
    }

    summary = report_summary(report)

    assert "router (192.0.2.1)" in summary
    assert "Portas verificadas: 12" in summary
    assert "Abertas: 2" in summary
    assert "Indeterminadas: 1" in summary


def test_gui_falha_com_mensagem_clara_sem_display(monkeypatch, capsys):
    class FakeTk:
        class TclError(Exception):
            pass

        @staticmethod
        def Tk():
            raise FakeTk.TclError("no display")

    monkeypatch.setattr(app, "tk", FakeTk)

    assert app.main() == 1
    assert "não foi possível abrir a interface gráfica" in capsys.readouterr().err


def test_selecao_de_host_atualiza_resumo_e_tabela(monkeypatch):
    class FakeTk:
        END = "end"

    monkeypatch.setattr(app, "tk", FakeTk)

    class Selector:
        def current(self):
            return 0

    class Label:
        text = None

        def configure(self, **kwargs):
            self.text = kwargs["text"]

    class Table:
        rows = None

        def get_children(self):
            return ()

        def insert(self, _parent, _position, values):
            self.rows = values

    report = {
        "host": "router",
        "ip": "192.0.2.1",
        "proto": "tcp",
        "scanned": 1,
        "open": 1,
        "results": [
            {
                "port": 443,
                "proto": "tcp",
                "state": "open",
                "service": "HTTPS",
                "banner": "HTTP/1.1 200",
                "confidence": 0.9,
            }
        ],
    }
    viewer = app.ReportViewer.__new__(app.ReportViewer)
    viewer.host_selector = Selector()
    viewer.reports = [report]
    viewer.summary = Label()
    viewer.table = Table()

    viewer.show_selected_report()

    assert "router (192.0.2.1)" in viewer.summary.text
    assert viewer.table.rows == (443, "tcp", "open", "HTTPS", "0.90", "HTTP/1.1 200")


def test_modo_terminal_ler_relatorio_sem_tkinter(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(app, "tk", None)
    report = tmp_path / "scan.json"
    report.write_text(
        json.dumps(
            {
                "ip": "192.0.2.1",
                "host": "router",
                "proto": "tcp",
                "results": [
                    {
                        "port": 443,
                        "proto": "tcp",
                        "state": "open",
                        "service": "HTTPS",
                        "confidence": 0.9,
                        "banner": "HTTP/1.1 200",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    assert app.main([str(report)]) == 0
    output = capsys.readouterr().out
    assert "router (192.0.2.1)" in output
    assert "443" in output
    assert "HTTPS" in output


def test_modo_terminal_explicito_funciona_com_tk_disponivel(monkeypatch, tmp_path, capsys):
    class FakeTk:
        class TclError(Exception):
            pass

        @staticmethod
        def Tk():
            raise AssertionError("a interface gráfica nao deve ser iniciada")

    monkeypatch.setattr(app, "tk", FakeTk)
    report = tmp_path / "scan.json"
    report.write_text(
        json.dumps(
            {
                "ip": "192.0.2.1",
                "results": [{"port": 80, "proto": "tcp", "state": "open"}],
            }
        ),
        encoding="utf-8",
    )

    assert app.main([str(report)]) == 0
    assert "80" in capsys.readouterr().out


def test_modo_terminal_compara_relatorios(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(app, "tk", None)
    previous = tmp_path / "previous.json"
    current = tmp_path / "current.json"
    previous.write_text(
        json.dumps(
            {
                "ip": "192.0.2.1",
                "results": [{"port": 80, "state": "open", "service": "HTTP"}],
            }
        ),
        encoding="utf-8",
    )
    current.write_text(
        json.dumps(
            {
                "ip": "192.0.2.1",
                "results": [
                    {"port": 80, "state": "filtered", "service": "HTTP"},
                    {"port": 443, "state": "open", "service": "HTTPS"},
                ],
            }
        ),
        encoding="utf-8",
    )

    assert app.main(["--diff", str(previous), str(current)]) == 0
    output = capsys.readouterr().out
    assert "~ 192.0.2.1:80/tcp" in output
    assert "+ 192.0.2.1:443/tcp" in output
    assert "Resumo: 1 adicionadas, 0 removidas, 1 alteradas." in output


def test_modo_terminal_rejeita_relatorio_invalido(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(app, "tk", None)
    report = tmp_path / "invalid.json"
    report.write_text("{", encoding="utf-8")

    assert app.main([str(report)]) == 1
    assert "nao foi possivel ler relatorio" in capsys.readouterr().err


def test_modo_terminal_sem_argumentos_exibe_como_usar(monkeypatch, capsys):
    monkeypatch.setattr(app, "tk", None)

    assert app.main([]) == 1
    error = capsys.readouterr().err
    assert "Tkinter não está disponível" in error
    assert "python3 app.py scan.json" in error
    assert "python3 app.py --diff" in error


def test_modo_terminal_comparacao_com_arquivo_ausente(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(app, "tk", None)
    report = tmp_path / "missing.json"

    assert app.main(["--diff", str(report), str(report)]) == 1
    assert "não foi possível comparar" in capsys.readouterr().err


def test_modo_terminal_processa_relatorio_grande(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(app, "tk", None)
    report = tmp_path / "large.json"
    results = [{"port": port, "state": "open", "proto": "tcp"} for port in range(1, 5001)]
    report.write_text(
        json.dumps({"ip": "192.0.2.1", "results": results}),
        encoding="utf-8",
    )

    assert app.main([str(report)]) == 0
    output = capsys.readouterr().out
    assert "5000" in output
    assert len(output.splitlines()) == 5003
