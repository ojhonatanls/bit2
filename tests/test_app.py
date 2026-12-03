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
