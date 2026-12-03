#!/usr/bin/env python3
"""Offline graphical viewer for bit2 JSON scan reports."""

import argparse
import sys

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
except ImportError as exc:
    tk = None
    filedialog = messagebox = ttk = None
    _tk_import_error = exc
else:
    _tk_import_error = None

from bit2.diff import compare_reports, format_diff, load_reports
from bit2.output import sanitize_terminal


def report_rows(report):
    rows = []
    for result in sorted(
        report["results"], key=lambda item: (item.get("proto", "tcp"), item["port"])
    ):
        confidence = result.get("confidence", 0.0)
        rows.append(
            (
                result["port"],
                result.get("proto", "tcp"),
                result["state"],
                sanitize_terminal(result.get("service") or ""),
                f"{confidence:.2f}" if confidence else "",
                sanitize_terminal(result.get("banner") or ""),
            )
        )
    return rows


def report_summary(report):
    return (
        f"Alvo: {sanitize_terminal(report.get('host') or report['ip'])} ({report['ip']})"
        f"   |   Protocolo: {report.get('proto', '-')}"
        f"   |   Portas verificadas: {report.get('scanned', len(report['results']))}"
        f"   |   Abertas: {report.get('open', 0)}"
        f"   |   Indeterminadas: {report.get('open_filtered', 0)}"
        f"   |   Fechadas: {report.get('closed', 0)}"
        f"   |   Filtradas: {report.get('filtered', 0)}"
    )


def format_text_report(report):
    lines = [report_summary(report), "", "PORTA  PROTOCOLO  ESTADO       SERVICO  CONFIANCA  BANNER"]
    for port, proto, state, service, confidence, banner in report_rows(report):
        lines.append(f"{port:<6} {proto:<10} {state:<12} {service:<8} " f"{confidence:<10} {banner}")
    return "\n".join(lines)


class ReportViewer:
    def __init__(self, root):
        self.root = root
        self.reports = []
        self.report_path = None

        root.title("bit2 - Visualizador de relatórios")
        root.geometry("1100x680")
        root.minsize(760, 420)

        toolbar = ttk.Frame(root, padding=10)
        toolbar.pack(fill=tk.X)
        ttk.Button(toolbar, text="Abrir relatório JSON…", command=self.open_report).pack(
            side=tk.LEFT
        )
        ttk.Button(toolbar, text="Comparar dois relatórios…", command=self.compare_files).pack(
            side=tk.LEFT, padx=(8, 0)
        )
        ttk.Label(toolbar, text="Host:").pack(side=tk.LEFT, padx=(18, 6))
        self.host_selector = ttk.Combobox(toolbar, state="disabled", width=42)
        self.host_selector.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.host_selector.bind("<<ComboboxSelected>>", self.show_selected_report)

        self.summary = ttk.Label(root, text="Abra um relatório JSON salvo.", padding=(10, 0, 10, 8))
        self.summary.pack(fill=tk.X)

        table_frame = ttk.Frame(root, padding=(10, 0, 10, 10))
        table_frame.pack(fill=tk.BOTH, expand=True)
        columns = ("port", "proto", "state", "service", "confidence", "banner")
        self.table = ttk.Treeview(table_frame, columns=columns, show="headings")
        headings = {
            "port": ("Porta", 80),
            "proto": ("Protocolo", 100),
            "state": ("Estado", 130),
            "service": ("Serviço", 150),
            "confidence": ("Confiança", 90),
            "banner": ("Banner / versão", 440),
        }
        for column, (title, width) in headings.items():
            self.table.heading(column, text=title)
            self.table.column(column, width=width, minwidth=60, stretch=column == "banner")

        y_scroll = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.table.yview)
        x_scroll = ttk.Scrollbar(table_frame, orient=tk.HORIZONTAL, command=self.table.xview)
        self.table.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)
        self.table.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")
        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)

        self.status = ttk.Label(root, text="Visualização local; nenhum scan é iniciado.", anchor=tk.W)
        self.status.pack(fill=tk.X, padx=10, pady=(0, 8))

    def open_report(self):
        path = filedialog.askopenfilename(
            title="Abrir relatório bit2",
            filetypes=(("Relatórios JSON", "*.json"), ("Todos os arquivos", "*")),
        )
        if not path:
            return
        try:
            reports = load_reports(path)
        except ValueError as exc:
            messagebox.showerror("Relatório inválido", str(exc), parent=self.root)
            return
        if not reports:
            messagebox.showerror("Relatório vazio", "O arquivo não contém relatórios.", parent=self.root)
            return

        self.reports = reports
        self.report_path = path
        self.host_selector["values"] = [
            f"{report.get('host') or report['ip']} ({report['ip']})" for report in reports
        ]
        self.host_selector.configure(state="readonly")
        self.host_selector.current(0)
        self.status.configure(text=f"Relatório carregado: {path}")
        self.show_selected_report()

    def show_selected_report(self, _event=None):
        index = self.host_selector.current()
        if index < 0 or index >= len(self.reports):
            return
        report = self.reports[index]
        self.summary.configure(text=report_summary(report))
        for item in self.table.get_children():
            self.table.delete(item)
        for row in report_rows(report):
            self.table.insert("", tk.END, values=row)

    def compare_files(self):
        previous_path = filedialog.askopenfilename(
            title="Selecione o relatório anterior",
            filetypes=(("Relatórios JSON", "*.json"), ("Todos os arquivos", "*")),
        )
        if not previous_path:
            return
        current_path = filedialog.askopenfilename(
            title="Selecione o relatório atual",
            filetypes=(("Relatórios JSON", "*.json"), ("Todos os arquivos", "*")),
        )
        if not current_path:
            return
        try:
            previous = load_reports(previous_path)
            current = load_reports(current_path)
            result = format_diff(compare_reports(previous, current))
        except ValueError as exc:
            messagebox.showerror("Não foi possível comparar", str(exc), parent=self.root)
            return
        self.show_diff(previous_path, current_path, result)

    def show_diff(self, previous_path, current_path, result):
        window = tk.Toplevel(self.root)
        window.title("bit2 - Diferenças entre relatórios")
        window.geometry("850x500")
        ttk.Label(
            window,
            text=f"Anterior: {previous_path}\nAtual: {current_path}",
            padding=10,
        ).pack(fill=tk.X)
        frame = ttk.Frame(window, padding=(10, 0, 10, 10))
        frame.pack(fill=tk.BOTH, expand=True)
        text = tk.Text(frame, wrap=tk.NONE, state=tk.NORMAL)
        y_scroll = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=text.yview)
        x_scroll = ttk.Scrollbar(frame, orient=tk.HORIZONTAL, command=text.xview)
        text.configure(yscrollcommand=y_scroll.set, xscrollcommand=x_scroll.set)
        text.insert("1.0", result)
        text.configure(state=tk.DISABLED)
        text.grid(row=0, column=0, sticky="nsew")
        y_scroll.grid(row=0, column=1, sticky="ns")
        x_scroll.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)


def cli_fallback(argv=None):
    parser = argparse.ArgumentParser(
        prog="python3 app.py",
        description="Visualizador offline de relatórios bit2",
    )
    parser.add_argument("report", nargs="?", help="Relatório JSON para exibir")
    parser.add_argument(
        "--diff",
        nargs=2,
        metavar=("ANTERIOR", "ATUAL"),
        help="Compara dois relatórios JSON",
    )
    args = parser.parse_args(argv)

    if args.diff:
        try:
            previous = load_reports(args.diff[0])
            current = load_reports(args.diff[1])
            result = format_diff(compare_reports(previous, current))
        except ValueError as exc:
            print(f"Erro: não foi possível comparar os relatórios: {exc}", file=sys.stderr)
            return 1
        print(result)
        return 0

    if not args.report:
        print(
            "Erro: Tkinter não está disponível nesta instalação do Python.",
            file=sys.stderr,
        )
        if _tk_import_error is not None:
            print(f"Detalhe: {_tk_import_error}", file=sys.stderr)
        print(
            "Use um Python com Tkinter instalado ou execute o modo terminal:\n"
            "  python3 app.py scan.json\n"
            "  python3 app.py --diff scan-antes.json scan-depois.json",
            file=sys.stderr,
        )
        return 1

    try:
        reports = load_reports(args.report)
    except ValueError as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 1
    print("\n\n".join(format_text_report(report) for report in reports))
    return 0


def main(argv=None):
    if tk is None or argv:
        return cli_fallback(argv)
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print(f"Erro: não foi possível abrir a interface gráfica: {exc}", file=sys.stderr)
        return 1
    ReportViewer(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
