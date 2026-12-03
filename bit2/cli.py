# interface de linha de comando
# argumentos, orquestracao e print final

import argparse
import errno
import json
import math
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import __version__
from .colors import B, CYN, DIM, GRN, MAG, RED, YEL, c, col, color_enabled
from .colors import CLR_LINE
from .scanner import scan_port
from .signatures import TOP_PORTS, UDP_TOP_PORTS
from .targets import (
    discover_hosts,
    parse_port_list,
    parse_ports,
    parse_targets,
    reverse,
)
from .udp import scan_udp_port
from . import output as out_fmt
from .diff import compare_reports, format_diff, load_reports


def _positive_int(value):
    try:
        parsed = int(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError("deve ser um numero inteiro") from e
    if parsed <= 0:
        raise argparse.ArgumentTypeError("deve ser maior que zero")
    return parsed


def _positive_finite_float(value):
    try:
        parsed = float(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError("deve ser um numero") from e
    if not math.isfinite(parsed) or parsed <= 0:
        raise argparse.ArgumentTypeError("deve ser um numero finito maior que zero")
    return parsed


def print_header(host, ip, rdns, ports_count, threads, timeout, proto="tcp"):
    linhas = out_fmt.fmt_normal_header(host, ip, rdns, ports_count, threads, timeout, proto)
    for i, linha in enumerate(linhas):
        linha = out_fmt.sanitize_terminal(linha)
        if i == 1:
            print(c(linha, B + CYN))
        elif linha.startswith("-"):
            print(c(linha, DIM))
        elif linha.startswith(("IP:", "rDNS:", "Portas:", "Proto:", "Threads:", "Timeout:")):
            chave, _, valor = linha.partition(":")
            print(f"{c(chave + ':', B)} {valor.strip()}")
        else:
            print(linha)
    linha = (
        col("PORT", 20, B)
        + col("STATE", 14, B)
        + col("SERVICE", 12, B)
        + col("VERSION", 0, B)
    )
    print(linha)


def print_result(r):
    proto = r.get("proto", "tcp")
    port = f"{r['port']}/{proto}"
    state = r["state"]
    if state == "open":
        cor_state = GRN
    elif state == "closed":
        cor_state = RED
    else:
        cor_state = YEL

    svc_txt = out_fmt.sanitize_terminal(r.get("service") or "")
    ver = out_fmt.sanitize_terminal(r.get("banner") or "")
    if len(ver) > 60:
        ver = ver[:57] + "..."

    linha = (
        col(port, 20)
        + col(state, 14, cor_state)
        + col(svc_txt, 12)
        + ver
    )
    print(linha)


def print_progress(done, total, start, prefixo="scan", width=30):
    pct = done / total if total else 0
    cheio = int(width * pct)
    barra = "#" * cheio + "-" * (width - cheio)
    dt = time.monotonic() - start
    eta = (dt / done * (total - done)) if done else 0
    msg = (
        CLR_LINE
        + c(f"[{prefixo}] ", DIM)
        + c("[", DIM) + c(barra, CYN) + c("]", DIM)
        + f" {done}/{total}  "
        + c(f"{pct*100:5.1f}%", B)
        + f"  {dt:5.1f}s  "
        + c(f"eta {eta:4.1f}s", DIM)
    )
    sys.stderr.write(msg)
    sys.stderr.flush()


def clear_progress():
    sys.stderr.write(CLR_LINE)
    sys.stderr.flush()


def _dispatch(job):
    # job = (proto, host, ip, port, timeout, service, retries)
    proto, host, ip, port, timeout, service, retries = job
    if proto == "udp":
        return scan_udp_port(ip, port, timeout, service, retries)
    return scan_port(host, ip, port, timeout, service, retries)


def _split_counts(results):
    n_open = sum(1 for r in results if r["state"] == "open")
    n_unkn = sum(1 for r in results if r["state"] == "open|filtered")
    n_closed = sum(1 for r in results if r["state"] == "closed")
    n_filt = sum(1 for r in results if r["state"] == "filtered")
    return n_open, n_unkn, n_closed, n_filt


def scan_single_target(host, ip, jobs, args, proto_label, human_output):
    rdns = reverse(ip) if ip != host else None

    if human_output:
        print_header(host, ip, rdns, len(jobs), args.threads, args.timeout, proto_label)

    t0 = time.monotonic()
    results = []
    total = len(jobs)
    done = 0
    # progresso so faz sentido em tty e com mais de uma porta,
    # e NAO deve depender de cor (--no-color nao desliga barra)
    show_progress = (
        human_output
        and not args.no_progress
        and not args.live
        and sys.stderr.isatty()
        and total > 1
    )

    with ThreadPoolExecutor(max_workers=args.threads) as ex:
        futs = {}
        try:
            try:
                for job in jobs:
                    futs[ex.submit(_dispatch, job)] = job
            except RuntimeError as exc:
                raise OSError(errno.EAGAIN, "nao foi possivel iniciar threads para o scan") from exc

            for fut in as_completed(futs):
                r = fut.result()
                results.append(r)
                done += 1
                if human_output and args.live:
                    if args.open_only:
                        if r["state"] == "open":
                            print_result(r)
                    elif r["state"] in out_fmt.RELEVANT_STATES:
                        print_result(r)
                    elif args.verbose and not args.open_only:
                        print_result(r)
                    # em modo live, mostra progresso resumido no stderr
                    # pra nao parecer travado quando nenhuma porta responde
                    if sys.stderr.isatty() and not args.no_progress:
                        sys.stderr.write(
                            CLR_LINE + c(f"[live] {done}/{total}", DIM)
                        )
                        sys.stderr.flush()
                elif show_progress:
                    print_progress(done, total, t0)
        except KeyboardInterrupt:
            for future in futs:
                future.cancel()
            if show_progress or (human_output and args.live and sys.stderr.isatty()):
                clear_progress()
            raise
        except Exception:
            for future in futs:
                future.cancel()
            raise

    if show_progress or (human_output and args.live and sys.stderr.isatty() and not args.no_progress):
        clear_progress()

    if human_output and not args.live:
        results.sort(key=lambda x: (x.get("proto", "tcp"), x["port"]))
        for r in results:
            if args.open_only:
                if r["state"] == "open":
                    print_result(r)
            elif r["state"] in out_fmt.RELEVANT_STATES:
                print_result(r)
            elif args.verbose and not args.open_only:
                print_result(r)

    n_open, n_unkn, n_closed, n_filt = _split_counts(results)
    dt = time.monotonic() - t0

    if human_output:
        print(c("-" * 52, DIM))
        linha = f"{c('abertas:', B)} {c(str(n_open), GRN)}/{len(jobs)}"
        if not args.open_only and n_unkn > 0:
            linha += f"  {c(str(n_unkn) + ' indeterminadas', YEL)}"
        if not args.open_only and n_filt > 0:
            linha += f"  {c(str(n_filt) + ' filtradas', YEL)}"
        if args.verbose and not args.open_only:
            linha += f"  {c(str(n_closed) + ' fechadas', RED)}"
        linha += f"  {c(f'({dt:.2f}s)', DIM)}"
        print(linha)

    return {
        "host": host,
        "ip": ip,
        "rdns": rdns,
        "scanned": len(jobs),
        "proto": proto_label,
        "duration": round(dt, 3),
        "open": n_open,
        "open_filtered": n_unkn,
        "closed": n_closed,
        "filtered": n_filt,
        "results": sorted(results, key=lambda x: (x.get("proto", "tcp"), x["port"])),
    }


def build_parser():
    ap = argparse.ArgumentParser(
        prog="bit2",
        description="bit2 - scanner de porta, sem enrolacao",
        epilog="ex: bit2 -p 1-1024 -t 200 --top 192.168.0.0/24",
    )
    ap.add_argument("host", nargs="?", help="alvo: host, CIDR, range, lista com virgula")
    ap.add_argument("--target-file", metavar="FILE", help="arquivo com alvos (um por linha)")
    ap.add_argument("-p", "--ports", help="portas: 80 | 80,443 | 1-1024 | 22,80,8000-8100")
    ap.add_argument("--port-file", metavar="FILE", help="arquivo com portas (uma por linha ou spec)")
    ap.add_argument("--top", action="store_true", help="escaneia as top 100 portas TCP")
    ap.add_argument("--top-udp", action="store_true", help="escaneia as top UDP")
    ap.add_argument("-sU", "--udp", action="store_true", help="habilita scan UDP (so UDP)")
    ap.add_argument("--also-tcp", action="store_true", help="com -sU, escaneia TCP tambem")
    ap.add_argument("-t", "--threads", type=_positive_int, default=100, help="threads maiores que zero (default 100)")
    ap.add_argument(
        "-T",
        "--timeout",
        type=_positive_finite_float,
        default=1.5,
        help="timeout finito maior que zero em segundos (default 1.5)",
    )
    ap.add_argument("--retry", type=int, default=0, metavar="N", help="tentativas extras em portas filtered (default 0)")
    ap.add_argument("-sV", "--service", action="store_true", help="detecta servico/banner")
    ap.add_argument("--json", dest="json_out", metavar="FILE", help="salva resultado em json")
    ap.add_argument(
        "--diff",
        nargs=2,
        metavar=("ANTERIOR.json", "ATUAL.json"),
        help="compara dois relatorios JSON salvos, sem executar novo scan",
    )
    ap.add_argument("--output", choices=["normal", "xml", "grep"], default="normal", help="formato de saida (default normal)")
    ap.add_argument("-v", "--verbose", action="store_true", help="mostra porta fechada/filtrada tbm (so no modo normal)")
    ap.add_argument("--no-color", action="store_true", help="sem cor")
    ap.add_argument("--open-only", action="store_true", help="mostra so porta aberta")
    ap.add_argument("--live", action="store_true", help="imprime em tempo real (sem ordenar)")
    ap.add_argument("--no-progress", action="store_true", help="sem barra de progresso")
    ap.add_argument("--skip-discovery", action="store_true", help="pula host discovery")
    ap.add_argument("--discovery-ports", metavar="SPEC", help="portas do discovery")
    ap.add_argument("--version", action="version", version=f"bit2 {__version__}")
    return ap


def _load_lines(path):
    try:
        with open(path, "r") as f:
            return [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]
    except FileNotFoundError:
        print(c(f"erro: arquivo nao encontrado: {path}", RED), file=sys.stderr)
        sys.exit(1)
    except (OSError, UnicodeError) as e:
        print(c(f"erro: nao foi possivel ler arquivo {path}: {e}", RED), file=sys.stderr)
        sys.exit(1)


def _save_json(path, payload):
    try:
        with open(path, "w") as f:
            json.dump(payload, f, indent=2)
    except (OSError, UnicodeError) as e:
        print(c(f"erro: nao foi possivel salvar JSON em {path}: {e}", RED), file=sys.stderr)
        sys.exit(1)
    print(f"{c('json salvo em:', B)} {path}", file=sys.stderr)


def _resolve_port_source(args):
    if args.port_file:
        linhas = _load_lines(args.port_file)
        if not linhas:
            print(c(f"erro: --port-file {args.port_file} vazio", RED), file=sys.stderr)
            sys.exit(1)
        spec = ",".join(linhas)
        try:
            return parse_ports(spec)
        except ValueError as e:
            print(c(f"erro: --port-file {args.port_file} tem conteudo invalido: {e}", RED), file=sys.stderr)
            print(c("dica: use um item por linha (ex: 80) ou range (ex: 1-1024)", DIM), file=sys.stderr)
            sys.exit(1)
    if args.ports:
        try:
            return parse_ports(args.ports)
        except ValueError:
            print(c("erro: spec de porta invalida", RED), file=sys.stderr)
            sys.exit(1)
    return None


def _choose_ports(args, explicito):
    """Decide quais portas TCP e UDP escanear com base nas flags."""
    tcp_ports = []
    udp_ports = []

    if args.udp:
        if args.also_tcp:
            tcp_ports = explicito if explicito is not None else TOP_PORTS
            udp_ports = explicito if explicito is not None else UDP_TOP_PORTS
        elif args.top:
            tcp_ports = TOP_PORTS
            udp_ports = explicito if explicito is not None else UDP_TOP_PORTS
        else:
            udp_ports = explicito if explicito is not None else UDP_TOP_PORTS
    elif args.top_udp:
        udp_ports = UDP_TOP_PORTS
        tcp_ports = explicito if explicito is not None else TOP_PORTS
    else:
        tcp_ports = explicito if explicito is not None else TOP_PORTS

    return tcp_ports, udp_ports


def main(argv=None):
    ap = build_parser()
    args = ap.parse_args(argv)

    if args.no_color:
        os.environ["NO_COLOR"] = "1"

    if args.diff:
        scan_options = (
            args.host
            or args.target_file
            or args.ports
            or args.port_file
            or args.top
            or args.top_udp
            or args.udp
            or args.also_tcp
            or args.threads != 100
            or args.timeout != 1.5
            or args.retry != 0
            or args.service
            or args.json_out
            or args.output != "normal"
            or args.verbose
            or args.open_only
            or args.live
            or args.no_progress
            or args.skip_discovery
            or args.discovery_ports
        )
        if scan_options:
            print(c("erro: --diff e um modo offline; nao combine com opcoes de scan", RED), file=sys.stderr)
            sys.exit(2)
        try:
            previous = load_reports(args.diff[0])
            current = load_reports(args.diff[1])
            differences = compare_reports(previous, current)
        except ValueError as exc:
            print(c(f"erro: {exc}", RED), file=sys.stderr)
            sys.exit(1)
        print(format_diff(differences))
        return

    if args.retry < 0:
        print(c("erro: --retry nao pode ser negativo", RED), file=sys.stderr)
        sys.exit(1)

    human_output = args.output == "normal"

    explicito = _resolve_port_source(args)
    tcp_ports, udp_ports = _choose_ports(args, explicito)

    if not tcp_ports and not udp_ports:
        print(c("erro: nenhuma porta pra escanear", RED), file=sys.stderr)
        sys.exit(1)

    raw = args.host
    if args.target_file:
        linhas = _load_lines(args.target_file)
        raw = ",".join(linhas) if linhas else ""
    if not raw:
        print(c("erro: nenhum alvo passado (host ou --target-file)", RED), file=sys.stderr)
        sys.exit(1)

    try:
        targets = parse_targets(raw)
    except ValueError as e:
        print(c(f"erro: {e}", RED), file=sys.stderr)
        sys.exit(1)
    if not targets:
        print(c(f"erro: nenhum alvo valido em '{raw}'", RED), file=sys.stderr)
        sys.exit(1)

    multi = len(targets) > 1
    total_alvos_originais = len(targets)

    if multi and human_output:
        print(c(f"[*] {total_alvos_originais} alvos na fila", DIM), file=sys.stderr)

    if args.threads > 1000:
        print(
            c(f"[!] -t {args.threads} pode estourar o limite de file descriptors do SO, considere 200-500", YEL),
            file=sys.stderr,
        )

    discovery_ports = None
    if args.discovery_ports is not None:
        try:
            discovery_ports = parse_port_list(args.discovery_ports)
        except ValueError:
            print(c("erro: --discovery-ports invalido", RED), file=sys.stderr)
            sys.exit(1)
        if not discovery_ports:
            print(c("erro: --discovery-ports nao contem nenhuma porta valida", RED), file=sys.stderr)
            sys.exit(1)

    if multi and not args.skip_discovery:
        try:
            targets = discover_hosts(
                targets, max(args.timeout, 1.0), min(args.threads, 256), discovery_ports
            )
        except OSError as exc:
            print(c(f"erro: falha de socket durante host discovery: {exc}", RED), file=sys.stderr)
            sys.exit(1)
        if not targets:
            if human_output:
                print(c("nenhum host vivo, saindo", YEL), file=sys.stderr)
                print(
                    c("dica: use --skip-discovery pra escanear mesmo assim, ou --discovery-ports pra mudar as portas do probe", DIM),
                    file=sys.stderr,
                )
            sys.exit(0)
    elif multi and args.skip_discovery and human_output:
        print(c("[*] discovery pulado, escaneando todos os alvos", DIM), file=sys.stderr)

    filtrados = total_alvos_originais - len(targets)

    def jobs_for(host, ip):
        jobs = []
        for p in tcp_ports:
            jobs.append(("tcp", host, ip, p, args.timeout, args.service, args.retry))
        for p in udp_ports:
            jobs.append(("udp", host, ip, p, args.timeout, args.service, args.retry))
        return jobs

    proto_label = "tcp+udp" if (tcp_ports and udp_ports) else ("udp" if udp_ports else "tcp")

    all_reports = []
    t_global = time.monotonic()

    try:
        for idx, (label, ip) in enumerate(targets, 1):
            if multi and human_output:
                print()
                print(c(f"===== [{idx}/{len(targets)}] {label} =====", B + MAG))
            report = scan_single_target(label, ip, jobs_for(label, ip), args, proto_label, human_output)
            all_reports.append(report)
    except KeyboardInterrupt:
        print(c("\n[!] abortado", YEL), file=sys.stderr)
        sys.exit(130)
    except OSError as exc:
        print(c(f"erro: falha local durante o scan: {exc}", RED), file=sys.stderr)
        sys.exit(1)

    dt_global = time.monotonic() - t_global

    if multi and human_output:
        print()
        print(c("=" * 52, DIM))
        print(c("resumo geral", B + CYN))
        print(c("=" * 52, DIM))
        total_open = 0
        total_unkn = 0
        for r in all_reports:
            n = r.get("open", 0)
            u = r.get("open_filtered", 0)
            total_open += n
            if not args.open_only:
                total_unkn += u
            if n > 0:
                tag = c(" up ", GRN)
            elif u > 0 and not args.open_only:
                tag = c(" ~  ", YEL)
            else:
                tag = c(" ?  ", DIM)
            linha = f" [{tag}] {r['ip']:<16} {c(str(n) + ' abertas', B)}"
            if u > 0 and not args.open_only:
                linha += f"  {c(str(u) + ' indeterminadas', YEL)}"
            print(linha)
        print(c("-" * 52, DIM))
        if filtrados > 0:
            info_hosts = f"{len(all_reports)} vivos de {total_alvos_originais} alvos ({filtrados} filtrado(s) no discovery)"
        elif args.skip_discovery:
            info_hosts = f"{len(all_reports)} alvos (discovery pulado)"
        else:
            info_hosts = f"{len(all_reports)} alvos"
        print(f"{c('hosts:', B)} {info_hosts}")
        linha_final = f"{c('portas abertas:', B)} {c(str(total_open), GRN)}"
        if not args.open_only and total_unkn > 0:
            linha_final += f"  {c(str(total_unkn) + ' indeterminadas', YEL)}"
        linha_final += f"  {c(f'({dt_global:.2f}s)', DIM)}"
        print(linha_final)

    if args.output == "xml":
        print(out_fmt.fmt_xml(all_reports, open_only=args.open_only))
    elif args.output == "grep":
        print(out_fmt.fmt_grep(all_reports, open_only=args.open_only))

    if args.json_out:
        json_reports = all_reports
        if args.open_only:
            json_reports = []
            for report in all_reports:
                filtered_report = dict(report)
                filtered_report["results"] = [
                    r for r in report["results"] if r["state"] == "open"
                ]
                filtered_report["open"] = len(filtered_report["results"])
                filtered_report["open_filtered"] = 0
                filtered_report["closed"] = 0
                filtered_report["filtered"] = 0
                json_reports.append(filtered_report)
        payload = {
            "targets": len(json_reports),
            "duration": round(dt_global, 3),
            "reports": json_reports,
        }
        if len(json_reports) == 1:
            payload = json_reports[0]
        _save_json(args.json_out, payload)


if __name__ == "__main__":
    main()