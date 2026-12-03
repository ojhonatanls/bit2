"""Compare saved JSON scan reports."""

import ipaddress
import json
import math


def _reports(payload, path):
    if isinstance(payload, dict) and "reports" in payload:
        reports = payload["reports"]
    elif isinstance(payload, dict):
        reports = [payload]
    else:
        raise ValueError(f"{path}: o JSON deve conter um relatorio ou uma lista de relatorios")

    if not isinstance(reports, list):
        raise ValueError(f"{path}: o campo 'reports' deve ser uma lista")

    validated = []
    for report in reports:
        if not isinstance(report, dict) or not isinstance(report.get("results"), list):
            raise ValueError(f"{path}: relatorio invalido ou sem lista 'results'")
        ip = report.get("ip")
        if not isinstance(ip, str) or not ip:
            raise ValueError(f"{path}: cada relatorio precisa conter um IP")
        try:
            address = ipaddress.ip_address(ip)
        except ValueError as exc:
            raise ValueError(f"{path}: relatorio contem IP invalido") from exc
        if address.version != 4:
            raise ValueError(f"{path}: o diff aceita somente relatorios IPv4")
        for result in report["results"]:
            if not isinstance(result, dict):
                raise ValueError(f"{path}: resultado de porta invalido")
            port = result.get("port")
            proto = result.get("proto", "tcp")
            state = result.get("state")
            if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
                raise ValueError(f"{path}: resultado contem porta invalida")
            if proto not in ("tcp", "udp") or state not in (
                "open",
                "open|filtered",
                "closed",
                "filtered",
            ):
                raise ValueError(f"{path}: resultado contem protocolo ou estado invalido")
            for field in ("service", "banner"):
                if result.get(field) is not None and not isinstance(result[field], str):
                    raise ValueError(f"{path}: resultado contem {field} invalido")
            confidence = result.get("confidence", 0.0)
            if (
                not isinstance(confidence, (int, float))
                or isinstance(confidence, bool)
                or not math.isfinite(confidence)
                or not 0.0 <= confidence <= 1.0
            ):
                raise ValueError(f"{path}: resultado contem confidence invalida")
        validated.append(report)
    return validated


def load_reports(path):
    try:
        with open(path, "r", encoding="utf-8") as report_file:
            payload = json.load(report_file)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"nao foi possivel ler relatorio {path}: {exc}") from exc
    return _reports(payload, path)


def _index(reports, path):
    indexed = {}
    for report in reports:
        for result in report["results"]:
            key = (report["ip"], result.get("proto", "tcp"), result["port"])
            if key in indexed:
                raise ValueError(
                    f"{path}: porta duplicada no relatorio para {key[0]}:{key[1]}/{key[2]}"
                )
            indexed[key] = result
    return indexed


def compare_reports(previous, current):
    """Return added, removed, and changed port results between report collections."""
    old = _index(previous, "relatorio anterior")
    new = _index(current, "relatorio atual")

    added = [(key, new[key]) for key in sorted(new.keys() - old.keys())]
    removed = [(key, old[key]) for key in sorted(old.keys() - new.keys())]
    changed = []
    fields = ("state", "service", "banner", "confidence")
    for key in sorted(old.keys() & new.keys()):
        before, after = old[key], new[key]
        if any(before.get(field) != after.get(field) for field in fields):
            changed.append((key, before, after))
    return {"added": added, "removed": removed, "changed": changed}


def format_diff(diff):
    lines = []
    for key, result in diff["added"]:
        ip, proto, port = key
        lines.append(f"+ {ip}:{port}/{proto} {_describe(result)}")
    for key, result in diff["removed"]:
        ip, proto, port = key
        lines.append(f"- {ip}:{port}/{proto} {_describe(result)}")
    for key, before, after in diff["changed"]:
        ip, proto, port = key
        old = _describe(before)
        new = _describe(after)
        lines.append(f"~ {ip}:{port}/{proto} {old} -> {new}")
    if not lines:
        lines.append("Nenhuma diferenca entre os scans.")
    else:
        lines.append(
            f"Resumo: {len(diff['added'])} adicionadas, "
            f"{len(diff['removed'])} removidas, {len(diff['changed'])} alteradas."
        )
    return "\n".join(lines)


def _describe(result):
    service = json.dumps(result.get("service") or "-", ensure_ascii=True)
    description = f"{result['state']} service={service}"
    if result.get("banner"):
        description += f" banner={json.dumps(result['banner'], ensure_ascii=True)}"
    confidence = result.get("confidence", 0.0)
    if confidence:
        description += f" confidence={confidence:.2f}"
    return description
