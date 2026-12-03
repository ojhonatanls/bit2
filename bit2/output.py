# formatadores de saida
# normal (bonito), xml (nmap-like) e grep (pipeline)
# xml e grep SO mostram portas relevantes (open / open|filtered)

import time
import xml.sax.saxutils as sax

from . import __version__


# estados que interessam pra output maquina
RELEVANT_STATES = ("open", "open|filtered")


def is_open(r):
    # so conta como aberta de verdade
    return r.get("state") == "open"


def sanitize_terminal(value):
    return "".join(char if char.isprintable() else " " for char in str(value))


def _sanitize_xml(value):
    return "".join(
        char
        for char in str(value)
        if char in "\t\n\r"
        or 0x20 <= ord(char) <= 0xD7FF
        or 0xE000 <= ord(char) <= 0xFFFD
        or 0x10000 <= ord(char) <= 0x10FFFF
    )


def fmt_normal_header(host, ip, rdns, ports_count, threads, timeout, proto):
    linhas = []
    linhas.append("")
    linhas.append(f"bit2 scan report for {host}")
    linhas.append("-" * 52)
    if ip:
        linhas.append(f"IP:       {ip}")
    if rdns:
        linhas.append(f"rDNS:     {rdns}")
    linhas.append(f"Portas:   {ports_count}")
    linhas.append(f"Proto:    {proto}")
    linhas.append(f"Threads:  {threads}")
    linhas.append(f"Timeout:  {timeout}s")
    linhas.append("-" * 52)
    return linhas


def _relevant(results):
    return [r for r in results if r["state"] in RELEVANT_STATES]


def fmt_xml(reports, open_only=False):
    if isinstance(reports, dict):
        reports = [reports]
    ts = int(time.time())
    out = []
    out.append('<?xml version="1.0" encoding="UTF-8"?>')
    out.append('<!DOCTYPE nmaprun>')
    out.append(f'<nmaprun scanner="bit2" version="{__version__}" start="{ts}" args="bit2">')
    for rep in reports:
        host_attr = sax.quoteattr(_sanitize_xml(rep["ip"]))
        out.append('  <host>')
        out.append('    <status state="up"/>')
        out.append(f'    <address addr={host_attr} addrtype="ipv4"/>')
        if rep.get("rdns"):
            name = sax.quoteattr(_sanitize_xml(rep["rdns"]))
            out.append(f'    <hostnames><hostname name={name}/></hostnames>')
        out.append('    <ports>')
        relevant = _relevant(rep["results"])
        if open_only:
            relevant = [r for r in relevant if r["state"] == "open"]
        for r in relevant:
            state = r["state"]
            if state == "open|filtered":
                state_xml = "open|filtered"
                reason = "no-response"
            elif state == "open":
                state_xml = "open"
                reason = "syn-ack" if r.get("proto") == "tcp" else "udp-response"
            else:
                state_xml = "filtered"
                reason = "no-response"
            proto = r.get("proto", "tcp")
            out.append(f'      <port protocol="{proto}" portid="{r["port"]}">')
            out.append(f'        <state state="{state_xml}" reason="{reason}"/>')
            if r.get("service"):
                svc_name = sax.quoteattr(_sanitize_xml(r["service"].lower()))
                ver = sax.quoteattr(_sanitize_xml(r.get("banner") or ""))
                # confidence so se nao for zero
                conf = r.get("confidence") or 0.0
                if conf > 0:
                    out.append(f'        <service name={svc_name} version={ver} conf="{conf:.2f}"/>')
                else:
                    out.append(f'        <service name={svc_name} version={ver}/>')
            out.append('      </port>')
        out.append('    </ports>')
        out.append('  </host>')
    out.append('</nmaprun>')
    return "\n".join(out)


def fmt_grep(reports, open_only=False):
    # formato host:porta:proto:estado:servico:confidence:banner
    if isinstance(reports, dict):
        reports = [reports]
    linhas = []
    for rep in reports:
        ip = rep["ip"]
        relevant = _relevant(rep["results"])
        if open_only:
            relevant = [r for r in relevant if r["state"] == "open"]
        for r in relevant:
            proto = r.get("proto", "tcp")
            svc = sanitize_terminal(r.get("service") or "").replace(":", " ")
            conf = r.get("confidence") or 0.0
            conf_str = f"{conf:.2f}" if conf > 0 else ""
            banner = sanitize_terminal(r.get("banner") or "").replace(":", " ")
            linhas.append(f"{ip}:{r['port']}:{proto}:{r['state']}:{svc}:{conf_str}:{banner}")
    return "\n".join(linhas)
