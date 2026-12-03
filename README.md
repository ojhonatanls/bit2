# bit2

> Scanner de rede CLI escrito em Python puro, sem dependências externas.
> Feito pra ser rápido, legível e útil de verdade na linha de comando.

![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

---

## Sobre

`bit2` é um scanner de rede inspirado no `nmap`, construído do zero usando apenas a biblioteca padrão do Python. O objetivo é ser uma alternativa leve para reconhecimento rápido de rede, com foco em:

- **Zero dependências** — só `stdlib`, roda em qualquer máquina com Python 3.8+
- **CLI-first** — comandos diretos por flags, sem arquivo de configuração
- **Visualizador offline** — GUI opcional para abrir e comparar relatórios JSON; não inicia scans
- **Multi-protocolo** — TCP connect scan e UDP scan
- **Classificação precisa** — `open` / `closed` / `filtered` (alinhado com nmap)
- **Output flexível** — tabela colorida, XML (nmap-like), grep ou JSON
- **Scan concorrente** — varredura paralela via `ThreadPoolExecutor`

Foi escrito como exercício de sistemas + redes, e acabou virando uma ferramenta que uso no dia a dia.

---

## Instalação

### Requisitos

- Python 3.8 ou superior
- Nenhum pacote externo

### Setup via pip (recomendado)

```bash
git clone https://github.com/ojhonatanls/bit2.git
cd bit2
python3 -m venv venv
source venv/bin/activate
pip install -e .
```

Isso instala o comando `bit2` no seu PATH (usa o `pyproject.toml`).

---

## Uso

### Interface gráfica para relatórios

`app.py` abre uma interface local para visualizar relatórios JSON criados com
`--json` e comparar dois arquivos existentes. A interface é somente para
relatórios: ela **não inicia nem controla scans**.

1. Gere um ou mais relatórios JSON pela CLI:

```bash
bit2 --json scan.json -p 22,80,443 192.0.2.10
```

2. Na pasta do projeto, inicie o visualizador:

```bash
python3 app.py
```

3. Clique em **Abrir relatório JSON…** e selecione o arquivo gerado. Se houver
   vários hosts no relatório, escolha um no seletor **Host**. A tabela mostra
   porta, protocolo, estado, serviço, confiança e banner/versão.
4. Para comparar, clique em **Comparar dois relatórios…**. Selecione primeiro
   o relatório anterior e depois o atual. A janela de resultado lista portas
   adicionadas (`+`), removidas (`-`) e alteradas (`~`), incluindo mudanças de
   estado, serviço, banner ou confiança.

O visualizador usa Tkinter, que acompanha muitas instalações do Python. Se não
estiver disponível no Linux, instale o pacote correspondente à distribuição,
por exemplo `python3-tk` no Debian/Ubuntu ou `python3-tkinter` no Fedora.

### Sintaxe básica

```
bit2 [flags] <host>
```

O `<host>` aceita:

- Host único: `192.168.0.1`, `scanme.nmap.org`
- CIDR: `192.168.0.0/24`, incluindo `/31` e `/32`
- Range de IP: `10.0.0.1-10.0.0.20`
- Lista com vírgula: `10.0.0.1,10.0.0.5,scanme.nmap.org`
- Mix de tudo acima
- Até 4096 alvos IPv4 por execução; IPv6 não é suportado

### Exemplos

```bash
# top 100 portas TCP com detecção de serviço (default)
bit2 scanme.nmap.org

# UDP scan nas portas top UDP
bit2 -sU --top-udp 127.0.0.1

# UDP + TCP juntos
bit2 -sU --also-tcp --top -sV scanme.nmap.org

# varredura de rede inteira com discovery automático
bit2 --top 192.168.0.0/24

# range de IP
bit2 -p 1-1024 10.0.0.1-10.0.0.20

# lista mista
bit2 --top 10.0.0.1,10.0.0.5,scanme.nmap.org

# output XML (importável em ferramentas tipo Metasploit)
bit2 --top -sV --output xml scanme.nmap.org > out.xml

# output grep (fácil de filtrar com awk/grep)
bit2 --top -sV --output grep scanme.nmap.org

# salva resultado em JSON
bit2 --top -sV --json out.json scanme.nmap.org

# compara dois resultados JSON salvos (não executa novo scan)
bit2 --diff out-anterior.json out-atual.json

# lê alvos de um arquivo
bit2 --target-file hosts.txt --top

# lê portas de um arquivo
bit2 --port-file ports.txt -sV scanme.nmap.org

# retry em portas filtered (útil em redes com packet loss)
bit2 -p 22,80,443 --retry 2 -T 0.5 alvo.com

# modo live (streaming, sem ordenar)
bit2 --live -sV scanme.nmap.org

# modo verboso, mostra portas fechadas e filtradas também
bit2 -p 1-100 -v 10.0.0.1

# desabilitar cor (útil pra log em arquivo)
bit2 --no-color --top alvo.com

# mostrar/exportar somente portas abertas
bit2 --open-only --output grep -p 22,80,443 alvo.com
bit2 --open-only --json abertas.json -p 22,80,443 alvo.com
```

### Comparar scans salvos

Salve os resultados com `--json` e passe os dois arquivos a `--diff`, na ordem
antigo e novo. O comparador mostra portas adicionadas (`+`), removidas (`-`) e
resultados alterados (`~`), considerando estado, serviço, banner e confidence.
Esse modo é offline e não inicia uma varredura. Para que uma porta ausente indique
uma mudança real, compare scans com o mesmo alvo, protocolos e conjunto de portas.

```bash
bit2 --json scan-antes.json -p 22,80,443 192.0.2.10
bit2 --json scan-depois.json -p 22,80,443 192.0.2.10
bit2 --diff scan-antes.json scan-depois.json
```

### Docker

Construa a imagem na raiz do repositório. O container roda como usuário não-root
e inicia exibindo a ajuda:

```bash
docker build -t bit2 .
docker run --rm bit2 --version
docker run --rm bit2 --help
```

Para salvar relatórios no diretório atual, monte-o e execute o container com o
UID/GID local:

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/reports" bit2 \
  --json /reports/scan.json -p 22,80,443 192.0.2.10
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/reports:ro" bit2 \
  --diff /reports/scan-antes.json /reports/scan.json
```

### Output de exemplo

```
bit2 scan report for scanme.nmap.org
----------------------------------------------------
IP:       45.33.32.156
rDNS:     scanme.nmap.org
Portas:   100
Proto:    tcp
Threads:  100
Timeout:  1.5s
----------------------------------------------------
PORT                STATE         SERVICE     VERSION
22/tcp              open          SSH         SSH-2.0-OpenSSH_6.6.1p1
80/tcp              open          HTTP        HTTP/1.1 200
----------------------------------------------------
abertas: 2/100  1 filtradas  (1.55s)
```

### Output grep

Formato: `ip:porta:proto:estado:servico:confidence:banner`

```
45.33.32.156:22:tcp:open:SSH:1.00:SSH-2.0-OpenSSH_6.6.1p1
45.33.32.156:80:tcp:open:HTTP:0.98:HTTP/1.1 200
```

### Output XML

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="bit2" version="0.3.0" start="1790701317" args="bit2">
  <host>
    <status state="up"/>
    <address addr="45.33.32.156" addrtype="ipv4"/>
    <hostnames><hostname name="scanme.nmap.org"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" version="SSH-2.0-OpenSSH_6.6.1p1" conf="1.00"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" version="HTTP/1.1 200" conf="0.98"/>
      </port>
    </ports>
  </host>
</nmaprun>
```

---

## Flags

| Flag | Descrição | Default |
|---|---|---|
| `host` | Alvo (host, CIDR, range, lista) ou posicional | obrigatório (ou `--target-file`) |
| `--target-file FILE` | Arquivo com alvos (um por linha) | — |
| `-p, --ports` | Spec de portas: `80`, `80,443`, `1-1024`, `22,80,8000-8100` | top 100 TCP |
| `--port-file FILE` | Arquivo com portas (uma por linha ou spec) | — |
| `--top` | Força a top 100 TCP | — |
| `--top-udp` | Força a top UDP | — |
| `-sU, --udp` | Ativa modo UDP (só UDP, por padrão) | off |
| `--also-tcp` | Com `-sU`, escaneia TCP também | off |
| `-t, --threads` | Threads concorrentes (inteiro maior que zero) | `100` |
| `-T, --timeout` | Timeout finito por porta em segundos, maior que zero | `1.5` |
| `--retry N` | Tentativas extras em portas `filtered` | `0` |
| `-sV, --service` | Banner grabbing + detecção de serviço | off |
| `--json FILE` | Salva resultado em JSON | — |
| `--diff OLD NEW` | Compara dois relatórios JSON salvos, sem executar scan | — |
| `--output MODE` | Formato de saída: `normal`, `xml`, `grep` | `normal` |
| `-v, --verbose` | Mostra portas fechadas e filtradas (só modo normal) | off |
| `--open-only` | Suprime tudo que não estiver aberto em saída normal, live, XML, grep e JSON | off |
| `--live` | Imprime em tempo real (sem ordenar) | off |
| `--no-progress` | Desabilita barra de progresso | off |
| `--no-color` | Desabilita ANSI colors | off |
| `--skip-discovery` | Pula host discovery em multi-alvo | off |
| `--discovery-ports` | Portas do discovery | `80,443,22,8080,3389,445` |
| `--version` | Mostra versão | — |

---

## Aviso legal

`bit2` é uma ferramenta de reconhecimento. **Só use em redes que você possui ou tem autorização explícita por escrito para escanear.** Escanear redes de terceiros sem permissão é crime em diversas jurisdições (no Brasil, enquadra-se na Lei 12.737/2012 — "Lei Carolina Dieckmann" — e no Marco Civil da Internet).

O autor não se responsabiliza por uso indevido.
