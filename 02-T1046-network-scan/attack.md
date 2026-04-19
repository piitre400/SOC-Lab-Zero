# T1046 — Comandos del ataque y detección

## Comandos del ataque (Kali)

```bash
# Fase 1 — Host discovery
nmap -sn 192.168.20.0/24

# Resultado:
# Host is up: 192.168.20.1 (pfSense gateway)
# Host is up: 192.168.20.20 (Ubuntu Server)
# Host is up: 192.168.20.101 (Windows 10 Victim)

# Fase 2 — Port scan completo con detección de servicios y OS
nmap -sS -sV -O -p- 192.168.20.20 192.168.20.101

# Fase 3 — Scan con scripts por defecto
nmap -sS -sV --script=default -p 1-1000 192.168.20.20
```

## Resultados del scan

```
Nmap scan report for 192.168.20.20 (Ubuntu):
PORT   STATE SERVICE VERSION
22/tcp open  ssh     OpenSSH 9.6p1 Ubuntu 3ubuntu13.15
OS: Linux 4.19 - 5.15

Nmap scan report for 192.168.20.101 (Windows):
PORT     STATE SERVICE
135/tcp  open  msrpc
139/tcp  open  netbios-ssn
445/tcp  open  microsoft-ds
5357/tcp open  wsdapi
```

## Evidencia de detección en Wazuh

```json
{
  "rule": {
    "level": 10,
    "description": "Nmap SSH scan detected from",
    "id": "100011",
    "mitre": {"id": ["T1046"], "tactic": ["Discovery"], "technique": ["Network Service Discovery"]}
  },
  "agent": {"id": "003", "name": "lab-server"},
  "full_log": "Apr 19 06:34:48 lab-server sshd[30141]: banner exchange: Connection from 192.168.30.101 port 35152: could not read protocol version"
}
```

## Caso en TheHive

Búsqueda por `100011` en TheHive muestra:
- Título: `[100011] Nmap SSH scan detected from`
- Tag: `T1046`
- Severidad: MEDIUM
- Fuente: wazuh
