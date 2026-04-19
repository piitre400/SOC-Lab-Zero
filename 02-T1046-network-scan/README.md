# Escenario 02 — T1046: Network Service Discovery

## Descripción

**Técnica MITRE:** T1046 — Network Service Discovery  
**Táctica:** Discovery  
**Plataforma:** Linux + Windows  
**Herramienta de ataque:** Nmap  
**Fecha de ejecución:** Abril 2026  

---

## ¿Qué es T1046?

El atacante escanea la red para descubrir qué hosts están activos, qué puertos están abiertos y qué servicios están corriendo. Es el primer paso real de cualquier ataque — el atacante necesita un mapa del entorno antes de explotar algo.

En entornos reales este paso antecede siempre a la explotación. Un analista SOC que detecta un escaneo de red tiene una ventana de oportunidad para actuar antes de que comience el ataque real.

---

## Entorno

| Componente | Detalle |
|---|---|
| Atacante | Kali Linux 2026.1 — 192.168.30.101 |
| Víctima 1 | Ubuntu Server 22.04 — 192.168.20.20 |
| Víctima 2 | Windows 10 — 192.168.20.101 |
| Detección | Wazuh Agent 003, regla custom 100011 |

---

## Puertos descubiertos por el atacante

**Ubuntu Server (192.168.20.20):**
- `22/tcp` — SSH (OpenSSH 9.6p1)
- OS: Linux 4.19 - 5.15

**Windows 10 Victim (192.168.20.101):**
- `135/tcp` — MSRPC
- `139/tcp` — NetBIOS-SSN
- `445/tcp` — Microsoft-DS (SMB)
- `5357/tcp` — WSDAPI

---

## Resultado

- Regla custom `100011` desarrollada para detectar fingerprinting SSH de Nmap
- Alertas mapeadas a T1046 — Network Service Discovery
- Caso creado en TheHive con título `[100011] Nmap SSH scan detected`
- Hallazgo documentado: Suricata no detecta tráfico entre VMs internas (gap conocido)

---

## Archivos de este escenario

- [`attack.md`](attack.md) — comandos Nmap usados
- [`detection.md`](detection.md) — alertas y análisis
