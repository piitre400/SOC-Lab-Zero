# Escenario 01 — T1110.001: SSH Brute Force

## Descripción

**Técnica MITRE:** T1110.001 — Brute Force: Password Guessing  
**Táctica:** Credential Access  
**Plataforma:** Linux (Ubuntu Server 22.04)  
**Herramienta de ataque:** Hydra  
**Fecha de ejecución:** Abril 2026  

---

## ¿Qué es T1110.001?

El atacante intenta obtener acceso a una cuenta probando contraseñas sistemáticamente contra un servicio de autenticación — en este caso SSH. Es uno de los ataques más comunes en entornos expuestos a internet y el primero que cualquier analista SOC aprende a detectar.

En el mundo real, este ataque se usa contra servicios SSH, RDP, VPN, y paneles de administración web. Las herramientas más comunes son Hydra, Medusa, y Burp Suite (para aplicaciones web).

---

## Entorno

| Componente | Detalle |
|---|---|
| Atacante | Kali Linux 2026.1 — 192.168.30.101 |
| Víctima | Ubuntu Server 22.04 — 192.168.20.20 |
| Puerto objetivo | TCP/22 (SSH) |
| Detección | Wazuh Agent 003 + reglas sshd nativas |

---

## Resultado

- **1,000+** intentos de autenticación generados
- **Alertas disparadas:** reglas 5710, 5712, 5758, 2502
- **Nivel máximo:** 10 (User missed password more than one time)
- **MITRE mapeado:** T1110, T1110.001, T1021.004
- **Caso creado en TheHive:** automáticamente vía integración custom-thehive

---

## Archivos de este escenario

- [`attack.md`](attack.md) — comandos exactos del ataque con Hydra
- [`detection.md`](detection.md) — alertas de Wazuh y caso en TheHive
- [`screenshots/`](screenshots/) — capturas de pantalla de la ejecución
