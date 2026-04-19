# Escenario 05 — T1070: Indicator Removal

## Descripción

**Técnica MITRE:** T1070 — Indicator Removal  
**Sub-técnicas:** T1070.002 (Clear Linux Logs) · T1070.001 (Clear Windows Event Logs)  
**Táctica:** Defense Evasion  
**Plataforma:** Linux + Windows  
**Fecha de ejecución:** Abril 2026  

---

## ¿Qué es T1070?

El atacante borra evidencia de su actividad para dificultar la detección y el análisis forense. Ocurre post-compromise — el atacante ya tiene acceso y ahora intenta cubrir sus huellas. La ironía de este escenario es que el intento de borrar evidencia genera más evidencia en el SIEM.

---

## T1070.002 — Clear Linux Logs

### Ataque ejecutado

```bash
# Borrar historial de comandos
cat /dev/null > ~/.bash_history
history -c

# Truncar logs del sistema
sudo truncate -s 0 /var/log/auth.log
sudo truncate -s 0 /var/log/syslog
```

### Detección

Regla custom `100040` — detecta truncado de archivos de log con sudo:

```json
{
  "rule": {
    "level": 12,
    "description": "Log file tampering detected — possible indicator removal",
    "id": "100040",
    "mitre": {
      "id": ["T1070.002"],
      "tactic": ["Defense Evasion"],
      "technique": ["Clear Linux or Mac System Logs"]
    },
    "mail": true
  },
  "agent": {"id": "003", "name": "lab-server"},
  "data": {
    "srcuser": "serv01",
    "command": "/usr/bin/truncate -s 0 /var/log/auth.log"
  }
}
```

---

## T1070.001 — Clear Windows Event Logs

### Ataque ejecutado

```powershell
# Borrar los tres logs principales de Windows
wevtutil cl System
wevtutil cl Security
wevtutil cl Application
```

### Detección

Wazuh tiene reglas nativas para esto — no se necesitaron reglas custom:

**Regla 63104 — A Windows log file was cleared:**
```json
{
  "rule": {
    "level": 5,
    "description": "A Windows log file was cleared",
    "id": "63104",
    "mitre": {
      "id": ["T1070"],
      "tactic": ["Defense Evasion"],
      "technique": ["Indicator Removal"]
    }
  },
  "agent": {"id": "004", "name": "Windows10-Victim"},
  "data": {
    "win": {
      "system": {"eventID": "104"},
      "logFileCleared": {
        "subjectUserName": "12121212",
        "channel": "System"
      }
    }
  }
}
```

**Regla 63103 — The audit log was cleared (Event ID 1102):**
```json
{
  "rule": {
    "level": 5,
    "description": "The audit log was cleared",
    "id": "63103",
    "mitre": {"id": ["T1070"], "technique": ["Indicator Removal"]}
  },
  "data": {
    "win": {
      "system": {"eventID": "1102"},
      "logFileCleared": {
        "subjectUserName": "12121212",
        "channel": "Security"
      }
    }
  }
}
```

---

## Observación clave

El intento de borrar logs en Linux (`truncate /var/log/auth.log`) es detectado porque Wazuh captura el comando `sudo truncate` a través del decoder de sudo — el log de auditd registra el syscall antes de que el archivo sea truncado. El atacante borra el log pero no puede borrar la evidencia de que intentó borrarlo.

---

## Métricas del escenario

| Métrica | Linux | Windows |
|---|---|---|
| Regla disparada | 100040 (custom) | 63103, 63104 (nativa) |
| Nivel | 12 (crítico) | 5 (medio) |
| Event IDs clave | N/A | 104, 1102 |
| Detección nativa | No (requirió custom) | Sí (Wazuh nativo) |
