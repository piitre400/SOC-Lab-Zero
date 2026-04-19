# T1110.001 — Evidencia de detección

## Alertas generadas en Wazuh

### Regla 5710 — Attempt to login using non-existent user
```json
{
  "timestamp": "2026-04-19T02:04:36",
  "rule": {
    "level": 5,
    "description": "sshd: Attempt to login using a non-existent user",
    "id": "5710",
    "mitre": {
      "id": ["T1110.001", "T1021.004"],
      "tactic": ["Credential Access", "Lateral Movement"],
      "technique": ["Password Guessing", "SSH"]
    }
  },
  "agent": {"id": "003", "name": "lab-server", "ip": "192.168.20.20"},
  "data": {
    "srcip": "192.168.30.101",
    "srcport": "55100",
    "srcuser": "wronguser"
  }
}
```

### Regla 2502 — User missed password more than one time (nivel 10)
```json
{
  "timestamp": "2026-04-19T02:08:56",
  "rule": {
    "level": 10,
    "description": "syslog: User missed the password more than one time",
    "id": "2502",
    "mitre": {
      "id": ["T1110"],
      "tactic": ["Credential Access"],
      "technique": ["Brute Force"]
    }
  },
  "agent": {"id": "003", "name": "lab-server", "ip": "192.168.20.20"},
  "full_log": "Apr 19 02:08:55 lab-server sshd[2850]: PAM 5 more authentication failures; rhost=192.168.30.101"
}
```

### Regla 5758 — Maximum authentication attempts exceeded (nivel 8)
```json
{
  "rule": {
    "level": 8,
    "description": "Maximum authentication attempts exceeded.",
    "id": "5758",
    "mitre": {"id": ["T1110"], "technique": ["Brute Force"]}
  },
  "data": {
    "srcip": "192.168.30.101",
    "dstuser": "serv01"
  }
}
```

---

## Caso en TheHive

El script `custom-thehive` creó automáticamente alertas en TheHive al alcanzar nivel 7+.

**Alerta creada:**
- Título: `[5758] Maximum authentication attempts exceeded.`
- Fuente: `wazuh`
- Severidad: `MEDIUM`
- Tags: `wazuh`, `T1110`
- Estado: `New`

---

## Comando de verificación

```bash
# Buscar alertas del brute force en Wazuh
sudo grep '"id":"5758"\|"id":"5710"\|"id":"2502"' \
  /var/ossec/logs/alerts/alerts.json | \
  grep '"id":"003"' | wc -l
```

**Output:** `1000+` alertas generadas durante el ataque.

---

## Indicadores de compromiso (IoCs)

| Tipo | Valor | Contexto |
|---|---|---|
| IP origen | 192.168.30.101 | Kali Linux — atacante |
| Puerto destino | 22/TCP | SSH |
| Usuario objetivo | serv01, wronguser | Usuarios probados |
| Patrón | 4 conexiones simultáneas | Hydra `-t 4` |
| Volumen | 1000+ intentos en < 5 min | Brute force claro |

---

## Línea de tiempo

| Hora (UTC) | Evento |
|---|---|
| 02:04:34 | Primer intento de login inválido detectado |
| 02:08:55 | Regla 2502 nivel 10 disparada (5+ fallos acumulados) |
| 02:08:56 | Alerta enviada automáticamente a TheHive |
| 02:32:27 | Hydra con rockyou.txt en curso — 847+ intentos |
