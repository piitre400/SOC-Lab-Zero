# Escenario 04 — T1053: Scheduled Task / Job

## Descripción

**Técnica MITRE:** T1053 — Scheduled Task/Job  
**Sub-técnicas:** T1053.005 (Scheduled Task Windows) · T1053.003 (Cron Linux)  
**Tácticas:** Execution · Persistence · Privilege Escalation  
**Plataforma:** Linux + Windows  
**Fecha de ejecución:** Abril 2026  

---

## ¿Qué es T1053?

El atacante crea tareas programadas para ejecutar código malicioso automáticamente, sin intervención posterior. Es la técnica de persistencia más común — el malware sobrevive reinicios del sistema y se ejecuta con los permisos configurados (incluso SYSTEM en Windows).

---

## T1053.005 — Scheduled Task (Windows)

### Ataque ejecutado

```powershell
# Crear tarea maliciosa que simula una actualización de Windows
schtasks /create /tn "WindowsUpdate" /tr "powershell.exe -ExecutionPolicy Bypass -Command 'whoami > C:\Users\Public\output.txt'" /sc onlogon /ru SYSTEM /f

# Segunda variante
schtasks /create /tn "WindowsUpdate2" /tr "powershell.exe -ExecutionPolicy Bypass -Command 'whoami > C:\Users\Public\output2.txt'" /sc onlogon /ru SYSTEM /f
```

### Detección

Regla custom `100031` — detecta ejecución de `schtasks.exe` via Sysmon Event ID 1:

```json
{
  "rule": {
    "level": 12,
    "description": "Scheduled task created via schtasks.exe",
    "id": "100031",
    "mitre": {
      "id": ["T1053.005"],
      "tactic": ["Execution", "Persistence", "Privilege Escalation"],
      "technique": ["Scheduled Task"]
    },
    "mail": true
  },
  "agent": {"id": "004", "name": "Windows10-Victim"},
  "data": {
    "win": {
      "eventdata": {
        "image": "C:\\Windows\\System32\\schtasks.exe",
        "commandLine": "schtasks.exe /create /tn WindowsUpdate2 /tr \"powershell.exe -ExecutionPolicy Bypass...\" /sc onlogon /ru SYSTEM /f",
        "hashes": "MD5=2C400322E4F96C1FEDB0F890C7668C92"
      }
    }
  }
}
```

Sysmon también capturó la creación del archivo de tarea con `RuleName: T1053`:
```
TargetFilename: C:\Windows\System32\Tasks\WindowsUpdate
```

### Limpieza post-escenario

```powershell
schtasks /delete /tn "WindowsUpdate" /f
schtasks /delete /tn "WindowsUpdate2" /f
```

---

## T1053.003 — Cron Job (Linux)

### Ataque ejecutado

```bash
# Agregar cron job malicioso
(crontab -l 2>/dev/null; echo "* * * * * bash /tmp/recon.sh > /tmp/recon_output.txt 2>&1") | crontab -

# Verificar
crontab -l
```

### Detección

Regla custom `100032` — detecta modificación de crontab:

```json
{
  "rule": {
    "level": 10,
    "description": "Cron job created or modified — possible persistence",
    "id": "100032",
    "mitre": {
      "id": ["T1053.003"],
      "tactic": ["Execution", "Persistence", "Privilege Escalation"],
      "technique": ["Cron"]
    }
  },
  "agent": {"id": "003", "name": "lab-server"},
  "full_log": "Apr 19 16:04:23 lab-server crontab[3032]: (serv01) REPLACE (serv01)"
}
```

### Limpieza post-escenario

```bash
crontab -r
```

---

## Métricas del escenario

| Métrica | Windows | Linux |
|---|---|---|
| Regla disparada | 100031 (custom) | 100032 (custom) |
| Nivel | 12 (crítico) | 10 (alto) |
| mail:true | Sí | No |
| Archivo creado | `C:\...\Tasks\WindowsUpdate` | Entrada en crontab |
