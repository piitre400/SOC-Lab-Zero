# Escenario 03 — T1059: Command and Scripting Interpreter

## Descripción

**Técnica MITRE:** T1059 — Command and Scripting Interpreter  
**Sub-técnicas:** T1059.004 (Unix Shell) · T1059.001 (PowerShell)  
**Tácticas:** Execution  
**Plataforma:** Linux + Windows  
**Fecha de ejecución:** Abril 2026  

---

## ¿Qué es T1059?

El atacante usa intérpretes de comandos nativos del sistema operativo para ejecutar código malicioso. Bash, PowerShell, cmd.exe y Python son los más comunes. Es una de las técnicas más prevalentes porque los intérpretes ya están instalados en todos los sistemas y su uso es difícil de bloquear sin romper la operación normal.

---

## T1059.004 — Unix Shell (Linux)

### Ataque ejecutado

```bash
# Desde sesión SSH (Kali → Ubuntu)
cat > /tmp/recon.sh << 'EOF'
#!/bin/bash
whoami
id
hostname
uname -a
cat /etc/passwd
ps aux
ss -an
find / -perm -4000 2>/dev/null
EOF
chmod +x /tmp/recon.sh
bash /tmp/recon.sh

# Comandos de reconocimiento con sudo
sudo whoami
sudo cat /etc/passwd
sudo find / -perm -4000 2>/dev/null
sudo id
```

### Detección

Regla custom `100022` disparada — detecta comandos de reconocimiento ejecutados con `sudo`:

```json
{
  "rule": {
    "level": 10,
    "description": "Suspicious reconnaissance command executed via sudo",
    "id": "100022",
    "mitre": {"id": ["T1059.004"], "tactic": ["Execution"], "technique": ["Unix Shell"]}
  },
  "agent": {"id": "003", "name": "lab-server"},
  "data": {
    "srcuser": "serv01",
    "command": "/usr/bin/cat /etc/passwd"
  }
}
```

---

## T1059.001 — PowerShell (Windows)

### Ataque ejecutado

```powershell
# Desde Win10 Victim (PowerShell Admin)
powershell -ExecutionPolicy Bypass -Command "whoami; ipconfig; Get-Process; Get-LocalUser"
Start-Process cmd.exe -ArgumentList '/c whoami'
Start-Process powershell.exe -ArgumentList '-c ipconfig'
```

### Detección

Sysmon Event ID 1 capturado automáticamente — regla Wazuh `92027`:

```json
{
  "rule": {
    "level": 4,
    "description": "Powershell process spawned powershell instance",
    "id": "92027",
    "mitre": {"id": ["T1059.001"], "tactic": ["Execution"], "technique": ["PowerShell"]}
  },
  "agent": {"id": "004", "name": "Windows10-Victim"},
  "data": {
    "win": {
      "eventdata": {
        "commandLine": "powershell -ExecutionPolicy Bypass -Command \"whoami; ipconfig; Get-Process; Get-LocalUser\"",
        "hashes": "MD5=2E5A8590CF6848968FC23DE3FA1E25F1,SHA256=9785001B..."
      }
    }
  }
}
```

---

## Métricas del escenario

| Métrica | Linux | Windows |
|---|---|---|
| Regla disparada | 100022 (custom) | 92027 (nativa Sysmon) |
| Técnica detectada | T1059.004 | T1059.001 |
| Nivel de alerta | 10 | 4 |
| Hash del proceso | N/A | MD5 + SHA256 capturado |
