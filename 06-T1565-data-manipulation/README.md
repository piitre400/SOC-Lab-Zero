# Escenario 06 — T1565: Data Manipulation

## Descripción

**Técnica MITRE:** T1565.001 — Stored Data Manipulation  
**Táctica:** Impact  
**Plataforma:** Linux (Ubuntu Server 22.04)  
**Herramienta:** Acceso directo post-compromise  
**Fecha de ejecución:** Abril 2026  

---

## ¿Qué es T1565?

El atacante modifica datos almacenados en el sistema para causar daño, interrumpir operaciones, o crear backdoors. En este escenario se simula un atacante que ya tiene acceso al sistema (post-compromise) y modifica archivos críticos del sistema operativo.

Es una técnica de **Impact** — el objetivo ya no es solo acceder, sino alterar el sistema de forma persistente y potencialmente destructiva.

---

## Archivos modificados en el escenario

| Archivo | Modificación simulada | Impacto real |
|---|---|---|
| `/etc/hosts` | Agregó comentario `# MODIFIED BY ATTACKER` | Podría redirigir resolución DNS |
| `/etc/passwd` | Agregó usuario `attacker:x:0:0:root:/root:/bin/bash` | Backdoor con UID 0 (root) |
| `/etc/environment` | Agregó `malicious_config=true` | Modificación de variables de entorno |

---

## Ataque ejecutado

```bash
# Modificar /etc/hosts (redirección DNS)
sudo bash -c 'echo "# MODIFIED BY ATTACKER" >> /etc/hosts'

# Crear backdoor en /etc/passwd con UID 0
sudo bash -c 'echo "attacker:x:0:0:root:/root:/bin/bash" >> /etc/passwd'

# Modificar variables de entorno del sistema
sudo bash -c 'echo "malicious_config=true" >> /etc/environment'
```

---

## Detección — Wazuh FIM (File Integrity Monitoring)

Wazuh tiene FIM habilitado por defecto en `/etc/`. El módulo `syscheck` detectó los tres cambios automáticamente tras el siguiente ciclo de escaneo.

### Alerta para /etc/passwd (regla 550)

```json
{
  "rule": {
    "level": 7,
    "description": "Integrity checksum changed.",
    "id": "550",
    "mitre": {
      "id": ["T1565.001"],
      "tactic": ["Impact"],
      "technique": ["Stored Data Manipulation"]
    }
  },
  "agent": {"id": "003", "name": "lab-server"},
  "syscheck": {
    "path": "/etc/passwd",
    "mode": "scheduled",
    "size_before": "1825",
    "size_after": "1897",
    "md5_before": "0dff9d372a1a573cc959e751e9b427bb",
    "md5_after": "4e1e730c7ba9c1d3292c20ab496b50c9",
    "sha256_before": "1b9dfe1d85525b9337cbd132f235599d6db4536370d5d82dbcd17c4e1f84486b",
    "sha256_after": "d6fc9fd0f09158f8da626573f051c8e970200a3806c8071d676a94c9e63eafa8",
    "mtime_before": "2026-04-10T04:49:01",
    "mtime_after": "2026-04-19T16:17:13",
    "changed_attributes": ["size", "mtime", "md5", "sha1", "sha256"],
    "event": "modified"
  }
}
```

---

## Por qué FIM detecta esto

El módulo `syscheck` de Wazuh calcula hashes MD5, SHA1 y SHA256 de archivos críticos en su escaneo inicial (baseline). En cada ciclo posterior compara los hashes actuales contra el baseline. Si hay diferencia, genera la alerta 550.

Lo que Wazuh registra por cada cambio:
- Hash antes y después (MD5 + SHA1 + SHA256)
- Tamaño antes y después
- Timestamp de modificación
- Permisos, owner, grupo

Esto hace prácticamente imposible modificar un archivo crítico sin que Wazuh lo detecte en el siguiente ciclo.

---

## Limpieza post-escenario

```bash
sudo sed -i '/MODIFIED BY ATTACKER/d' /etc/hosts
sudo sed -i '/attacker:x:0:0/d' /etc/passwd
sudo sed -i '/malicious_config=true/d' /etc/environment
```

---

## Métricas del escenario

| Métrica | Valor |
|---|---|
| Archivos modificados | 3 (/etc/hosts, /etc/passwd, /etc/environment) |
| Regla disparada | 550 (nativa Wazuh FIM) |
| Técnica detectada | T1565.001 — Stored Data Manipulation |
| Táctica | Impact |
| Requirió regla custom | No — FIM nativo lo detectó |
| Tiempo hasta detección | ~60s (siguiente ciclo syscheck) |
