# Stack de herramientas — SOC Lab Zero

## Wazuh 4.14.4

**Rol:** SIEM central — recolección, correlación y detección  
**IP:** 192.168.10.10  
**Credenciales API:** usuario `wazuh`, puerto 55000 (JWT)  

### Agentes activos

| ID | Nombre | IP | OS | Herramientas |
|---|---|---|---|---|
| 003 | lab-server | 192.168.20.20 | Ubuntu 22.04 | auditd (29 reglas ATT&CK) |
| 004 | Windows10-Victim | 192.168.20.101 | Windows 10 | Sysmon v15 (SwiftOnSecurity config) |

### Configuración clave

- Integración con TheHive: `/var/ossec/integrations/custom-thehive`
- Reglas custom: `/var/ossec/etc/rules/local_rules.xml`
- Syslog pfSense: `/etc/rsyslog.d/pfsense-wazuh.conf`

---

## TheHive 5.6.2

**Rol:** Gestión de casos e incidentes  
**IP:** 192.168.10.20:9000  
**Licencia:** Trial Platinum  
**Org:** SOC-Lab  

### Usuarios

| Usuario | Tipo | Rol |
|---|---|---|
| wazuh@soc-lab.local | Service | Crea alertas via API |
| analyst@soc-lab.local | Analyst | Acceso UI, gestión de casos |

### Backend

- Cassandra 4.1.11 (base de datos)
- Elasticsearch 7.17.29 (índice)

---

## Suricata (pfSense)

**Rol:** IDS de red  
**Interfaz:** em0 (WAN)  
**Modo:** IDS (detección, no bloqueo)  

### Rulsets activos

- ETOpen Emerging Threats
- Feodo Tracker
- ABUSE.ch SSL Blacklist
- Categorías: emerging-scan, emerging-exploit, emerging-malware

### Limitación conocida

Suricata monitorea solo la interfaz WAN (em0). El tráfico entre redes internas (VMnet2 ↔ VMnet3) no pasa por WAN, por lo que Suricata no lo detecta. Esta es una limitación de arquitectura documentada — en un entorno real se instalaría Suricata en cada interfaz interna o se usaría un tap de red.

---

## Script custom-thehive

```python
#!/var/ossec/framework/python/bin/python3
import sys
import json
import requests

alert_file = open(sys.argv[1])
api_key = sys.argv[2]
hook_url = sys.argv[3]

alert = json.load(alert_file)
alert_file.close()

payload = {
    "title": "[" + alert["rule"]["id"] + "] " + alert["rule"]["description"],
    "description": json.dumps(alert, indent=2),
    "type": "external",
    "source": "wazuh",
    "sourceRef": str(alert["id"]),
    "severity": 2,
    "tags": ["wazuh",
             "rule-" + str(alert["rule"]["id"]),
             alert["rule"].get("mitre", {}).get("id", [""])[0]
             if isinstance(alert["rule"].get("mitre", {}).get("id"), list) else ""]
}

headers = {
    "Authorization": "Bearer " + api_key,
    "Content-Type": "application/json"
}

response = requests.post(hook_url + "/api/alert",
                         json=payload,
                         headers=headers,
                         verify=False)
print(response.status_code, response.text)
```

**Por qué fue necesario desarrollarlo:** TheHive 5.x cambió su API respecto a versiones anteriores. El script nativo de Wazuh no existe para esta versión — fue necesario escribirlo desde cero, incluyendo el manejo de autenticación Bearer, el formato correcto del payload, y el mapeo de tags MITRE.
