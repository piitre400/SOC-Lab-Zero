# Reglas custom de Wazuh — SOC Lab Zero

Todas las reglas custom desarrolladas para este lab. Se ubican en `/var/ossec/etc/rules/local_rules.xml` en el Wazuh Manager.

---

## Por qué reglas custom

Wazuh tiene miles de reglas por defecto, pero muchas técnicas MITRE ATT&CK no tienen detección nativa — especialmente las que dependen de comportamiento contextual (ejecutar `whoami` con sudo, usar `schtasks.exe` para persistencia, borrar logs con `truncate`). Estas reglas llenan esos gaps.

---

## Reglas implementadas

### T1046 — Network Service Discovery

```xml
<rule id="100011" level="10">
  <decoded_as>sshd</decoded_as>
  <match>banner exchange|could not read protocol|Unable to negotiate</match>
  <description>Nmap SSH scan detected from $(srcip)</description>
  <mitre>
    <id>T1046</id>
  </mitre>
  <group>scan,recon,nmap,</group>
</rule>
```

**Por qué dispara:** Nmap con `-sV` intenta negociar SSH con múltiples cipher suites para identificar la versión del servicio. Eso genera mensajes `banner exchange` y `Unable to negotiate` en sshd que esta regla captura.

---

### T1059.004 — Unix Shell

```xml
<rule id="100022" level="10">
  <if_sid>5402,5403</if_sid>
  <field name="command">cat|find|whoami|uname|ps|netstat|ss</field>
  <description>Suspicious reconnaissance command executed via sudo by $(data.srcuser)</description>
  <mitre>
    <id>T1059.004</id>
  </mitre>
  <group>recon,script,execution,</group>
</rule>
```

**Por qué dispara:** Detecta comandos de reconocimiento ejecutados con `sudo` — patrón clásico de un atacante que ya tiene acceso al sistema y está enumerando información.

---

### T1053.005 — Scheduled Task (Windows)

```xml
<rule id="100030" level="12">
  <if_sid>92200,92201,92202,92203,92204,92205</if_sid>
  <field name="win.eventdata.ruleName">T1053</field>
  <description>Scheduled task created: $(win.eventdata.targetFilename)</description>
  <mitre>
    <id>T1053.005</id>
  </mitre>
  <group>sysmon,scheduled_task,persistence,</group>
</rule>

<rule id="100031" level="12">
  <if_sid>61603,61604,61605,61606,61607,61608,61609,61610</if_sid>
  <field name="win.eventdata.image">schtasks.exe</field>
  <description>Scheduled task created via schtasks.exe: $(win.eventdata.commandLine)</description>
  <mitre>
    <id>T1053.005</id>
  </mitre>
  <group>sysmon,scheduled_task,persistence,</group>
</rule>
```

**Por qué dispara:** Sysmon captura la creación de archivos en `C:\Windows\System32\Tasks\` (Event ID 11) y la ejecución de `schtasks.exe` (Event ID 1). La regla 100030 usa el `RuleName: T1053` que SwiftOnSecurity config ya tiene configurado en Sysmon.

---

### T1053.003 — Cron Job (Linux)

```xml
<rule id="100032" level="10">
  <if_sid>2832</if_sid>
  <description>Cron job created or modified — possible persistence</description>
  <mitre>
    <id>T1053.003</id>
  </mitre>
  <group>cron,persistence,execution,</group>
</rule>
```

**Por qué dispara:** La regla 2832 de Wazuh detecta cambios en crontab. Esta regla hija agrega el mapeo MITRE T1053.003 que la regla padre no tiene.

---

### T1070.002 — Clear Linux Logs

```xml
<rule id="100040" level="12">
  <if_sid>5402,5403</if_sid>
  <field name="command">truncate|shred.*log|rm.*log|cat.*dev.null.*log|echo.*>.*log</field>
  <description>Log file tampering detected — possible indicator removal by $(data.srcuser)</description>
  <mitre>
    <id>T1070.002</id>
  </mitre>
  <group>log_tampering,defense_evasion,indicator_removal,</group>
</rule>
```

**Por qué dispara:** Detecta comandos con `sudo` que apuntan a truncar o borrar archivos de log — comportamiento clásico de un atacante cubriendo sus huellas.

---

### T1070.003 — Clear Command History

```xml
<rule id="100041" level="12">
  <if_sid>5402,5403</if_sid>
  <field name="command">bash_history|history.*-c|HISTFILE</field>
  <description>Command history cleared — possible indicator removal by $(data.srcuser)</description>
  <mitre>
    <id>T1070.003</id>
  </mitre>
  <group>log_tampering,defense_evasion,indicator_removal,</group>
</rule>
```

---

## Resumen de cobertura

| Regla ID | Técnica MITRE | Nivel | Plataforma |
|---|---|---|---|
| 100011 | T1046 | 10 | Linux |
| 100022 | T1059.004 | 10 | Linux |
| 100030 | T1053.005 | 12 | Windows |
| 100031 | T1053.005 | 12 | Windows |
| 100032 | T1053.003 | 10 | Linux |
| 100040 | T1070.002 | 12 | Linux |
| 100041 | T1070.003 | 12 | Linux |
