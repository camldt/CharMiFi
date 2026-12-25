# Plan de prueba Kali VM

## Fase 0 — Antes de cambiar la red

1. Confirmar que el dongle USB está realmente asignado a la VM. No confiar sólo en la presencia de `wlan0`.
2. Ejecutar `python3 -m unittest discover -s tests -v` desde el proyecto.
3. Ejecutar `charmifi doctor` y registrar kernel, driver, tipo de adaptador, PHY y flags de AP.
4. Ejecutar `charmifi run --flavor kali-vm --ap-iface wlan0 --wan-iface eth0 --dry-run` y verificar que no cambia ninguna IP/ruta.
5. Verificar que el adaptador **AP** anuncia `AP` en `iw phy <phy> info`; `rtl8xxxu` con sólo managed/monitor implica bloqueo esperado.
6. Confirmar Internet desde Kali y guardar salida de `ip route`, `ip addr` y `sudo iptables-save` antes de la prueba.

## Fase 1 — Hotspot

1. Iniciar `charmifi run --flavor kali-vm --ap-iface wlan0 --wan-iface eth0 --capture --watch --verbose --output "$HOME/charmifi-evidencia/test01" --format both`.
2. Verificar `AP-ENABLED` y que `iw dev wlan0 info` retorna `type AP`.
3. Asociar un cliente de pruebas al SSID. Confirmar lease con `charmifi clients list`.
4. Probar DNS, conexión HTTP y salida a Internet desde el cliente.
5. Verificar `capture.pcap`, `events.jsonl` y `session.json` al finalizar (no se garantiza integridad de sesión hasta teardown).
6. Ejecutar `charmifi teardown` si la sesión queda abierta; comparar reglas con baseline.

## Fase 2 — Diagnósticos

- Inducir desconexión Wi-Fi USB en un entorno desechable y comprobar código y logs de fallo; evitar en sistemas remotos sin consola.
- Provocar puerto 53 ocupado y verificar que `dnsmasq` falla con mensaje, rollback y sin `pkill` de procesos ajenos.
- Ejecutar sin modo AP y verificar bloqueo limpio antes del start.
- Iniciar con subred que se solapa a WAN, validar rechazo.
- Iniciar con `--silent` sin `--output`, comprobar rechazo.
- Ejecutar con `--silent --output ... --format pcap`; debe generar PCAP y `events.jsonl` sin salida de tráfico a consola.
- Comprobar que una regla temporal `firewall add` puede listarse y removerse.
- Iniciar `--emudhra` sólo con cliente de laboratorio que confíe explícitamente en CA mitmproxy; comprobar `flows.mitm` y `flows.jsonl`.

## Fase 3 — Seguridad

- Sustituir en una VM desechable un `hostapd` de prueba por un archivo sin propiedad de root; `dependencies verify` debe marcarlo como no confiable.
- Introducir nombres de interfaz con metacaracteres, cadenas ANSI, valores CIDR inválidos, puertos fuera de rango y rutas symlink; deben rechazarse.
- Intentar ejecución privilegiada desde el source checkout, debe rechazarse.
- Intentar usar `--password` con nueva línea o secuencias de control, debe rechazarse.
- Revisar manualmente que no se guardan passwords en `events.jsonl`.
- Repetir el ciclo levantar/detener al menos 10 veces y comparar `iptables-save` con el baseline.

**Ninguna de estas pruebas de hardware o penetración se ha ejecutado aún en Kali ni Raspberry Pi.**
