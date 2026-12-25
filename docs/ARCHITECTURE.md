# Arquitectura de CharMiFi alfa

```text
Usuario sin privilegios
   charmifi CLI (argparse + validación)
       | JSON por stdin; eventos JSONL por stdout
       v
   sudo /opt/charmifi/bin/charmifi-helper
       | segunda validación, ruta root-owned, operación allowlisted
       |-- discovery de PHY/driver/roles
       |-- hostapd [servicio del sistema]
       |-- dnsmasq [servicio del sistema]
       |-- iproute2 + iptables [estado/reversión]
       |-- tcpdump [PCAP stdout => captura + live decoder]
       `-- mitmdump [proceso sin privilegios; CA local]
```

El código de aplicación usa únicamente la biblioteca estándar de Python. Los eventos del supervisor se generan a partir de condiciones, códigos de error y reglas deterministas. CLI, diagnóstico, validadores y adapters están separados de los procesos externos. La futura GUI debería usar el mismo contrato de eventos, sin ejecutar privilegios elevados.

**Módulos principales:** `cli.py`, `helper.py`, `validation.py`, `system.py`, `discovery.py`, `dependencies.py`, `runtime.py`, `firewall.py`, `capture.py`, `clients.py`, `diagnostics.py`, `addons/flows_json.py`.

**Estado de sesión:** `/run/charmifi/active.json` pertenece a root, su finalidad es restaurar los cambios. Si el controlador termina abruptamente, `charmifi teardown` intenta revertir los hooks conocidos de iptables, IP del AP e ip_forward. No elimina reglas ajenas.

**Aislamiento:** las rutas de código instalado son root-owned, el helper rechaza fuentes modificables por usuarios, las entradas viajan por JSON sobre stdin, los comandos externos usan argumentos estructurados, y el proceso de mitmdump baja a UID/GID del usuario invocante.

**Eventos:** información normal / debug / traffic / MITM / diagnosis como JSON de línea. La UI decide qué dibujar. El archivo `events.jsonl` se escribe independientemente del renderer. La lectura en vivo de PCAP se realiza con un segundo proceso tcpdump que interpreta el flujo generado por el primero.

## No implementado todavía

- API GUI estable y servicio persistente con socket Unix/polkit.
- Instalación/remediación automática de drivers DKMS.
- Compatibilidad de Wi-Fi concurrente AP/STA en una misma radio.
- IPv6, nftables nativo y firewall cross-platform totalmente abstracto.
- Análisis integral de vulnerabilidades ni pruebas activas sobre los clientes.
- Política configurable de retención/rotación de PCAP.
- Certificados cliente/servidor personalizados y perfil avanzado de MITM.
- Recuperación tras caída de kernel, reboot o pérdida de USB.
- Validación completa de origen con evidencias de transparencia/SLSA para todos los paquetes.

Estos puntos requieren nuevas versiones, diseño y pruebas; no debe interpretarse esta alfa como implementación del plan maestro completo.
