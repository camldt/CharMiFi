# CharMiFi 0.1.0-alpha.1

**Orquestador Wi-Fi de laboratorio, determinista y 100 % Python en su código propio.** Reutiliza `hostapd`, `dnsmasq`, `iptables`, `tcpdump` y `mitmdump` sin reimplementarlos. Incluye CLI; la GUI no está incluida en esta versión.

> **ALFA DE PRUEBA. NO AUDITADA NI APTA PARA PRODUCCIÓN.** No se ha probado en hardware real ni con privilegios de root. Haz la primera ejecución en una VM de prueba con acceso local a su consola; el cambio de drivers, DHCP y firewall puede desconectar clientes o modificar la conectividad de la VM.

---

## Inicio rápido (Kali Linux en VM)

```bash
# 1. Clona o descomprime el proyecto y entra al directorio
cd CharMiFi-0.1.0-alpha.1

# 2. Comprueba que todo funciona sin tocar la red
python3 -m unittest discover -s tests -v
python3 -m charmifi doctor

# 3. Instala (copia a /opt/charmifi y crea /usr/local/bin/charmifi)
sudo python3 install.py

# 4. Revisa interfaces y dependencias
charmifi wifi
charmifi dependencies verify

# 5. Prueba en seco: no modifica la red
charmifi run --flavor kali-vm --ap-iface wlan0 --wan-iface eth0 --dry-run

# 6. Levanta el hotspot de laboratorio
charmifi run --flavor kali-vm --ap-iface wlan0 --wan-iface eth0 --watch
```

Credenciales de prueba por defecto: SSID `CHARMIFI-LAB`, red `192.168.50.0/24`, contraseña `CHARMIFI-TEST-ONLY!`. Son solo para **laboratorio aislado**; cámbialas cuando compartas el entorno.

---

## Plataforma y compatibilidad

### Plataforma donde se creó y verificó

| Aspecto | Detalle |
| --- | --- |
| Entorno de creación y pruebas unitarias | **Windows 11** con **Python 3.12.10** |
| Estado de verificación local | 25 pruebas unitarias aprobadas (`unittest discover`) |
| Plataforma de ejecución objetivo | **Kali Linux** (preferentemente VM con adaptador Wi-Fi USB pasado al hipervisor) o **Raspberry Pi OS** reciente (experimental) |
| Windows | **No es una plataforma soportada para ejecutar CharMiFi.** Solo se usó para editar y correr las pruebas unitarias |

CharMiFi depende de rutas y herramientas de Linux (`/opt`, `/proc`, `/run`, `hostapd`, `dnsmasq`, `iptables`, `iw`, `tcpdump`). Para replicar el entorno de uso necesitas una de las plataformas objetivo indicadas arriba, Python 3.10 o superior, usuario local con `sudo` y una conexión WAN operativa (`ip route show default`).

### Antenas / adaptadores Wi-Fi

La compatibilidad depende del **chipset y del driver en Linux**, no de la marca comercial del adaptador. Antes de comprar o usar uno, verifica que su PHY anuncie el modo `AP`:

```bash
iw dev wlan0 info                 # anota el wiphy (por ejemplo, phy0)
iw phy phy0 info | grep -A8 "Supported interface modes"
```

Debe aparecer `* AP` en la lista de modos soportados.

| Adaptador / chipset | Estado | Notas |
| --- | --- | --- |
| Cualquier adaptador Wi-Fi USB cuyo driver anuncie `AP` en `iw phy <phy> info` | **Compatible** | Requisito obligatorio; CharMiFi verifica esto antes de iniciar |
| Atheros AR9271 (`ath9k_htc`) | **Compatible en principio** | Chipset USB habitual con soporte AP en Linux; no probado en hardware en esta alfa |
| MediaTek MT7612U / familia MT76xx (`mt76`) | **Compatible en principio** | Requiere driver con soporte AP; no probado en hardware en esta alfa |
| Realtek RTL8812AU con driver que soporte AP | **Compatible en principio** | Debe instalarse un driver con modo AP; no probado en hardware en esta alfa |
| **Realtek RTL8188EUS con driver `rtl8xxxu`** que solo anuncia `managed` y `monitor` | **NO compatible** | `hostapd` no podrá levantar el AP; CharMiFi detecta la incompatibilidad y se detiene |

> Esta versión **no instala ni reemplaza drivers DKMS automáticamente**. Si tu adaptador no anuncia `AP`, necesitas otro adaptador o un driver compatible instalado manualmente.

### Modo de radio y red

- Un solo AP y una sola WAN; IPv4 únicamente.
- Hotspot 2,4 GHz en canales 1-11, WPA2-PSK.
- La interfaz WAN nunca se cambia a modo AP ni se detiene globalmente NetworkManager/wpa_supplicant.
- Con `--topology auto` debe existir un único candidato AP inequívoco.

---

## 1. Requisitos

- Kali Linux actual (recomendado: VM con adaptador Wi-Fi USB asignado directamente por el hipervisor) o Raspberry Pi OS reciente (soporte experimental).
- Python 3.10 o superior. El código propio usa solo la biblioteca estándar.
- Usuario local con permiso para usar `sudo`.
- Adaptador Wi-Fi con soporte `AP` en su driver (ver sección anterior).
- Conexión WAN que funcione antes de iniciar (`ip route show default`).
- Para interceptación TLS, un cliente de prueba que confíe explícitamente en una CA local de mitmproxy; no se incorporan claves de CA comprometidas.

---

## 2. Verificar e instalar

Extrae el ZIP o clona el repositorio. Revisa el código, especialmente `install.py`, `charmifi/helper.py`, `charmifi/runtime.py` y `charmifi/dependencies.py`, antes de autorizar la instalación privilegiada.

```bash
cd CharMiFi-0.1.0-alpha.1
python3 -m unittest discover -s tests -v
python3 -m charmifi doctor
python3 -m charmifi wifi
```

Instalación local **sin pip ni dependencias Python externas**:

```bash
sudo python3 install.py
charmifi doctor
charmifi dependencies verify
```

La instalación copia el código a `/opt/charmifi/app` y genera ejecutables propiedad de root en `/opt/charmifi/bin`; además crea `/usr/local/bin/charmifi`. La CLI no se ejecuta como root: para operaciones sensibles invoca `/opt/charmifi/bin/charmifi-helper` mediante `sudo` (solicitará autenticación si corresponde). El helper **se niega a ejecutar desde el directorio de desarrollo**.

Instalación explícita de herramientas del sistema faltantes mediante APT, después de revisar el inventario:

```bash
charmifi dependencies install --yes
# Si también se desea mitmdump desde paquetes del sistema:
charmifi dependencies install --yes --with-mitm
```

**Política de instalaciones:** APT solo usa repositorios oficiales de una allowlist conservadora de Debian/Kali/Raspberry Pi; para el servidor DHCP utiliza el paquete `dnsmasq-base` (sin habilitar un servicio global), verifica las firmas según `apt-secure`, rechaza configuraciones APT explícitamente inseguras y usa nombres de paquetes preaprobados. Es una comprobación adicional, **no una certificación de ausencia de compromiso del repositorio**. Si usas mirrors oficiales diferentes, el instalador bloqueará la operación: instala manualmente tras revisar su procedencia.

Si `mitmdump` solo existe en un directorio de usuario (por ejemplo, shims de `pyenv`), el helper no lo ejecutará privilegiadamente. Se necesita una instalación en una ubicación confiable, propiedad de root, preferentemente un paquete verificado por APT.

---

## 3. Primera ejecución en Kali VM

Identifica interfaces y capacidades:

```bash
charmifi doctor
charmifi wifi
ip route show default
iw list
```

Prueba **sin modificar la red**:

```bash
charmifi run --flavor kali-vm --ap-iface wlan0 --wan-iface eth0 --dry-run
```

Levanta el hotspot, DHCP y NAT, dejando la consola abierta:

```bash
charmifi run --flavor kali-vm --ap-iface wlan0 --wan-iface eth0 --watch
```

**Perfil de prueba sin argumentos de hotspot:** SSID `CHARMIFI-LAB`, red `192.168.50.0/24`, contraseña conocida `CHARMIFI-TEST-ONLY!`. Esta credencial es solo para **laboratorio aislado**. Cámbiala cuando compartas el entorno. Los tres parámetros personalizados son obligatorios juntos.

Personalización:

```bash
charmifi run --flavor kali-vm \
  --ap-iface wlan0 --wan-iface eth0 \
  --network 192.168.77.0/24 \
  --ssid Mi-Laboratorio \
  --password 'ClaveDePruebaSegura123' \
  --capture --verbose \
  --output "$HOME/charmifi-evidencia/prueba01" --format both
```

Advertencia: `--password` como argumento puede aparecer en el historial de shell y la lista de procesos. Para un entorno compartido, evita comandos guardados en historial y utiliza una configuración segura; una entrada interactiva de secretos es funcionalidad pendiente.

---

## 4. Raspberry Pi 4 (experimental, sin pruebas de hardware)

WAN por Ethernet y AP con Wi-Fi interno:

```bash
charmifi run --flavor raspberry-pi --topology rpi-ethernet-wifi \
  --wan-iface eth0 --ap-iface wlan0 --watch
```

WAN por Wi-Fi interno y AP mediante dongle USB:

```bash
charmifi run --flavor raspberry-pi --topology rpi-wifi-usb \
  --wan-iface wlan0 --ap-iface wlan1 --watch
```

---

## 5. PCAP, JSON, consola y silenciamiento

```bash
charmifi run --capture --output "$HOME/charmifi-evidencia/s01" --format pcap
charmifi run --capture --output "$HOME/charmifi-evidencia/s02" --format json
charmifi run --capture --output "$HOME/charmifi-evidencia/s03" --format both
charmifi run --capture --output "$HOME/charmifi-evidencia/s04" --format both --silent
```

- `--capture`: resumen de paquetes en consola mediante el decoder `tcpdump`; no depende de `--verbose`.
- `--verbose`: añade información de diagnóstico de los servicios.
- `--output`: es **un directorio nuevo**, propiedad del usuario. No silencia la consola.
- `--format pcap`: exporta `capture.pcap` y `events.jsonl` auxiliar para preservar diagnósticos.
- `--format json`: exporta `events.jsonl`, `session.json`, `clients.json` y `findings.json`, con resumen de paquetes observados, no bytes íntegros.
- `--format both`: ambos formatos; los JSON complementarios incluyen un snapshot de clientes y diagnósticos basados en reglas.
- `--silent`: suprime la actividad normal de consola, pero **exige `--output`**. Los errores fatales pueden mostrarse en stderr.
- `--silent` y `--verbose` son incompatibles.
- Si se activa mitmdump con salida, se exporta el archivo adicional `flows.mitm`; cuando el formato incluye JSON, también `flows.jsonl` con **metadatos de solicitudes y respuestas**, sin headers ni cuerpos. El formato nativo `.mitm` conserva más detalle.
- `--src`, `--dst`, `--port` configuran filtros de captura seguros construidos por la aplicación. `--src` debe pertenecer a la red del AP.

No se confunden formatos: PCAP **no** puede almacenar hallazgos y diagnósticos estructurados. JSON **no** sustituye una captura de paquetes sin pérdida.

---

## 6. MITM / modo laboratorio

```bash
charmifi run --flavor kali-vm --ap-iface wlan0 --wan-iface eth0 \
  --emudhra --capture \
  --output "$HOME/charmifi-evidencia/mitm01" --format both
```

**IMPORTANTE:** `--emudhra` es solo un alias de compatibilidad de CharMiFi para habilitar **mitmdump en modo transparente con una CA local de laboratorio**. **No** pasa el argumento nativo `--emudhra` ni utiliza claves privadas de CA comprometidas. Algunas versiones actuales de mitmproxy exponen esa opción con un significado diferente; **el comportamiento intencionado aquí es seguro y limitado**. La versión previamente observada en Kali puede no aceptar el argumento nativo, y no es necesario para esta integración.

El redirect `iptables` se limita a TCP/80 y TCP/443 originados desde la red de clientes del hotspot; `mitmdump` escucha únicamente en la IP del AP, puerto 8080. HTTPS solo se puede descifrar si el cliente confía voluntariamente en la CA local y no existen protecciones incompatibles como certificate pinning. Errores TLS no demuestran automáticamente vulnerabilidades. Esta versión no modifica la configuración del cliente ni instala certificados automáticamente.

La herramienta no intercepta directamente MQTT sin cifrar mediante mitmdump: el tráfico MQTT/1883 o 8883 puede observarse en PCAP y con el resumen tcpdump; el contenido de MQTT/TLS no se descifra automáticamente.

---

## 7. Control y diagnóstico

En otra terminal:

```bash
charmifi status
charmifi clients list
charmifi firewall list
```

Regla específica (mientras la sesión está activa):

```bash
charmifi firewall add --src 192.168.50.101 --dst 1.1.1.1 \
  --proto tcp --dport 443 --action drop
charmifi firewall list
charmifi firewall remove --id ABCDEF12
```

El helper solo admite allow/drop para TCP/UDP en esta alfa; no admite redirecciones arbitrarias configuradas por usuarios. Las reglas residen en la cadena propia `CHARMIFI_FORWARD` y se eliminan con el teardown. Las reglas de un laboratorio en curso no son persistentes al reiniciar.

Analiza una sesión exportada:

```bash
charmifi diagnose "$HOME/charmifi-evidencia/prueba01/events.jsonl"
```

Interrumpe la terminal principal con **Ctrl+C** para desmontar. Si queda una sesión huérfana:

```bash
charmifi teardown
```

No uses `iptables -F` ni `pkill` global. Para ver por qué no aparece el hotspot, revisa que `iw ... info` anuncie modo AP, el driver cargado y los registros de `events.jsonl`.

---

## 8. Solución de problemas frecuentes

| Síntoma | Causa probable | Qué hacer |
| --- | --- | --- |
| `hostapd` falla con `Operation not supported (-95)` | El driver/PHY no soporta modo AP | Verifica `iw phy <phy> info`; usa otro adaptador compatible (por ejemplo, no RTL8188EUS con `rtl8xxxu`) |
| `No working WAN interface/default route found` | No hay ruta por defecto o la interfaz WAN no existe | Revisa `ip route show default` y pasa `--wan-iface` correcto |
| `Cannot unambiguously choose AP` | Hay cero o varias interfaces Wi-Fi con modo AP | Especifica `--ap-iface` manualmente |
| `Lab subnet overlaps ...` | La red del laboratorio choca con otra interfaz | Cambia `--network` a otra subred RFC1918 privada |
| `dnsmasq` no inicia o hay conflicto de puertos | Otro servicio usa los puertos 53/67 | Detén el servicio en conflicto; CharMiFi no mata procesos ajenos |
| `--silent requires --output` | Se uso `--silent` sin directorio de salida | Añade `--output <directorio-nuevo>` |
| `Privileged execution requires a root-owned /opt/charmifi installation` | Se intentó ejecutar el helper sin instalar | Ejecuta `sudo python3 install.py` desde el proyecto |
| Queda una sesión colgada tras Ctrl+C | El proceso terminó abruptamente | Ejecuta `charmifi teardown` y revisa `charmifi status` |

---

## 9. Seguridad y limitaciones de esta alfa

- No se han ejecutado pruebas reales de asociación, DHCP, NAT, mitmproxy o DKMS en Kali VM o Raspberry Pi 4.
- No se ha realizado pentest independiente. **No afirmar que está libre de vulnerabilidades.**
- El Helper requiere sudo y código instalado en directorios propiedad de root. Sigue siendo un componente privilegiado que requiere revisión especializada.
- La confianza en la instalación base del sistema operativo es una precondición aceptada en el proyecto.
- La comprobación de integridad `dpkg --verify` es orientativa, no una firma criptográfica independiente de cada binario.
- Las fuentes APT no aprobadas impiden la autoinstalación. La allowlist de fuentes es conservadora y no cubre todas las configuraciones legítimas.
- No hay instalación automática de drivers DKMS; solo detección y diagnóstico de la capacidad AP.
- No hay GUI, detección automática fiable de vulnerabilidades, inventario histórico ni reportes gráficos.
- Manejo de procesos y recuperación `safe` básicos. No hay reload automático de drivers ni rebind USB.
- Solo IPv4, hotspot 2,4 GHz en canales 1-11, WPA2-PSK, un AP y una WAN. No configurar puentes IPv6.
- Si Ctrl+C/sudo se interrumpe abruptamente, puede requerirse `charmifi teardown`. Mantén una consola local de la VM.
- Los dispositivos deben ser propios o estar expresamente autorizados para la prueba; PCAP y `.mitm` pueden contener datos sensibles.

---

## 10. Estructura del proyecto

```text
CharMiFi-0.1.0-alpha.1/
├── charmifi/              # Código de la aplicación (biblioteca estándar)
│   ├── cli.py             # Interfaz de línea de comandos
│   ├── helper.py          # Punto de entrada privilegiado (sudo)
│   ├── runtime.py         # Ciclo de vida del laboratorio
│   ├── validation.py      # Validación estricta de entradas
│   ├── system.py          # Ejecución y archivos seguros
│   ├── discovery.py       # Descubrimiento de interfaces y sistema
│   ├── dependencies.py    # Inventario/instalación de dependencias
│   ├── firewall.py        # Reglas iptables con ámbito de sesión
│   ├── capture.py         # Captura PCAP con tcpdump
│   ├── clients.py         # Clientes asociados y leases DHCP
│   ├── diagnostics.py     # Diagnóstico basado en reglas
│   └── addons/flows_json.py
├── docs/                  # Arquitectura, seguridad y plan de pruebas
├── tests/                 # Pruebas unitarias (unittest)
├── install.py             # Instalador local
├── uninstall.py           # Desinstalador
├── MANIFEST.sha256        # Huellas SHA-256 de los archivos
├── TEST_RESULTS.txt       # Resultados de verificación local
└── pyproject.toml
```

Consulta `docs/SECURITY.md`, `docs/ARCHITECTURE.md` y `docs/TEST_PLAN.md` antes de un uso repetido.
