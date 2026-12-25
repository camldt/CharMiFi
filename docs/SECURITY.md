# Política de seguridad (0.1.0-alpha.1)

## Supuestos

Se asume un sistema operativo anfitrión confiable, con root, paquetes base y claves APT no comprometidas. No se pretende proteger contra un adversario que ya controla root, el kernel, el gestor de paquetes o la raíz de confianza. Este límite es deliberado.

## Superficie privilegiada

- CLI ordinaria sin root; las mutaciones pasan por `/opt/charmifi/bin/charmifi-helper` y sudo.
- Python aislado (`python3 -I`) en binarios instalados, módulos root-owned, estructura de carpetas no modificable por otros usuarios.
- Operaciones del helper enumeradas, JSON con máximo 16 KiB, esquemas estrictos, sin shell.
- No se permite `--force` genérico que omita validación.
- El helper no admite rutas de ejecutables, scripts o reglas de shell del usuario.
- Salidas a archivos creadas en directorios propiedad del usuario, con O_EXCL y O_NOFOLLOW; claves y configuraciones del sistema se mantienen privadas.
- tcpdump crea un stream binario y el núcleo lo guarda en un fd preabierto, para evitar archivos dirigidos por rutas no confiables.
- mitmdump se ejecuta como usuario invocante, no como root; usa un perfil de CA independiente.

## Dependencias

`dependencies verify` identifica propiedad de paquete Debian y consulta `dpkg --verify`. **No es un sistema independiente de attestation**. El instalador `install --yes` revisa fuentes oficiales permitidas y usa `apt-secure` a través de APT; se basa en la raíz de confianza existente del sistema. No instala desde URLs arbitrarias ni usa `curl|bash`.

## Privacidad

Las capturas pueden contener credenciales, nombres de equipos y otros datos sensibles. `flows.jsonl` excluye bodies/headers y parámetros query; el archivo nativo `flows.mitm` puede conservar contenido completo si se solicita. Todos los archivos de salida se crean con permisos 0600. `events.jsonl` registra mensajes de herramientas externas y podría contener metadatos sensibles; se limita el volumen por evento y se neutralizan controles ANSI.

## Limitaciones / riesgo residual

No hay auditoría ni pentest independiente. El mecanismo de recuperación y el monitoreo de fallos son preliminares. `dpkg --verify` puede producir falsos positivos o pasar por alto modificaciones si los metadatos locales también están comprometidos; no reemplaza validación criptográfica externa. Un dongle sin modo AP no puede operarse con hostapd. La CLI requiere un usuario con sudo, y el helper que opera como root debe tratarse como código sensible.

El alias `--emudhra` **NO** activa opciones de firma con CA comprometida existentes en algunas versiones recientes de mitmproxy. Solo activa mitmdump transparente con CA de laboratorio independiente. El contenido TLS se descifra exclusivamente cuando el cliente acepta esa CA.

Para notificar un fallo, compartir una reproducción mínima y registros redactados; no compartir PCAP ni `.mitm` que contengan información privada de terceros.

## Límites de recursos de la alfa

La captura PCAP tiene un límite preventivo de **512 MiB por sesión**; el registro de eventos exportados tiene un límite aproximado de **100 MiB**. Al sobrepasar el límite se detiene la sesión o el capturador para evitar crecimiento ilimitado. Rotación configurable y cuotas por usuario siguen pendientes. La captura de alto volumen puede sufrir pérdida de paquetes si los decodificadores no consumen a la velocidad suficiente.
