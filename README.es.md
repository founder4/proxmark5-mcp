# pm5mcp

[![CI](https://github.com/founder4/proxmark5-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/founder4/proxmark5-mcp/actions/workflows/ci.yml)

**Usa una Proxmark5 hablando con tu agente de IA.** Es un servidor [MCP](https://modelcontextprotocol.io) local sobre el
[cliente Iceman](https://github.com/RfidResearchGroup/proxmark3): el agente puede identificar, leer, escuchar, emular y
escribir tarjetas RFID y NFC, y tiene que preguntarte antes de hacer algo que pueda estropear una tarjeta o el aparato.

[English guide](README.md)

> Úsalo solo con tarjetas y sistemas tuyos, o que tengas permiso para probar.

## Cómo es
> **Tú:** ¿Qué etiqueta es esta y qué contiene?

El agente usa `pm5_identify`, `pm5_dump` y `pm5_map`, y te enseña toda la memoria (aquí, con datos inventados). Las
herramientas y sus respuestas están en inglés; el agente te contesta en tu idioma.

```
page  | data        | locked | password | notes
------+-------------+--------+----------+-------------------------------------
0     | 04 11 22 BF | yes    | -        | UID
1     | 33 44 55 66 | yes    | -        | UID
2     | 44 48 00 00 | -      | -        | static locks
3     | E1 10 12 00 | -      | -        | capability container
4     | 03 10 D1 01 | -      | -        |
5     | 0C 55 04 65 | -      | -        |
6     | 78 61 6D 70 | -      | -        |
7     | 6C 65 2E 63 | -      | -        |
8     | 6F 6D FE 00 | -      | -        |
9-15  | 00 00 00 00 | -      | -        | empty
16-39 | 00 00 00 00 | -      | write    | empty
40    | 00 00 00 00 | -      | write    | dynamic locks
41    | 04 00 00 10 | -      | write    | configuration: password from page 16
42    | 05 00 00 00 | -      | write    | access: 5 password attempts
43    | ** ** ** ** | -      | write    | password
44    | ** ** 00 00 | -      | write    | PACK
```

> **Agente:** Es una NTAG213 con un enlace a example.com. A partir de la página 16, para escribir hace falta contraseña.

Otras cosas que puedes pedir:
- «¿Tiene batería mi Proxmark? ¿Está actualizada?»
- «Escucha mientras acerco la tarjeta al lector y dime qué páginas lee.»
- «Escribe 01020304 en la página 6 y compruébalo.»
- «¿Qué comandos hay para etiquetas T5577?»

## Por qué no darle una terminal al agente y ya está
- **Pregunta antes de hacer daño.** Cada uno de los más de 1.100 comandos del cliente tiene un nivel de riesgo, y la
  pregunta te llega a ti, no al agente.
- **Las claves no salen en el chat.** Se ocultan en las respuestas, salvo que las pidas. Los archivos guardados están
  completos.
- **Dice lo que no sabe.** El cliente rellena con ceros o `FF` lo que no ha podido leer; aquí aparece como pendiente o
  dudoso.
- **Comparte el aparato.** Suelta el puerto tras 20 segundos sin uso, así que puedes volver a tu cliente de siempre.

## Instalar
Necesitas:
- Una **Proxmark5** con firmware Iceman, en **macOS o Linux**. Con modelos Proxmark3 no se ha probado, y las herramientas de
  firmware son solo para la Proxmark5.
- **Python 3.11** o posterior.
- Un cliente MCP que admita *elicitation*, como Claude Code. Sin ella, se rechaza todo lo que necesite tu confirmación.

**1. Compila el cliente de Proxmark3** con soporte de Python, siguiendo su guía para
[la Proxmark5](https://github.com/RfidResearchGroup/proxmark3/blob/master/doc/md/PM5_Start_Here/Getting_Started_With_PM5.md).
Para comprobarlo, esto tiene que decir `Python script support..... present`:
```bash
/ruta/a/proxmark3/client/proxmark3 -c "hw version"
```

**2. Instala el servidor:**
```bash
git clone https://github.com/founder4/proxmark5-mcp.git && cd proxmark5-mcp
python3 -m venv .venv && .venv/bin/pip install .
```

**3. Añádelo a tu cliente MCP.** En Claude Code:
```bash
claude mcp add --scope user pm5 -e PM5MCP_REPO=/ruta/a/proxmark3 -- "$PWD/.venv/bin/python" -m pm5mcp.server
```
En otros, normalmente:
```json
{
  "mcpServers": {
    "pm5": {
      "command": "/ruta/a/proxmark5-mcp/.venv/bin/python",
      "args": ["-m", "pm5mcp.server"],
      "env": { "PM5MCP_REPO": "/ruta/a/proxmark3" }
    }
  }
}
```

**4. Conecta la Proxmark, encendida, y pregunta:** «¿Cuál es el estado de mi Proxmark?»

## Herramientas
| Herramienta | Para qué |
|---|---|
| `pm5_status` | Versiones, batería, módulo, FPGA, avisos y antenas |
| `pm5_identify` · `pm5_dump` | Identificar una tarjeta y guardar su contenido |
| `pm5_map` | Dibujar la memoria de una tarjeta guardada: qué se ha leído, qué falta, claves y permisos |
| `pm5_sniff` · `pm5_trace` | Escuchar lector ↔ tarjeta, guardar la traza y analizarla |
| `pm5_write_ntag` | Escribir páginas NTAG, con copia previa y verificación |
| `pm5_emulate` | Emular una tarjeta desde un volcado |
| `pm5_commands` · `pm5_run` | Buscar entre los comandos del cliente, con su ayuda y su riesgo, y ejecutar cualquiera |
| `pm5_task` | Ver o parar lo que esté en marcha |
| `pm5_firmware` | Copiar, comparar y compilar el firmware |
| `pm5_flash` · `pm5_dfu` | Flashear por partes y recuperar. **Experimental: con un aparato real solo se ha probado a flashear el `os`** |
| `pm5_prepare_re` | Preparar una copia del firmware para Ghidra, por ejemplo con [REA](https://github.com/morluto/rea) |

## Qué pide confirmación
| Pregunta | No pregunta |
|---|---|
| Borrar una tarjeta | Leer, escuchar y emular |
| Bloqueos, claves, contadores y configuración | **Escrituras normales**: clonar en una etiqueta, escribir bloques de datos, cambiar el UID de una tarjeta mágica y restaurar algunos tipos de volcado |
| Órdenes en crudo que no sean lecturas conocidas, scripts y comandos sin clasificar | Flashear `os` y `fpga` |
| Flashear `bootrom` o `module`, flashear sobre un firmware que este cliente no puede leer, y recuperar por DFU | |

**Las escrituras normales sustituyen lo que tuviera la tarjeta.** Solo `pm5_write_ntag` lo guarda antes: en las demás, pide
primero un volcado.

Bloqueados: `quit`, `exit`, `ws`, `mqtt` (envía datos fuera), `smart ccid`, y los que tienen su propia herramienta.

Es una red contra errores, no una garantía: el riesgo se decide con reglas, y alguna puede estar mal.

## Ajustes
Son variables de entorno. Solo hace falta indicar dónde está el cliente:

| Variable | Para qué | Por defecto |
|---|---|---|
| `PM5MCP_REPO` | Código fuente de Proxmark3 ya compilado | `repos/proxmark3` en la carpeta de trabajo |
| `PM5MCP_CLIENT` | Ejecutable `proxmark3`, si no tienes el código fuente | El del código fuente, o el del `PATH` |
| `PM5MCP_ROOT` | Carpeta de trabajo: `captures/`, `firmware/` y `logs/` | `~/pm5mcp` |
| `PM5MCP_WIRELESS` | Qué usar cuando no hay ninguna Proxmark por USB: `tcp:Proxmark5.local` o `ble:Proxmark5` | — |
| `PM5MCP_PORT` | Puerto fijo, sea inalámbrico o no | La única Proxmark por USB |
| `PM5MCP_IDLE` | Segundos sin uso hasta soltar el puerto | 20 |
| `PM5MCP_CACHE` | Lista de comandos y bloqueos del puerto | `~/.cache/pm5mcp` |
| `PM5MCP_NO_USB` | Con valor `1`, trabaja como si no hubiera ninguna conectada | — |

## Sin cable
Con el módulo de batería también funciona por Wi-Fi y por Bluetooth. Prepara la Proxmark una vez, con el cable y tu cliente
de siempre:
- **Wi-Fi:** `pm5 bwm wifi on --ssid Casa --pwd secreto`. Nada la protege: cualquiera que esté en esa red puede usar la
  Proxmark.
- **Bluetooth:** `pm5 bwm ble pairing --on -k <6 cifras>` y empareja el ordenador. Sin eso, cualquiera que esté cerca puede
  usarla.

Después define `PM5MCP_WIRELESS`. Con el cable puesto se sigue usando el USB. `pm5_status` dice qué conexión se usa.
- **Sin cable solo admite un cliente**: cierra los demás.
- **En macOS, el Bluetooth depende del programa que arranca el servidor.** Desde Claude Code, macOS cierra el cliente: usa
  ahí el Wi-Fi.
- **Por Wi-Fi, a una descarga le puede faltar un trozo**, relleno con ceros, sin que el cliente lo note. Si el volcado
  importa, usa el cable, o guárdalo dos veces y compara.
- **Cambiar el nombre del módulo lo deja sin Wi-Fi ni Bluetooth** hasta que conectas el cable y ejecutas `hw reset`, con el
  firmware del 28 de diciembre de 2026 (`029c9b0`).
- Para copiar el firmware y para flashear el `bootrom` o el `module` hace falta el cable.

## A tener en cuenta
- **`captures/`, `firmware/` y `logs/` pueden contener claves** y datos únicos de tu aparato: no los publiques.
- **Las claves se ocultan por patrones**, que cubren los formatos conocidos, no todos.
- **Las escuchas ISO 15693 e iCLASS solo se paran con el botón**, porque mientras tanto el firmware no mira el USB. Lo mismo
  pasa con `lf em 4x50 brute`, `lf em 4x50 chk` y `lf hitag crack2`. Dale **una sola pulsación corta**: si lo mantienes
  pulsado arranca el modo autónomo, y dos seguidas la apagan.
- **Si la Proxmark se cuelga**, desenchufa todo lo que tenga conectado, mantén el botón más de 6 segundos y suelta. Le
  puede pasar si dejas el campo encendido con `-k`, usas un comando de otro protocolo y sigues con el primero: enciéndelo
  otra vez con `-a` o `-s`. También si le mandas órdenes a la vez desde un Flipper Zero. El firmware
  [no admite ninguna de las dos cosas](https://github.com/RfidResearchGroup/proxmark3/pull/4224).
- **Los clones de NTAG de otros fabricantes** no los conoce el cliente: `pm5_dump` no puede guardar sus últimas páginas, y lo
  avisa en `warning`. `pm5_write_ntag` sí llega a ellas.
- **Para proteger una NTAG**, da a `pm5_write_ntag` la contraseña, el PACK y la configuración a la vez: los escribe en un
  orden seguro.
- **Tras actualizar el código de Proxmark3**, `pm5_firmware(action="build")` compila desde cero. Si falla, no hay cliente
  hasta que una compilación termine bien.

## Estado
| | |
|---|---|
| **Probado con aparato** | Proxmark5 con módulo de batería, en macOS, con la versión de Proxmark3 del 22 de diciembre de 2026 (`2b427737a`). Por Wi-Fi y Bluetooth, con la del 28 de diciembre (`029c9b0`) y sin tarjetas |
| **Probado con tarjetas reales** | Leer una NTAG213 y una MIFARE Classic EV1; poner, cambiar y quitar la contraseña de un clon de NTAG213; emular una NTAG213 ante un Flipper Zero |
| **Pruebas sin aparato** | Pasan en macOS y Linux, también con la versión de Proxmark3 del 26 de diciembre de 2026 (`6e3b6d9`) |
| **Flasheo probado** | El `os` de esa Proxmark5, sobre la misma versión (`029c9b0`, 28 de diciembre de 2026) |
| **Sin probar todavía** | Flashear las demás partes o sobre otro protocolo, o sin cable, recuperar por DFU, leer tarjetas sin cable, un aparato en Linux y los modelos Proxmark3 |

Los problemas y los resultados con otros aparatos o tarjetas son bienvenidos en las
[incidencias](https://github.com/founder4/proxmark5-mcp/issues). Quita antes las claves y los UID.

## Colaborar
[CONTRIBUTING.md](CONTRIBUTING.md) (en inglés) explica cómo funciona por dentro y cómo ejecutar las pruebas. Lo que este
proyecto encuentra en el cliente de Proxmark3 se propone al proyecto original, que ya ha
incorporado [#4188](https://github.com/RfidResearchGroup/proxmark3/pull/4188),
[#4201](https://github.com/RfidResearchGroup/proxmark3/pull/4201) y
[parte](https://github.com/RfidResearchGroup/proxmark3/commit/ed5ca36601729188fa5310c2689f35359fd88aa1) de la
[#4224](https://github.com/RfidResearchGroup/proxmark3/pull/4224).

## Licencia
[GPL-3.0-or-later](LICENSE), como el cliente de Proxmark3, dentro del cual se ejecuta parte de este servidor. No está
afiliado al proyecto Proxmark.
