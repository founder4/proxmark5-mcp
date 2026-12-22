# pm5mcp

Servidor MCP local para la **Proxmark5**, sobre el [cliente Iceman](https://github.com/RfidResearchGroup/proxmark3).
Permite que un agente de IA identifique, lea, escuche, emule y escriba tarjetas, y cuide del firmware, mientras **tú**
confirmas lo que no se puede deshacer. Las herramientas y sus respuestas están en inglés.

[English guide](README.md)

> Úsalo solo con tarjetas y sistemas tuyos, o que tengas permiso para probar.

## Herramientas
| Herramienta | Para qué |
|---|---|
| `pm5_status` | Versiones, batería, módulo, FPGA, avisos y antenas |
| `pm5_commands` | Buscar entre los más de mil comandos del cliente, con ayuda y riesgo |
| `pm5_run` | Ejecutar cualquiera de ellos, con límite de tiempo o en segundo plano |
| `pm5_task` | Ver o parar lo que haya en segundo plano |
| `pm5_identify` · `pm5_dump` | Identificar una tarjeta y guardar su contenido en `captures/` |
| `pm5_map` | Dibujar la memoria completa de una tarjeta guardada: qué se ha leído, qué falta, claves y permisos |
| `pm5_sniff` · `pm5_trace` | Escuchar lector ↔ tarjeta, guardar la traza y analizarla |
| `pm5_write_ntag` | Escribir páginas NTAG, con copia previa y verificación |
| `pm5_emulate` | Emular una tarjeta desde un volcado |
| `pm5_firmware` | Copiar, comparar y compilar el firmware |
| `pm5_flash` · `pm5_dfu` | Flashear por partes y recuperar |
| `pm5_prepare_re` | Preparar el firmware para ingeniería inversa con REA (Ghidra) |

## Instalar
Hace falta el cliente `proxmark3` **compilado** con soporte de Python, y Python 3.11 o posterior.
```bash
python3 -m venv .venv && .venv/bin/pip install .
claude mcp add --scope user pm5 -- "$PWD/.venv/bin/python" -m pm5mcp.server
```
En otros clientes MCP, la orden es `.venv/bin/python -m pm5mcp.server` (stdio). El cliente debe admitir *elicitation*:
si no, se rechaza todo lo que necesite confirmación.

| Variable | Para qué | Por defecto |
|---|---|---|
| `PM5MCP_CLIENT` | Ejecutable `proxmark3` | El del código fuente, o el del `PATH` |
| `PM5MCP_REPO` | Código fuente de Proxmark3 ya compilado; solo para el firmware | `repos/proxmark3` en la carpeta de trabajo |
| `PM5MCP_ROOT` | Carpeta de trabajo: capturas, copias y registros | La que contiene `repos/proxmark3`, o `~/pm5mcp` |
| `PM5MCP_PORT` | Puerto fijo | La única Proxmark por USB |
| `PM5MCP_IDLE` | Segundos sin uso hasta soltar el puerto | 20 |
| `PM5MCP_NO_USB` | Con valor `1`, trabaja como si no hubiera ninguna conectada | — |

## Qué pide confirmación
La pregunta la hace el cliente MCP al usuario; el agente no puede contestarla. Se pide para:
- `bootrom`, `module` y recuperación por DFU;
- datos de fábrica, bloqueos, claves, contadores y páginas de configuración (según la etiqueta que haya sobre la antena);
- órdenes en crudo que no sean lecturas conocidas, scripts y comandos sin clasificar.

Bloqueados: `quit`, `exit`, `ws`, `mqtt` (envía datos fuera), y los que tienen su propia herramienta.

Es una red contra errores, no una garantía: el riesgo se decide con reglas, y alguna puede estar mal.

## A tener en cuenta
- Las escuchas **ISO 15693 e iCLASS solo se paran con el botón**: mientras tanto la Proxmark no contesta a nada, pero no
  está colgada. Lo mismo pasa con `lf em 4x50 brute`, `lf em 4x50 chk` y `lf hitag crack2`.
- El botón, con **una sola pulsación corta**: si lo mantienes pulsado arranca el modo autónomo, y dos seguidas la apagan.
- `pm5_dump` dice si el volcado está completo (`complete`): si hay bloques protegidos, el cliente guarda lo que ha podido
  leer.
- Si otro programa tiene abierto el puerto, espera hasta 12 s y, si no lo suelta, dice cuál es.
- Las claves se ocultan en las respuestas **por patrones**: cubre los formatos conocidos, no todos. Si quieres verlas,
  pídeselas al agente (`show_keys`).
- El cliente rellena con ceros o `FF` lo que no ha podido leer. `pm5_map` lo marca como pendiente, o como dudoso si el
  archivo no lo deja claro.
- Los archivos sin ruta se guardan en `captures/`, no en tu carpeta personal. Tus preferencias del cliente no cambian.
- `captures/`, `firmware/` y `logs/` pueden contener claves y datos únicos de tu aparato: no los publiques.

## Estado
Probado con una Proxmark5 con módulo de batería en macOS. En Linux pasan las pruebas sin aparato; con aparato no se ha
probado. Con tarjetas reales solo se ha probado a leer una NTAG213 y una MIFARE Classic EV1. Sin probar todavía: flashear bootrom y OS con estas herramientas, recuperación por DFU y
Bluetooth.

El funcionamiento interno y cómo colaborar están en la [guía en inglés](README.md). Licencia: GPL-3.0-or-later.
