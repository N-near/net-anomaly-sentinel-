# net-anomaly-sentinel

<p align="center">
  <img src="assets/mascot.png" alt="net-anomaly-sentinel mascot" width="96" />
</p>

<h1 align="center">net-anomaly-sentinel</h1>

```text
███╗  █████╗ ███╗   ██╗ ██████╗ ███╗   ███╗ █████╗ ██╗  ██╗   ▄
████╗██╔══██╗████╗  ██║██╔═══██╗████╗ ████║██╔══██╗██║  ██║  ╱│╲
██╔████╔╝██║██╔██╗ ██║██║   ██║██╔████╔██║███████║███████║   │
██║╚██╔╝ ██║██║╚██╗██║██║   ██║██║╚██╔╝██║██╔══██║██╔══██║  ╎
██║ ╚═╝  ██║██║ ╚████║╚██████╔╝██║ ╚═╝ ██║██║  ██║██║  ██║  ░
╚═╝      ╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝
```

CLI y TUI de solo lectura que inspecciona logs estilo syslog y marca actividad
sospechosa con reglas deterministas (por ahora fuerza bruta SSH por IP y ventana de
tiempo). Nunca ejecuta comandos, nunca usa `sudo` y nunca modifica la red ni el
firewall.

## Qué hace

- `scan-log`: escaneo puntual del final de un log. Lee como máximo `--max-bytes`,
  parsea líneas `sshd` de "Failed password" y aplica una regla determinista de
  ventana deslizante por IP de origen.
- `watch-log`: polling continuo del archivo. Emite cada finding nuevo como un objeto
  NDJSON por línea, deduplica en memoria por `kind|source_ip` y maneja rotación simple
  (cambio de longitud o inodo).
- TUI (por defecto): lista de hallazgos, panel de detalle y barra de comandos. Es una
  capa fina sobre `scan_log`; `scan-log` y `watch-log` siguen disponibles para
  scripts.

## Seguridad

- Solo lectura: sin ejecución de comandos, sin shell, sin red, sin `sudo`, sin cambios
  de firewall.
- El contenido de los logs es dato no confiable: se parsea como texto y nunca se
  evalúa ni se pasa a un shell.
- Sin LLM en el bucle todavía: un futuro cliente Ollama solo producirá explicaciones
  y sugerencias; nunca ejecutará comandos. Cualquier sugerencia de nftables se valida
  y aplica manualmente.
- Lecturas acotadas: `--max-bytes` limita cuánto se lee en cada escaneo.

## Interfaz de terminal (TUI)

Ejecuta `net-anomaly-sentinel` (o `cargo run`) para abrir la TUI, o pasa ruta y
opciones:

```sh
cargo run -- tui tests/fixtures/messages_sample.log --threshold 5 --window-sec 60
```

Teclas:

- `↑`/`↓` o `j`/`k`: mover la selección.
- `e`: escanear ahora.
- `r`: refrescar.
- `Tab`: cambiar al panel de detalle en terminales estrechas.
- `:` o `/`: entrar en modo comando; `Enter` ejecuta, `Esc` cancela.
- `Esc` o `q`: salir y restaurar la terminal.

Barra de comandos:

- `scan [ruta] [--threshold N] [--window-sec S]`
- `clear` — limpia la lista visible (no toca el archivo).
- `help`
- `quit`

La TUI escanea de forma síncrona en su intervalo de refresco; la cabecera compacta de
una línea cae a texto simple cuando no cabe. El arte grande estilo Bloody está en
assets/banner.txt para este README y no se imprime con `scan-log` ni `watch-log`.

## Uso de la CLI

Escaneo puntual (humano o JSON):

```sh
cargo run -- scan-log /var/log/messages --threshold 5 --window-sec 60 --json
```

Vigilancia continua (NDJSON, un objeto por finding nuevo):

```sh
cargo run -- watch-log /var/log/messages --interval-sec 2 --threshold 5 --window-sec 60
```

Valores por defecto de `watch-log`: `/var/log/messages`, intervalo 2 s, umbral 5,
ventana 60 s, tail 1 MiB, iteraciones ilimitadas. Usa `--iterations K` para parar tras
K consultas (`--iterations 1` no duerme). Los findings se deduplican en memoria durante
el proceso; un aumento de intentos no vuelve a emitir la línea. La rotación solo compara
longitud e inodo. Ctrl+C lo maneja el sistema operativo; el CLI no instala manejador de
señales propio.

Prueba con el fixture:

```sh
cargo run -- watch-log tests/fixtures/messages_sample.log --iterations 1 --interval-sec 0 --threshold 5 --window-sec 60
```

## Arquitectura

- `collectors/log_file.rs`: lectura tail acotada y parser manual de líneas `sshd`.
- `rules/ssh_bruteforce.rs`: regla determinista con ventana deslizante.
- `model.rs`: tipos de dominio (`Finding`, etc.).
- `notifier.rs`: salida humana y JSON.
- `watch.rs`: bucle de polling, dedup y detección de rotación.
- `tui.rs`: interfaz ratatui + crossterm y barra de comandos.
- `main.rs`: CLI fino con `clap`; `lib.rs` conecta escaneo, watch y TUI.

## Desarrollo

```text
cargo check
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Alcance y roadmap

Alcance actual: fuerza bruta SSH sobre `/var/log/messages` en Gentoo/OpenRC. No se usa
`journalctl` (OpenRC) y la captura de red (`ss`, `/proc/net`) queda fuera por ahora.
Roadmap: colectores `ss` y `/proc/net`, cliente Ollama opcional para explicaciones,
sugerencias de nftables validadas (nunca autoaplicadas) y notificador Waybar.

## Licencia

MIT. Ver LICENSE.
