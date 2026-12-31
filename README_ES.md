# net-anomaly-sentinel

CLI pequeño y de solo lectura que analiza el final de un log syslog clásico y agrupa fallos de contraseña SSH por IP.

## Arquitectura

- `collectors/log_file.rs`: lectura tail acotada y parser manual de líneas `sshd`.
- `rules/ssh_bruteforce.rs`: regla determinista con ventana deslizante.
- `model.rs` y `notifier.rs`: tipos de dominio y salida humana/JSON.
- `main.rs`: CLI fino con `clap`; `lib.rs` conecta el escaneo.

## Seguridad y uso

La versión 1 solo lee logs. Su contenido es dato no confiable: nunca se evalúa ni se envía a un shell. El futuro cliente Ollama nunca ejecutará comandos; cualquier acción futura de nftables se revisará y aplicará manualmente.

## Interfaz de terminal

Ejecuta `net-anomaly-sentinel` (o `cargo run`) para abrir la TUI, o indica la
ruta y opciones con `net-anomaly-sentinel tui [PATH] --threshold 5 --window-sec 60`.
Usa `↑`/`↓` o `j`/`k` para seleccionar un hallazgo, `e` para escanear ahora, `r`
para refrescar, `Tab` para alternar al detalle en terminales estrechas y `Esc` o
`q` para salir. Pulsa `:` o `/` para entrar en la barra de comandos, escribe un
comando y pulsa Enter; Esc cancela. Los comandos son `scan [ruta] [--threshold N]
[--window-sec S]`, `clear`, `help` y `quit`. `scan` lee la ruta elegida; `clear`
solo vacía la lista visible. La interfaz escanea de forma síncrona en cada
intervalo y limita las lecturas con `--max-bytes`. El encabezado compacto de una
línea usa texto simple cuando no cabe. El arte grande inspirado en Bloody está en
[assets/banner.txt](assets/banner.txt) para este README y no se imprime con
`scan-log` ni `watch-log`. Ambos subcomandos siguen disponibles para scripts.

```sh
cargo run -- scan-log /var/log/messages --threshold 5 --window-sec 60 --json
```

Para vigilar cambios y emitir cada finding nuevo como un objeto NDJSON por línea:

```sh
cargo run -- watch-log /var/log/messages --interval-sec 2 --threshold 5 --window-sec 60
```

`watch-log` usa por defecto `/var/log/messages`, intervalo de dos segundos,
umbral 5, ventana de 60 segundos, tail de 1 MiB e iteraciones ilimitadas. Usa
`--iterations K` para terminar tras K consultas; `--iterations 1` no duerme.
Deduplica en memoria por tipo e IP de origen durante el proceso, así que un
aumento en intentos no vuelve a emitir la misma alerta. La rotación solo compara
longitud e inode. Ctrl+C queda a cargo del sistema operativo; el CLI no instala
un manejador de señales propio.

Prueba con el fixture: `cargo run -- watch-log
tests/fixtures/messages_sample.log --iterations 1 --interval-sec 0 --threshold 5
--window-sec 60`.

## Roadmap

Añadir colectores `ss` y `journalctl`, `ai_client` para Ollama, recomendaciones nftables validadas y notificador Waybar.

## CI

GitHub Actions se ejecuta en cada push a `main`, en pull requests hacia `main`
y de forma manual (`workflow_dispatch`). Cada ejecución corre:

- `cargo fmt -- --check`
- `cargo clippy --locked --all-targets -- -D warnings`
- `cargo test --locked`

Los resultados están en la pestaña **Actions**.
