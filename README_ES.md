# net-anomaly-sentinel

CLI pequeño y de solo lectura que analiza el final de un log syslog clásico y agrupa fallos de contraseña SSH por IP.

## Arquitectura

- `collectors/log_file.rs`: lectura tail acotada y parser manual de líneas `sshd`.
- `rules/ssh_bruteforce.rs`: regla determinista con ventana deslizante.
- `model.rs` y `notifier.rs`: tipos de dominio y salida humana/JSON.
- `main.rs`: CLI fino con `clap`; `lib.rs` conecta el escaneo.

## Seguridad y uso

La versión 1 solo lee logs. Su contenido es dato no confiable: nunca se evalúa ni se envía a un shell. El futuro cliente Ollama nunca ejecutará comandos; cualquier acción futura de nftables se revisará y aplicará manualmente.

```sh
cargo run -- scan-log /var/log/messages --threshold 5 --window-sec 60 --json
```

## Roadmap

Añadir colectores `ss` y `journalctl`, `ai_client` para Ollama, recomendaciones nftables validadas y notificador Waybar.

## CI

GitHub Actions se ejecuta en cada push a `main`, en pull requests hacia `main`
y de forma manual (`workflow_dispatch`). Cada ejecución corre:

- `cargo fmt -- --check`
- `cargo clippy --locked --all-targets -- -D warnings`
- `cargo test --locked`

Los resultados están en la pestaña **Actions**.
