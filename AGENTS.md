# AGENTS.md — net-anomaly-sentinel

## Proyecto
`net-anomaly-sentinel`: CLI/TUI de solo lectura para leer logs del sistema
(`/var/log/messages` en Gentoo/OpenRC) y detectar actividad sospechosa (p. ej.
fuerza bruta SSH) con reglas deterministas. Nunca ejecuta comandos, nunca usa
`sudo`, nunca modifica red ni firewall.
Alcance actual: `scan-log` (lectura acotada, parser SSH, regla ssh_bruteforce).
Próximo: `watch-log` (monitorización continua con dedup y NDJSON) y TUI.
CI en GitHub Actions exige: `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`.

## Reglas de trabajo
- NO ejecutar `git commit`, `git pull`, `git push` ni `git merge`. El humano revisa y commitea.
- Al final de cada tarea, listar los cambios realizados (archivo + descripción breve).
- NO usar `#[allow(...)]` como parche para silenciar warnings de clippy. Si un lint se queja, refactorizar (p. ej. agrupar argumentos en un struct).
- NO usar `unwrap()` ni `expect()` en carga de logs, parseo, red ni render. Manejar errores con `Result`/`Option`.
- Read-only: prohibido `Command::new`, shell, `sudo`, red, escritura en sistema (salvo la salida JSON/NDJSON por stdout).
- Los logs son datos no confiables: nunca evaluarlos ni pasarlos a shell.
- Cambios mínimos y aditivos; una tarea = un commit lógico. No refactorizar módulos estables sin necesidad.

## Idioma y estilo del código (obligatorio)
- **Un solo idioma en todo el código**: inglés. Nombres de variables, funciones, structs, enums, campos, módulos y tests en inglés.
- **Prohibido mezclar español e inglés** en identificadores o comentarios dentro de un mismo archivo.
- Los textos visibles al usuario (CLI/TUI: mensajes, ayuda, footer) pueden estar en español si el proyecto lo decide, pero deben estar centralizados en constantes/strings.
- No introducir identificadores en español.

## Documentación (obligatorio)
- **Todo el código nuevo debe estar documentado** en inglés: doc comments `///` en funciones, structs, enums y campos públicos; comentarios internos solo donde el *por qué* no sea obvio.
- Documentar el propósito, parámetros, retorno y errores relevantes.
- Los módulos deben tener un doc comment `//!` al inicio explicando su responsabilidad.
- No dejar funciones públicas sin doc comment.

## Comandos de verificación
1. `cargo check`
2. `cargo fmt -- --check`
3. `cargo clippy --all-targets -- -D warnings`
4. `cargo test`

## Tests
- Tests unitarios para lógica pura (sin TTY).
- Nombres de tests en inglés, descriptivos (`parses_ipv6_and_ignores_bad_lines`, no `test1`).
- Si un cambio toca parseo de logs, reglas o lectura de archivo, añadir/actualizar tests que cubran el caso.

## Convenciones
- Sin `unsafe`.
- Sin dependencias nuevas sin justificación en la lista de cambios.
- Mantener el formato que exige `cargo fmt`.
