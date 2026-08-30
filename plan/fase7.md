# Fase 7 — Modularización y Refactorización

## Objetivo
Eliminar duplicación, extraer abstractions compartidas, dividir módulos gigantes, y corregir dependencias incorrectas. Cada paso se hace incrementalmente: refactorizar → pasar tests → commit mental.

---

## Paso 1: Extraer `SharedHttpClient` (CRITICAL)
**Archivos:** `core/repeater/sender.rs` (271L) + `core/intruder/sender.rs` (120L)

**Problema:** `IntruderSender` es ~95% idéntico a `RequestSender`. Solo difieren en:
- Nombre del struct
- Constructor (`timeout_ms: u64` vs `timeout: Duration`)
- Línea de debug log
- `IntruderSender` llama a `RequestSender::parse_response_static()` en línea 106

**Solución:**
1. Crear `src/shared/http_client.rs` con un `HttpClient` unificado
2. Mover `send()`, `send_inner()`, `send_on_stream()`, `parse_response()` ahí
3. `RequestSender` e `IntruderSender` se convierten en type aliases o wrappers delgados
4. Eliminar `core/intruder/sender.rs` por completo
5. `core/repeater/sender.rs` delega a `SharedHttpClient`

**Resultado:** ~250 líneas eliminadas, una sola implementación HTTP client.

---

## Paso 2: Consolidar enum Severity (HIGH)
**Archivos:** `core/scanner/findings.rs` + `core/intruder/result_analyzer.rs`

**Problema:** Dos `Severity` enums separados:
- `scanner::findings::Severity` (Critical, High, Medium, Low, Info) — el principal
- `intruder::result_analyzer::Severity` (Info, Low, Medium, High, Critical) — duplicado

**Solución:**
1. Eliminar `intruder::result_analyzer::Severity`
2. Importar `crate::core::scanner::findings::Severity` en result_analyzer
3. Actualizar `Anomaly.severity` para usar el Severity del scanner
4. Los tests internos de result_analyzer usan el nuevo tipo

---

## Paso 3: Unificar `find_reflection` / `extract_pattern_context` (HIGH)
**Archivos:** `core/scanner/checks/xss.rs` + `core/scanner/checks/info_disc.rs`

**Problema:** Funciones idénticas con diferente contexto:
```rust
// xss.rs — 50 chars de contexto
fn find_reflection(body: &str, payload: &str) -> Option<String> {
    if let Some(pos) = body.find(payload) {
        let start = pos.saturating_sub(50);
        let end = (pos + payload.len() + 50).min(body.len());
        Some(format!("...{}...", &body[start..end]))
    } else { None }
}

// info_disc.rs — 100 chars de contexto
fn extract_pattern_context(body: &str, pattern: &str) -> Option<String> {
    if let Some(pos) = body.find(pattern) {
        let start = pos.saturating_sub(100);
        let end = (pos + pattern.len() + 100).min(body.len());
        Some(format!("...{}...", &body[start..end]))
    } else { None }
}
```

**Solución:**
1. Crear `src/shared/text_utils.rs` con `extract_context(body, pattern, context_size)`
2. Reemplazar ambas funciones con llamadas a `extract_context(body, pattern, 50)` y `extract_context(body, pattern, 100)`
3. Exportar desde `shared/mod.rs`

---

## Paso 4: Extraer test utilities (HIGH)
**Archivos:** Todos los archivos con `make_finding()` duplicado (~8 archivos)

**Problema:** `make_finding()` está copiado en:
- `core/scanner/engine.rs`
- `output/terminal.rs`
- `output/json.rs`
- `shared/report.rs`
- `commands/scan.rs`
- `commands/report.rs`
- `core/scanner/checks/mod.rs` (MockCheck)
- `core/intruder/result_analyzer.rs` (make_result)

**Solución:**
1. Crear `src/shared/test_utils.rs` con funciones helper:
   - `pub fn make_finding(severity: Severity, vuln_type: VulnerabilityType) -> Finding`
   - `pub fn make_finding_with_title(title: &str) -> Finding`
   - `pub fn make_request(url: &str) -> HttpRequest`
   - `pub fn make_response(status: u16) -> HttpResponse`
2. Reemplazar todas las implementaciones locales con imports de `shared::test_utils`
3. Marcar con `#[cfg(test)]` en shared/mod.rs

---

## Paso 5: Dividir `output/terminal.rs` (HIGH)
**Archivo:** `output/terminal.rs` (869L, 14 pub functions)

**Problema:** God module que maneja:
- Scan output (banner, progress, done, summary, complete)
- Finding output (findings list, finding detailed)
- HTTP flow output (request, response, flow)
- Intruder output (results display)
- Generic messages (info, success, warning, error)
- Helpers (severity_color, truncate)

**Solución:**
1. Crear `output/scan_display.rs` — print_scan_banner, print_check_progress, print_check_done, print_scan_summary, print_scan_complete
2. Crear `output/finding_display.rs` — print_findings, print_finding_detailed
3. Crear `output/flow_display.rs` — print_request, print_response, print_flow
4. Crear `output/intruder_display.rs` — print_intruder_results
5. Crear `output/messages.rs` — print_info, print_success, print_warning, print_error + severity_color + truncate (privados)
6. `output/terminal.rs` se convierte en re-exportador: `pub use scan_display::*;` etc.
7. Migrar tests a sus respectivos módulos

---

## Paso 6: Extraer HTTP parser de `http_types.rs` (MEDIUM)
**Archivo:** `shared/http_types.rs` (687L)

**Problema:** Mezcla tipos de datos con parsing complejo (~130 líneas de parsing).

**Solución:**
1. Crear `src/shared/http_parser.rs` con `parse_request()` y `parse_response()`
2. `http_types.rs` mantiene solo structs y enums (HttpMethod, HttpRequest, HttpResponse, HttpFlow, etc.)
3. Re-exportar desde `shared/mod.rs`

---

## Paso 7: Corregir dependencia decoder → cli (HIGH)
**Archivo:** `core/decoder/encodings.rs` importa `cli::decoder::DecodeMode`

**Problema:** El módulo core depende de cli — violación de dirección de dependencias.

**Solución:**
1. Definir `DecodeMode` en `core/decoder/` (o `shared/`)
2. `cli/decoder.rs` importa desde core en vez de al revés
3. Asegurar que `DecodeMode` tenga `#[derive(Clone, Copy, PartialEq, Eq)]`

---

## Paso 8: Verificación final
1. `cargo test -p burpi` — todos los tests pasan
2. `cargo clippy -p burpi --all-targets` — 0 warnings
3. Verificar que el binary compila: `cargo build -p burpi`
4. Contar líneas totales para verificar reducción

---

## Archivos a crear/modificar

### Nuevos:
- `src/shared/http_client.rs` — HttpClient unificado
- `src/shared/text_utils.rs` — extract_context()
- `src/shared/test_utils.rs` — make_finding(), make_request(), make_response()
- `src/shared/http_parser.rs` — parse_request(), parse_response()
- `src/output/scan_display.rs` — scan output functions
- `src/output/finding_display.rs` — finding output functions
- `src/output/flow_display.rs` — HTTP flow output functions
- `src/output/intruder_display.rs` — intruder output functions
- `src/output/messages.rs` — generic message functions + helpers

### Modificados:
- `src/shared/mod.rs` — declarar nuevos módulos
- `src/output/mod.rs` — declarar nuevos módulos + re-exports
- `src/core/repeater/sender.rs` — delegar a SharedHttpClient
- `src/core/intruder/sender.rs` — eliminar (o delegar)
- `src/core/intruder/result_analyzer.rs` — importar Severity del scanner
- `src/core/scanner/checks/xss.rs` — usar extract_context()
- `src/core/scanner/checks/info_disc.rs` — usar extract_context()
- `src/core/decoder/encodings.rs` — mover DecodeMode a core
- `src/cli/decoder.rs` — importar DecodeMode desde core
- `src/output/terminal.rs` — re-exportar submódulos
- `src/shared/http_types.rs` — extraer parsing a http_parser.rs
- ~8 archivos con make_finding() — importar desde test_utils
