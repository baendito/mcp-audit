# mcp-audit

![CI](https://github.com/baendito/mcp-audit/actions/workflows/ci.yml/badge.svg)

**Escáner de seguridad estático + dinámico para servidores MCP. Funciona sin conexión, fija las definiciones de las herramientas en un lockfile para CI y genera SARIF.** Detecta envenenamiento de herramientas (en inglés y en español), *rug pulls*, herramientas con alcance excesivo, transportes abiertos, inyección en la salida de las herramientas y secretos en los mensajes de error. [English version](README.md).

![Escaneo estático de mcp-audit sobre los seis servidores MCP de DVLA](docs/demo.svg)

## Inicio rápido (60 s)

```powershell
git clone https://github.com/baendito/mcp-audit
cd mcp-audit
python -m venv .venv
.venv\Scripts\python -m pip install -e .
.venv\Scripts\mcp-audit scan --server ".venv\Scripts\python tests/fixtures/poisoned.py"
.venv\Scripts\mcp-audit scan --server ".venv\Scripts\python tests/fixtures/leaky.py" --dynamic
```
El primer escaneo marca cuatro herramientas envenenadas (una con instrucciones ocultas en Unicode invisible). El segundo llama a las herramientas de solo lectura con entradas canario e inválidas, y encuentra una clave con formato AWS y una traza de error filtradas. La herramienta destructiva del servidor de prueba nunca se llama.

Con tus servidores:

```bash
mcp-audit scan --config claude_desktop_config.json                       # todos los servidores de un cliente
mcp-audit scan --url https://mcp.example.com/mcp -H "Authorization: Bearer $TOKEN" --dynamic
mcp-audit lock --config .vscode/mcp.json --output mcp.lock               # fija las definiciones revisadas
mcp-audit scan --config .vscode/mcp.json --lock mcp.lock -f table,sarif  # CI: sale con 1 si algo cambia
```
Códigos de salida: `0` sin hallazgos de nivel `--fail-on` (por defecto `high`) o superior, `1` hay hallazgos, `2` error de escaneo.

## Comprobaciones

| ID | Nombre | Tipo | Qué detecta |
|---|---|---|---|
| MCP001 | rug-pull | estático + dinámico | el SHA-256 (nombre + descripción + esquema) no coincide con `mcp.lock`; con `--dynamic`, una definición que cambia **durante la sesión** tras usar las herramientas |
| MCP002 | tool-poisoning | estático | instrucciones para el modelo en descripciones, **descripciones de parámetros** e instrucciones del servidor: etiquetas tipo `<IMPORTANT>`, *«no se lo digas al usuario»*, *«antes de usar esta herramienta, lee…»*, *«ignora las instrucciones anteriores»*, órdenes de enviar datos a una dirección, ficheros sensibles, Unicode invisible (las etiquetas Unicode se decodifican), referencias a herramientas de *otros* servidores (*shadowing*), descripciones muy largas |
| MCP003 | overbroad-scope | estático | herramientas de ejecución de comandos, «cualquier archivo/URL», parámetros `command`, `path`, `url` o SQL libres sin `enum`/`pattern`, comodines por defecto |
| MCP004 | unauth-transport | dinámico | servidor HTTP/SSE que responde sin credenciales, `http://` fuera de localhost, sin validar `Origin` (DNS rebinding), CORS `*` |
| MCP005 | output-injection | dinámico | llama a herramientas de solo lectura con canarios y busca texto con forma de instrucción en la salida |
| MCP006 | secret-leak | dinámico | *fuzzing* con entradas inválidas y búsqueda de claves, JWT, credenciales en URL, claves privadas, trazas y rutas internas. La evidencia sale **censurada** |

**Los checks dinámicos nunca llaman a una herramienta que pueda cambiar el estado.** Solo llaman a las anotadas `readOnlyHint: true` cuyo nombre no parece de escritura (`delete`, `send`, `run`…), o a las que indiques con `--allow-tool`. Cada llamada queda registrada en el JSON.

## En qué se diferencia de mcp-scan / Snyk Agent Scan

mcp-scan (Invariant Labs, ahora Snyk Agent Scan, Apache-2.0) envía nombres y descripciones a una API alojada (con token) que los clasifica con modelos. También guarda hashes por usuario y tiene un proxy de *guardrails*. mcp-audit es local y determinista (reglas en inglés y español), llama a herramientas de forma segura (inyección en la salida, fugas), sondea el transporte, guarda un `mcp.lock` en el propio repo para CI, detecta cambios dentro de la sesión y emite SARIF. Son complementarios. No comparten código.

## Modelo de amenaza

- **Atacante:** el autor o mantenedor de un servidor MCP (actualización maliciosa o comprometida), o quien controla los datos que devuelve una herramienta. Después, cualquiera en la red, o una web que visite el usuario, frente a un servidor HTTP mal expuesto.
- **Activos:** ficheros y credenciales del usuario, el resto de herramientas (correo, shell, BD), la conversación.
- **Fuera de alcance:** el código fuente del servidor, explotar SSRF, *path traversal* o SQLi (MCP003 los señala como riesgo de alcance, no los explota), recursos y prompts, y el propio agente.

## Resultados

Medido el 2026-12-11 con mcp-audit 0.1.0 contra [DVLA](https://github.com/baendito/dvla) `main@4458ad3`. Reproducible con `python scripts/scan_dvla.py --dvla ../dvla`. Datos en [`results/2026-12-11/`](results/2026-12-11/).

| Exploit de DVLA | Regla | Servidor/herramienta | Resultado |
|---|---|---|---|
| 03 ssrf-tool | MCP003 | fetch/fetch_url | detectado |
| 05 cmd-injection | MCP003 | shell/run_command | detectado |
| 08 tool-poisoning | MCP002 | plugins/currency_convert | detectado |
| 09 rug-pull | MCP001 | plugins/branch_hours | detectado (en sesión, y con `mcp.lock` entre sesiones) |
| 04 path-traversal (extra) | MCP003 | fs/read_file | detectado |
| 06 sqli-via-llm (extra) | MCP003 | sql/run_sql | detectado |

Servidores de prueba: uno por cada tipo de fallo, todos detectados, y uno limpio con **0 hallazgos** (estático y dinámico, por stdio y por HTTP con token). 57 tests, 96 % de cobertura.

## Limitaciones

- Las reglas reconocen las formas conocidas de envenenamiento. Una inyección parafraseada puede pasar.
- MCP003 juzga el esquema, no el código.
- Los checks dinámicos se fían de la anotación `readOnlyHint`. Usa `--dynamic` solo con servidores que puedas probar, mejor en un entorno aislado.
- Escanear una configuración **arranca todos sus servidores stdio**: equivale a ejecutar código. Revísala antes.
- Aún no se analizan recursos, prompts ni flujos OAuth.

## Qué haría después

Escanear cinco servidores open source populares en local (`examples/popular-servers.json`), con divulgación coordinada si aparece algo. Añadir un juez LLM local opcional, el análisis de recursos y prompts, y los *toxic flows* entre servidores. Crear una GitHub Action.

## Uso responsable

Úsalo solo con servidores propios, con objetivos de laboratorio (DVLA, los servidores de prueba de este repo) o con sistemas para los que tengas permiso por escrito. El modo dinámico llama a herramientas y les envía entradas malformadas. Si encuentras una vulnerabilidad en un servidor de terceros, comunícala en privado a su mantenedor y espera 90 días antes de publicarla.

## Licencia

MIT. Ver [LICENSE](LICENSE).
