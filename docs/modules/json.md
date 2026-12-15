# 🔀 Interoperabilidad JSON (parser differentials)

En arquitecturas bancarias el mismo JSON pasa por varios componentes: WAF → API Gateway → microservicio validador → core. Si **dos parsers interpretan distinto el mismo documento**, el validador aprueba una cosa y el ejecutor hace otra.

**Dónde:** **Transferencias → Transferencia inmediata** → `POST /api/v1/transfers/quick` (límite S/ 1,000).
- **Validador** ("gateway"): parser propio *first-key-wins* + `parseInt(amount)`
- **Ejecutor** ("core"): `JSON.parse` (*last-key-wins*) + `Number(amount)`

La respuesta incluye `validatorSaw` y `executorSaw` para que veas la diferencia.

### <a id="json-dup-keys"></a>Claves duplicadas ★★★
<details><summary>🧭 Ruta de explotación</summary>

1. Envía una transferencia rápida normal y mándala a Repeater.
2. Duplica la clave `amount`:
   ```json
   {"fromAccount":"CA-1003","toAccount":"CA-1004","amount":"10","amount":"1200"}
   ```
3. El validador ve `10` (primera clave) ✅ y el ejecutor transfiere `1200` (última clave) → flag.

</details>

**Remediación y buenas prácticas:** Rechaza JSON con claves duplicadas (usa parsers estrictos o valida con un esquema que lo detecte). Parsea **una sola vez** en el borde y pasa el objeto ya validado a los demás componentes, en vez de reenviar el texto crudo a servicios con parsers distintos (uno toma la primera clave y otro la última).

### <a id="json-number-parse"></a>Discrepancia numérica ★★★
<details><summary>🧭 Ruta de explotación</summary>

1. `parseInt("1.1e3") = 1` y `Number("1.1e3") = 1100`.
2. Envía:
   ```json
   {"fromAccount":"CA-1003","toAccount":"CA-1004","amount":"1.1e3"}
   ```
3. Otras representaciones para probar: `"2e3"`, `"0x7D0"` (Number acepta hex en strings), `"1200abc"` (parseInt=1200, Number=NaN), `" 1200"`, `1e309` (Infinity), `9007199254740993` (pérdida de precisión), `-0`.

</details>

**Remediación y buenas prácticas:** Valida los montos con un esquema estricto: tipo, rango, número máximo de decimales y rechazo de notaciones ambiguas (exponentes, enteros fuera del rango seguro, strings numéricos). Usa la misma representación decimal (por ejemplo, céntimos enteros o `BigDecimal`) en todos los servicios para que la validación y la ejecución vean el mismo número.

### Otras diferencias a probar en auditorías (ver checklist)
| Técnica | Ejemplo |
|---|---|
| Duplicados con escape unicode | `{"role":"user","role":"admin"}` |
| Caracteres que algunos parsers truncan | `{"role":"user","role\ud800":"admin"}`, `"role\u0000"` |
| Comentarios / comas finales (JSON5) | `{"amount":10 /*,"amount":9999*/}` |
| Content-Type confusion | `application/json` vs `text/plain` vs `application/x-www-form-urlencoded` |
| Precisión de enteros grandes | `{"id": 9007199254740993}` → algunos parsers lo leen como ...992 |
| Arrays vs escalares | `{"to":["CA-1004","CA-1002"]}` |
| Type juggling | `{"amount":true}`, `{"amount":[1000]}`, `{"amount":{"$gt":0}}` (NoSQL) |

**Remediación:** un solo parser y una sola representación canónica (parsear una vez y pasar el objeto, no el texto); rechazar claves duplicadas (*strict mode*); validar tipos con esquema (JSON Schema `type: number`); que el validador y el ejecutor compartan la misma librería.
