// Parser JSON "first-key-wins" usado por el VALIDADOR de transferencias rápidas.
// JSON.parse (usado por el EJECUTOR) se queda con la ÚLTIMA clave duplicada => discrepancia de interoperabilidad.
function parse(text) {
  let i = 0;
  const ws = () => { while (/\s/.test(text[i])) i++; };
  const err = (m) => { throw new SyntaxError(m + ' en posición ' + i); };
  function value() {
    ws();
    const c = text[i];
    if (c === '{') return obj();
    if (c === '[') return arr();
    if (c === '"') return str();
    if (text.startsWith('true', i)) { i += 4; return true; }
    if (text.startsWith('false', i)) { i += 5; return false; }
    if (text.startsWith('null', i)) { i += 4; return null; }
    const m = /^-?\d+(\.\d+)?([eE][+-]?\d+)?/.exec(text.slice(i));
    if (!m) err('Token inesperado');
    i += m[0].length;
    return Number(m[0]);
  }
  function str() {
    i++;
    let s = '';
    while (text[i] !== '"') {
      if (i >= text.length) err('String sin cerrar');
      if (text[i] === '\\') {
        const n = text[i + 1];
        if (n === 'u') { s += String.fromCharCode(parseInt(text.slice(i + 2, i + 6), 16)); i += 6; continue; }
        s += { n: '\n', t: '\t', r: '\r', b: '\b', f: '\f' }[n] || n;
        i += 2;
        continue;
      }
      s += text[i++];
    }
    i++;
    return s;
  }
  function obj() {
    i++;
    const o = {};
    ws();
    if (text[i] === '}') { i++; return o; }
    for (;;) {
      ws();
      const k = str();
      ws();
      if (text[i++] !== ':') err('Se esperaba :');
      const v = value();
      if (!Object.prototype.hasOwnProperty.call(o, k)) o[k] = v; // first wins
      ws();
      if (text[i] === ',') { i++; continue; }
      if (text[i] === '}') { i++; return o; }
      err('Se esperaba , o }');
    }
  }
  function arr() {
    i++;
    const a = [];
    ws();
    if (text[i] === ']') { i++; return a; }
    for (;;) {
      a.push(value());
      ws();
      if (text[i] === ',') { i++; continue; }
      if (text[i] === ']') { i++; return a; }
      err('Se esperaba , o ]');
    }
  }
  const v = value();
  return v;
}
module.exports = { parse };
