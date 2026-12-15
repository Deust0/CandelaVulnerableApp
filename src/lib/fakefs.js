// Sistema de archivos "falso" (sandbox). Las vulnerabilidades de lectura de archivos (XXE, kid traversal)
// leen SOLO dentro de ./fakefs para que el laboratorio sea seguro incluso desplegado.
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..', 'fakefs');

function resolve(p) {
  // Normaliza como si fuera una ruta absoluta de Linux y la "monta" dentro de ROOT
  const norm = path.posix.normalize('/' + String(p).replace(/\\/g, '/'));
  return path.join(ROOT, norm);
}

module.exports = {
  ROOT,
  resolve,
  read(p) {
    const real = resolve(p);
    if (!fs.existsSync(real) || fs.statSync(real).isDirectory()) {
      const e = new Error(`ENOENT: no such file or directory, open '${path.posix.normalize('/' + p)}'`);
      e.code = 'ENOENT';
      throw e;
    }
    return fs.readFileSync(real, 'utf8');
  },
  write(p, content) {
    const real = resolve(p);
    fs.mkdirSync(path.dirname(real), { recursive: true });
    fs.writeFileSync(real, content);
  },
};
