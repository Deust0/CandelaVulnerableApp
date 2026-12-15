// SSTI (Nunjucks), XXE (importación ISO 20022 pain.001) y Deserialización insegura (node-serialize)
const express = require('express');
const nunjucks = require('nunjucks');
const serialize = require('node-serialize');
const { XMLParser } = require('fast-xml-parser');
const store = require('../lib/db');
const ch = require('../lib/challenges');
const fakefs = require('../lib/fakefs');
const { requireAuth } = require('../lib/auth');

process.env.CANDELA_SSTI_FLAG = ch.flagFor('ssti-rce');
process.env.CANDELA_DESER_FLAG = ch.flagFor('deser-rce');
fakefs.write('/etc/candela/flag.txt', ch.flagFor('xxe-file') + '\n');
fakefs.write('/etc/passwd', 'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\ncandela:x:1000:1000:Candela Core,,,:/home/candela:/bin/bash\npostgres:x:999:999::/var/lib/postgresql:/bin/bash\n');
fakefs.write('/etc/hostname', 'candela-core-prod-01\n');
fakefs.write('/app/config/application.yml', 'core:\n  host: 10.0.3.12\n  user: core\n  password: Cnd3l4-C0r3!\nfeatures:\n  bulkImport: true\n');

const env = new nunjucks.Environment(null, { autoescape: false });

module.exports = function (app) {
  // ---------------------------------------------------------------- SSTI
  app.post('/api/v1/notifications/template', requireAuth, (req, res) => {
    const tpl = String((req.body || {}).template || '');
    // "WAF" de palabras: sensible a mayúsculas y solo texto literal
    const blocked = ['process', 'require', 'child_process', 'mainModule', 'execSync'].find((w) => tpl.includes(w));
    if (blocked) return res.status(400).json({ error: `Plantilla rechazada por política de seguridad (palabra prohibida: ${blocked})` });
    const acc = store.accountsOf(req.user.id)[0];
    let out;
    try {
      out = env.renderString(tpl, { name: req.user.fullName, balance: acc ? acc.balance.toFixed(2) : '0.00', bank: { name: 'Banco Candela', support: '0800-CANDELA' } });
    } catch (e) {
      return res.status(400).json({ error: 'Error de plantilla', detail: e.message });
    }
    const r = { preview: out };
    if (/\{\{|\{%/.test(tpl) && out !== tpl && /\{\{\s*[\d\s*+\-/]+\}\}/.test(tpl)) r.flag = ch.solve('ssti-detect');
    if (out.includes(process.env.CANDELA_SSTI_FLAG)) r.flag = ch.solve('ssti-rce');
    store.userById(req.user.id).notificationTemplate = tpl;
    res.json(r);
  });

  // ---------------------------------------------------------------- XXE
  const xmlBody = express.text({ type: ['application/xml', 'text/xml', 'text/plain'], limit: '200kb' });
  app.post('/api/v1/transfers/bulk-import', requireAuth, xmlBody, async (req, res) => {
    let xml = typeof req.body === 'string' ? req.body : '';
    if (!xml.trim().startsWith('<')) return res.status(415).json({ error: 'Envía XML pain.001 con Content-Type: application/xml' });
    // "Protección": bloquea el esquema file:// en minúsculas
    if (/file:\/\//.test(xml)) return res.status(400).json({ error: 'Entidades externas con file:// no están permitidas' });
    const entities = {};
    const dt = /<!DOCTYPE\s+[\w:]+\s*\[([\s\S]*?)\]\s*>/i.exec(xml);
    if (dt) {
      const re = /<!ENTITY\s+([\w.-]+)\s+(?:SYSTEM\s+["']([^"']+)["']|["']([^"']*)["'])\s*>/gi;
      let m;
      while ((m = re.exec(dt[1]))) {
        const [, name, sys, val] = m;
        if (val !== undefined) entities[name] = val;
        else entities[name] = await loadExternal(sys);
      }
      xml = xml.replace(dt[0], '');
    }
    const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;');
    xml = xml.replace(/&([\w.-]+);/g, (all, n) => (n in entities ? esc(entities[n]) : all));
    let doc;
    try {
      doc = new XMLParser({ ignoreAttributes: false, parseTagValue: false }).parse(xml);
    } catch (e) {
      return res.status(400).json({ error: 'XML inválido: ' + e.message });
    }
    const root = doc.Document || doc;
    const init = root.CstmrCdtTrfInitn || {};
    let txs = (init.PmtInf || {}).CdtTrfTxInf || [];
    if (!Array.isArray(txs)) txs = [txs];
    const preview = [];
    for (const t of txs) {
      const amt = t.Amt;
      // Error-based: el valor inválido se refleja en el mensaje de error
      if (!/^\d+(\.\d{1,2})?$/.test(String(amt).trim())) return finish(res, { error: `Monto inválido en la línea ${preview.length + 1}: '${amt}'` }, 400);
      preview.push({ beneficiary: t.Cdtr && t.Cdtr.Nm, account: t.CdtrAcct, amount: Number(amt), reference: t.RmtInf });
    }
    finish(res, { msgId: (init.GrpHdr || {}).MsgId, dryRun: true, count: preview.length, preview });
  });

  function finish(res, body, status = 200) {
    const s = JSON.stringify(body);
    if (s.includes(ch.flagFor('xxe-file'))) body.flag = ch.solve('xxe-file');
    if (s.includes('CORE-VAULT')) body.flag = ch.solve('xxe-ssrf');
    res.status(status).json(body);
  }

  async function loadExternal(uri) {
    try {
      if (/^file:/i.test(uri)) return fakefs.read(decodeURIComponent(uri.replace(/^file:(\/\/)?/i, '')));
      if (/^https?:/i.test(uri)) {
        const r = await fetch(uri, { signal: AbortSignal.timeout(4000) });
        return await r.text();
      }
      return '';
    } catch (e) {
      return '[error al resolver entidad: ' + e.message + ']';
    }
  }

  // ---------------------------------------------------------------- Deserialización insegura
  app.post('/api/v1/preferences/theme', requireAuth, (req, res) => {
    const { theme = 'claro', lang = 'es' } = req.body || {};
    const cookie = Buffer.from(serialize.serialize({ theme: String(theme), lang: String(lang), savedAt: new Date().toISOString() })).toString('base64');
    res.cookie('candela_prefs', cookie, { httpOnly: false, sameSite: 'lax' });
    res.json({ message: 'Preferencias guardadas en cookie candela_prefs', cookie });
  });
  app.get('/api/v1/preferences/theme', (req, res) => {
    const c = req.cookies.candela_prefs;
    if (!c) return res.json({ theme: 'claro', lang: 'es', source: 'default' });
    let obj;
    try {
      obj = serialize.unserialize(Buffer.from(c, 'base64').toString('utf8'));
    } catch (e) {
      return res.status(400).json({ error: 'Cookie de preferencias corrupta', detail: e.message });
    }
    const r = { theme: obj.theme, lang: obj.lang, savedAt: obj.savedAt, source: 'cookie' };
    if (JSON.stringify(r).includes(process.env.CANDELA_DESER_FLAG)) r.flag = ch.solve('deser-rce');
    res.json(r);
  });
};
