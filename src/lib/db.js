// Candela App - "base de datos" en memoria. Se reinicia con POST /api/lab/reset o reiniciando el proceso.
const crypto = require('crypto');

const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
const rnd = (n = 12) => crypto.randomBytes(n).toString('hex');

let db;

// ------------------------------------------------------------------ Nombres aleatorios (estables por instalación)
// Se derivan de FLAG_SEED: cada despliegue tiene clientes distintos, pero no cambian al reiniciar el lab.
const NOMBRES = ['Lucía', 'Andrés', 'Camila', 'Diego', 'Fernanda', 'Joaquín', 'Daniela', 'Sebastián', 'Mariana', 'Rodrigo',
  'Ximena', 'Gonzalo', 'Renata', 'Álvaro', 'Paola', 'Luis', 'Natalia', 'Bruno', 'Carla', 'Martín', 'Gabriela', 'Héctor',
  'Sofía', 'Ricardo', 'Isabel', 'Emilio', 'Milagros', 'César', 'Antonella', 'Jorge', 'Rocío', 'Fabián', 'Claudia', 'Iván'];
const APELLIDOS = ['Mendoza', 'Huamán', 'Torres', 'Salazar', 'Chávez', 'Vargas', 'Castillo', 'Flores', 'Ramírez', 'Paredes',
  'Gutiérrez', 'Cárdenas', 'Medina', 'Espinoza', 'Ríos', 'Navarro', 'Soto', 'Delgado', 'Aguilar', 'Benites', 'Calderón',
  'Mamani', 'Zevallos', 'Villanueva', 'Palacios', 'Arana', 'Cornejo', 'León', 'Ugarte', 'Montoya', 'Pinedo', 'Rivas'];
const SEED = process.env.FLAG_SEED || 'candela-dev-seed';
function rng(label) {
  let i = 0;
  return () => crypto.createHmac('sha256', SEED).update(label + ':' + i++).digest().readUInt32BE(0) / 2 ** 32;
}
const pick = (r, arr) => arr[Math.floor(r() * arr.length)];
const ascii = (s) => s.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
const DOMINIOS = ['correo.pe', 'gmail.com', 'outlook.com', 'hotmail.com', 'yahoo.com'];
function persona(label, taken) {
  const r = rng(label);
  for (;;) {
    const n = pick(r, NOMBRES), a1 = pick(r, APELLIDOS), a2 = pick(r, APELLIDOS);
    const username = ascii(n) + '.' + ascii(a1);
    if (a1 === a2 || taken.has(username) || taken.has(n)) continue;
    taken.add(username); taken.add(n);
    return {
      fullName: `${n} ${a1} ${a2}`,
      username,
      email: `${ascii(n)}.${ascii(a1)}${Math.floor(r() * 90 + 10)}@${pick(r, DOMINIOS)}`,
      phone: `+51 9${Math.floor(r() * 90 + 10)} ${Math.floor(r() * 900 + 100)} ${Math.floor(r() * 900 + 100)}`,
      documentNumber: String(Math.floor(r() * 9e7 + 1e7)),
      r,
    };
  }
}

function seed() {
  const taken = new Set(['valentina', 'mateo', 'admin', 'pentester', 'Valentina', 'Mateo']);
  const yo = persona('pentester', taken);
  db = {
    users: [
      { id: 1, username: 'admin', password: sha256(rnd()), role: 'admin', fullName: 'Administrador Candela', email: 'admin@candela.bank', phone: '+51 900 000 001', documentNumber: '00000001', pinHash: sha256('9081'), kycStatus: 'VERIFIED', accountTier: 'staff', dailyTransferLimit: 1000000, mfaEnabled: true, isVerified: true, createdAt: '2019-01-10' },
      { id: 2, username: 'valentina', password: sha256(rnd()), role: 'customer', fullName: 'Valentina Rojas', email: 'valentina.rojas@correo.pe', phone: '+51 987 654 321', documentNumber: '45879632', pinHash: sha256('4821'), kycStatus: 'PENDING', accountTier: 'gold', dailyTransferLimit: 20000, mfaEnabled: false, isVerified: true, internalRiskNotes: 'VIP. Ver código interno en flag del reto BOPLA', createdAt: '2021-03-22' },
      { id: 3, username: 'pentester', password: sha256('Pentester123!'), role: 'customer', fullName: yo.fullName, email: yo.email, phone: yo.phone, documentNumber: yo.documentNumber, pinHash: sha256('1234'), kycStatus: 'PENDING', accountTier: 'basic', dailyTransferLimit: 5000, mfaEnabled: true, isVerified: true, createdAt: '2024-06-01' },
      { id: 4, username: 'mateo', password: sha256(rnd()), role: 'customer', fullName: 'Mateo Quispe', email: 'mateo.q@correo.pe', phone: '+51 955 444 333', documentNumber: '41236587', pinHash: sha256('7310'), kycStatus: 'VERIFIED', accountTier: 'basic', dailyTransferLimit: 5000, mfaEnabled: false, isVerified: true, createdAt: '2022-09-15' },
    ],
    accounts: [
      { id: 1001, number: 'CA-1001', ownerId: 1, type: 'Cuenta Corriente', currency: 'PEN', balance: 999999.0, nickname: 'Tesorería' },
      { id: 1002, number: 'CA-1002', ownerId: 2, type: 'Cuenta Sueldo', currency: 'PEN', balance: 85230.5, nickname: 'Ahorros Valentina' },
      { id: 1003, number: 'CA-1003', ownerId: 3, type: 'Cuenta Ahorros', currency: 'PEN', balance: 12000.0, nickname: 'Mi cuenta' },
      { id: 1004, number: 'CA-1004', ownerId: 4, type: 'Cuenta Ahorros', currency: 'PEN', balance: 15420.75, nickname: 'Mateo personal' },
    ],
    cards: [
      { id: 501, accountId: 1002, ownerId: 2, pan: '4557 8800 1234 0042', pin: '4821', status: 'ACTIVE' },
      { id: 502, accountId: 1003, ownerId: 3, pan: '4557 8800 5555 0099', pin: '1234', status: 'ACTIVE' },
      { id: 503, accountId: 1004, ownerId: 4, pan: '4557 8800 7777 0017', pin: '7310', status: 'ACTIVE' },
    ],
    transactions: [
      { id: 1, accountId: 1002, date: '2026-12-01', description: 'Abono de sueldo', amount: 9800.0, memo: 'Planilla noviembre' },
      { id: 2, accountId: 1002, date: '2026-12-03', description: 'Pago tarjeta', amount: -1200.0, memo: 'Visa' },
      { id: 3, accountId: 1003, date: '2026-12-02', description: 'Depósito inicial', amount: 2500.0, memo: 'Bienvenida' },
      { id: 4, accountId: 1004, date: '2026-12-05', description: 'Transferencia recibida', amount: 300.0, memo: 'Almuerzo' },
    ],
    beneficiaries: [],
    coupons: [{ code: 'BIENVENIDA500', amount: 500, singleUse: true, redeemedBy: [] }],
    referrals: [],
    otps: {},
    resetTokens: {},
    kyc: [],
    nextIds: { user: 5, account: 1005, tx: 5 },
  };
  // Clientes adicionales (BOLA, enumeración, exportaciones, GraphQL...): id 5..16, cuentas CA-1005..CA-1016
  const TIPOS = ['Cuenta Ahorros', 'Cuenta Sueldo', 'Cuenta Corriente', 'Cuenta Ahorros', 'Cuenta CTS'];
  const TIERS = ['basic', 'basic', 'basic', 'gold', 'platinum'];
  const COMERCIOS = ['Plaza Vea', 'Tottus', 'Wong', 'Rappi', 'Uber', 'Netflix', 'Inkafarma', 'Mifarma', 'Cineplanet', 'Spotify', 'Sodimac', 'Repsol', 'Starbucks', 'Saga Falabella', 'Ripley', 'PedidosYa'];
  for (let k = 0; k < 12; k++) {
    const p = persona('cliente-' + k, taken);
    const r = p.r;
    const id = 5 + k, acc = 1005 + k;
    db.users.push({ id, username: p.username, password: sha256(rnd()), role: 'customer', fullName: p.fullName, email: p.email, phone: p.phone,
      documentNumber: p.documentNumber, pinHash: sha256(String(Math.floor(r() * 9000 + 1000))), kycStatus: r() < 0.6 ? 'VERIFIED' : 'PENDING',
      accountTier: pick(r, TIERS), dailyTransferLimit: pick(r, [3000, 5000, 5000, 10000, 20000]), mfaEnabled: r() < 0.4, isVerified: r() < 0.85,
      createdAt: `20${18 + Math.floor(r() * 8)}-${String(1 + Math.floor(r() * 12)).padStart(2, '0')}-${String(1 + Math.floor(r() * 28)).padStart(2, '0')}` });
    db.accounts.push({ id: acc, number: 'CA-' + acc, ownerId: id, type: pick(r, TIPOS), currency: r() < 0.15 ? 'USD' : 'PEN',
      balance: Math.round(r() * 6000000) / 100, nickname: pick(r, ['Principal', 'Ahorros', 'Sueldo', 'Viajes', 'Emergencias', 'Casa']) });
    if (r() < 0.6) {
      const pin = String(Math.floor(r() * 9000 + 1000));
      db.cards.push({ id: 504 + k, accountId: acc, ownerId: id, pan: `4557 88${String(Math.floor(r() * 90 + 10))} ${String(Math.floor(r() * 9000 + 1000))} ${String(Math.floor(r() * 9000 + 1000))}`, pin, status: r() < 0.9 ? 'ACTIVE' : 'BLOCKED' });
    }
  }
  const nAcc = db.accounts.length;
  const rt = rng('movimientos');
  for (let i = 5; i <= 160; i++) {
    const a = db.accounts[i % nAcc];
    const abono = rt() < 0.18;
    db.transactions.push({ id: i, accountId: a.id, date: '2026-11-' + String((i % 28) + 1).padStart(2, '0'),
      description: abono ? pick(rt, ['Abono de sueldo', 'Transferencia recibida', 'Depósito en agente', 'Devolución']) : pick(rt, COMERCIOS) + ' · Consumo POS #' + i,
      amount: abono ? Math.round(rt() * 400000) / 100 : -Math.round(rt() * 30000) / 100, memo: '' });
  }
  db.nextIds = { user: 5 + 12, account: 1005 + 12, tx: 161 };
}
seed();

module.exports = {
  get db() { return db; },
  reset: seed,
  sha256,
  rnd,
  userById: (id) => db.users.find((u) => u.id === Number(id)),
  userByName: (n) => db.users.find((u) => u.username === n),
  accountsOf: (uid) => db.accounts.filter((a) => a.ownerId === Number(uid)),
  accountByNumber: (n) => db.accounts.find((a) => a.number === n || a.id === Number(n)),
  addTx(accountId, description, amount, memo = '') {
    const t = { id: db.nextIds.tx++, accountId, date: new Date().toISOString().slice(0, 10), description, amount, memo };
    db.transactions.push(t);
    return t;
  },
  createUser(fields) {
    const u = { id: db.nextIds.user++, role: 'customer', kycStatus: 'PENDING', accountTier: 'basic', dailyTransferLimit: 5000, mfaEnabled: false, isVerified: false, createdAt: new Date().toISOString().slice(0, 10), ...fields };
    db.users.push(u);
    const a = { id: db.nextIds.account, number: 'CA-' + db.nextIds.account, ownerId: u.id, type: 'Cuenta Ahorros', currency: 'PEN', balance: 0, nickname: 'Cuenta nueva' };
    db.nextIds.account++;
    db.accounts.push(a);
    return u;
  },
  publicUser(u) {
    if (!u) return null;
    const { password, pinHash, ...rest } = u;
    return rest;
  },
};
