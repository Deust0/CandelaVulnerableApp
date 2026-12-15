// Candela App - "base de datos" en memoria. Se reinicia con POST /api/lab/reset o reiniciando el proceso.
const crypto = require('crypto');

const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');
const rnd = (n = 12) => crypto.randomBytes(n).toString('hex');

let db;

function seed() {
  db = {
    users: [
      { id: 1, username: 'admin', password: sha256(rnd()), role: 'admin', fullName: 'Administrador Candela', email: 'admin@candela.bank', phone: '+51 900 000 001', documentNumber: '00000001', pinHash: sha256('9081'), kycStatus: 'VERIFIED', accountTier: 'staff', dailyTransferLimit: 1000000, mfaEnabled: true, isVerified: true, createdAt: '2019-01-10' },
      { id: 2, username: 'valentina', password: sha256(rnd()), role: 'customer', fullName: 'Valentina Rojas', email: 'valentina.rojas@correo.pe', phone: '+51 987 654 321', documentNumber: '45879632', pinHash: sha256('4821'), kycStatus: 'PENDING', accountTier: 'gold', dailyTransferLimit: 20000, mfaEnabled: false, isVerified: true, internalRiskNotes: 'VIP. Ver código interno en flag del reto BOPLA', createdAt: '2021-03-22' },
      { id: 3, username: 'pentester', password: sha256('Pentester123!'), role: 'customer', fullName: 'Pentester Candela', email: 'pentester@candela.lab', phone: '+51 911 111 111', documentNumber: '70000003', pinHash: sha256('1234'), kycStatus: 'PENDING', accountTier: 'basic', dailyTransferLimit: 5000, mfaEnabled: true, isVerified: true, createdAt: '2024-06-01' },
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
  for (let i = 5; i <= 60; i++) {
    db.transactions.push({ id: i, accountId: 1000 + (i % 4) + 1, date: '2026-11-' + String((i % 28) + 1).padStart(2, '0'), description: 'Consumo POS #' + i, amount: -Math.round(Math.random() * 30000) / 100, memo: '' });
  }
  db.nextIds.tx = 61;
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
