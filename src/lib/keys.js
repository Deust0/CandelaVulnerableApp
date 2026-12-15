// Llaves del laboratorio: se generan una vez y se guardan en data/keys.json
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const fakefs = require('./fakefs');

const FILE = path.join(__dirname, '..', '..', 'data', 'keys.json');

function gen() {
  const mk = () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    return {
      publicPem: publicKey.export({ type: 'spki', format: 'pem' }),
      privatePem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    };
  };
  return { jwt: mk(), enc: mk(), idp: mk(), ticketAes: crypto.randomBytes(32).toString('hex') };
}

let k;
if (fs.existsSync(FILE)) k = JSON.parse(fs.readFileSync(FILE, 'utf8'));
else {
  k = gen();
  fs.mkdirSync(path.dirname(FILE), { recursive: true });
  fs.writeFileSync(FILE, JSON.stringify(k, null, 2));
}

const jwkOf = (pem, kid, use) => ({ ...crypto.createPublicKey(pem).export({ format: 'jwk' }), kid, use, alg: use === 'enc' ? 'RSA-OAEP-256' : 'RS256' });

// Archivos visibles en el fakefs (para kid traversal / XXE)
fakefs.write('/app/keys/jwt-public.pem', k.jwt.publicPem);
fakefs.write('/app/keys/partner-2023.key', 'partner-legacy-hmac-2023\n');
fakefs.write('/dev/null', '');

module.exports = {
  jwt: { publicPem: k.jwt.publicPem, privatePem: k.jwt.privatePem, jwk: jwkOf(k.jwt.publicPem, 'candela-main', 'sig') },
  enc: { publicPem: k.enc.publicPem, privatePem: k.enc.privatePem, jwk: jwkOf(k.enc.publicPem, 'candela-enc-1', 'enc') },
  idp: { publicPem: k.idp.publicPem, privatePem: k.idp.privatePem, jwk: jwkOf(k.idp.publicPem, 'candela-id-1', 'sig') },
  ticketKey: Buffer.from(k.ticketAes, 'hex'),
};
