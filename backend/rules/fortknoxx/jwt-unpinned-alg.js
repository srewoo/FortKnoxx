const jwt = require('jsonwebtoken');
const { jwtVerify } = require('jose');

function badSync(token, key) {
  // ruleid: fortknoxx-jwt-unpinned-alg-jsonwebtoken
  return jwt.verify(token, key);
}

function badCallback(token, key, done) {
  // ruleid: fortknoxx-jwt-unpinned-alg-jsonwebtoken
  jwt.verify(token, key, (err, payload) => { done(err, payload); });
}

function badOptions(token, key) {
  // ruleid: fortknoxx-jwt-unpinned-alg-jsonwebtoken
  return jwt.verify(token, key, { audience: 'api' });
}

function good(token, key) {
  // ok: fortknoxx-jwt-unpinned-alg-jsonwebtoken
  return jwt.verify(token, key, { algorithms: ['RS256'], audience: 'api' });
}

function unrelatedVerify(sig, data) {
  // ok: fortknoxx-jwt-unpinned-alg-jsonwebtoken
  return crypto.verify(sig, data);
}

async function badJose(token, secret) {
  // ruleid: fortknoxx-jwt-unpinned-alg-jose
  return jwtVerify(token, secret, { issuer: 'me' });
}

async function goodJose(token, secret) {
  // ok: fortknoxx-jwt-unpinned-alg-jose
  return jwtVerify(token, secret, { algorithms: ['HS256'] });
}
