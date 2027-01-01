#!/usr/bin/env node
// Reference implementation of docs/CRYPTO-SPEC.md on top of Node's crypto
// (OpenSSL), used to produce and check tests/vectors/v1.json.
//
//   node scripts/vectors.mjs             verify the stored vectors (Node only)
//   node scripts/vectors.mjs --generate  rewrite them (needs dist/vault-core.wasm)
//
// HKDF-SHA-512 and AES-256-GCM here share no code with the Rust core, so a
// vector that both sides reproduce is checked by two implementations.
// Node 22 has no Argon2, so the Argon2id output `A` is computed once by the
// WASM module at generation time and stored; verification starts from it.
// The Argon2 implementation itself is checked against RFC 9106 in `cargo test`.

import assert from 'node:assert/strict';
import { createCipheriv, createDecipheriv, createHmac, hkdfSync } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const vectorFile = path.join(root, 'tests', 'vectors', 'v1.json');

const MASTER_LABEL = Buffer.from('personal-vault/v1/master', 'ascii');
const SNAPSHOT_LABEL = Buffer.from('personal-vault/v1/snapshot', 'ascii');
const HEADER_LEN = 96;
const BLOCK = 1024;

const hex = (bytes) => Buffer.from(bytes).toString('hex');
const unhex = (text) => Buffer.from(text, 'hex');
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };

// Spec section 2: NFC, then UTF-8.
const passwordBytes = (password) => Buffer.from(password.normalize('NFC'), 'utf8');

// Spec section 4.
function deriveMaster(a, secretKey) {
  assert.equal(a.length, 32);
  assert.equal(secretKey.length, 32);
  return createHmac('sha512', MASTER_LABEL).update(Buffer.concat([a, secretKey])).digest(); // HKDF-Extract
}
function deriveSnapshot(master, snapshotSalt) {
  const info = Buffer.concat([SNAPSHOT_LABEL, snapshotSalt]);
  // HKDF-Expand, first block only: 44 bytes fit in one SHA-512 output.
  const okm = createHmac('sha512', master).update(info).update(Buffer.from([1])).digest().subarray(0, 44);
  return { fileKey: okm.subarray(0, 32), nonce: okm.subarray(32, 44), info };
}

// Spec section 5.2.
function buildPayload(json) {
  const body = Buffer.from(json, 'utf8');
  const padded = Math.ceil((4 + body.length) / BLOCK) * BLOCK;
  return Buffer.concat([u32(body.length), body], padded);
}

// Spec section 5.
function buildHeader(v, ciphertextLen) {
  const header = Buffer.concat([
    Buffer.from('PVLT', 'ascii'), Buffer.from([1, 1, 0, 0]),
    unhex(v.vault_id), u64(v.revision),
    u32(v.argon_m_kib), u32(v.argon_t), u32(v.argon_p),
    unhex(v.kdf_salt), unhex(v.snapshot_salt), u32(ciphertextLen),
  ]);
  assert.equal(header.length, HEADER_LEN);
  return header;
}

function seal(v, a) {
  const master = deriveMaster(a, unhex(v.secret_key));
  const { fileKey, nonce } = deriveSnapshot(master, unhex(v.snapshot_salt));
  const payload = buildPayload(v.json);
  const header = buildHeader(v, payload.length);
  const cipher = createCipheriv('aes-256-gcm', fileKey, nonce);
  cipher.setAAD(header);
  const ciphertext = Buffer.concat([cipher.update(payload), cipher.final()]);
  return {
    master, fileKey, nonce,
    file: Buffer.concat([header, ciphertext, cipher.getAuthTag()]),
  };
}

function open(file, a, secretKey) {
  const header = file.subarray(0, HEADER_LEN);
  const n = header.readUInt32BE(92);
  assert.equal(file.length, HEADER_LEN + n + 16);
  const master = deriveMaster(a, secretKey);
  const { fileKey, nonce } = deriveSnapshot(master, header.subarray(60, 92));
  const decipher = createDecipheriv('aes-256-gcm', fileKey, nonce);
  decipher.setAAD(header);
  decipher.setAuthTag(file.subarray(HEADER_LEN + n));
  const payload = Buffer.concat([decipher.update(file.subarray(HEADER_LEN, HEADER_LEN + n)), decipher.final()]);
  const jsonLen = payload.readUInt32BE(0);
  assert.ok(4 + jsonLen <= payload.length);
  assert.ok(payload.subarray(4 + jsonLen).every((b) => b === 0));
  return payload.subarray(4, 4 + jsonLen).toString('utf8');
}

// Inputs. Synthetic test data only.
const seq = (start, len) => hex(Uint8Array.from({ length: len }, (_, i) => (start + i) & 0xff));
const INPUTS = [
  {
    name: 'default parameters, ASCII password',
    password: 'correct horse battery staple',
    secret_key: seq(0x00, 32), vault_id: seq(0xa0, 16), revision: 1,
    argon_m_kib: 65536, argon_t: 9, argon_p: 4,
    kdf_salt: seq(0x10, 16), snapshot_salt: seq(0x40, 32),
    json: '{"v":1,"entries":[]}',
  },
  {
    name: 'minimum parameters, password with diacritics given in decomposed form',
    // "Příliš žluťoučký kůň" with every accent as a separate combining mark;
    // NFC must turn it into the same bytes as the precomposed spelling.
    password: 'Příliš žluťoučký kůň'.normalize('NFD'),
    secret_key: seq(0xff - 31, 32), vault_id: seq(0x01, 16), revision: 4294967297,
    argon_m_kib: 32768, argon_t: 2, argon_p: 4,
    kdf_salt: seq(0x80, 16), snapshot_salt: seq(0xc0, 32),
    json: JSON.stringify({ v: 1, entries: [{ title: 'Testovací účet', secret: 'x'.repeat(1100) }] }),
  },
];

function argon2idFromWasm(password, salt, mKib, t, p) {
  const wasm = fs.readFileSync(path.join(root, 'dist', 'vault-core.wasm'));
  const x = new WebAssembly.Instance(new WebAssembly.Module(wasm), {}).exports;
  const put = (bytes) => {
    const ptr = x.alloc(bytes.length);
    new Uint8Array(x.memory.buffer, ptr, bytes.length).set(bytes);
    return ptr;
  };
  const out = x.alloc(32);
  const rc = x.argon2id_probe(put(password), password.length, put(salt), salt.length, mKib, t, p, out);
  assert.equal(rc, 0, 'argon2id_probe failed');
  return Buffer.from(new Uint8Array(x.memory.buffer, out, 32));
}

if (process.argv.includes('--generate')) {
  const vectors = INPUTS.map((v) => {
    const pw = passwordBytes(v.password);
    const a = argon2idFromWasm(pw, unhex(v.kdf_salt), v.argon_m_kib, v.argon_t, v.argon_p);
    const sealed = seal(v, a);
    return {
      ...v,
      password_utf8_nfc: hex(pw),
      json_utf8: hex(Buffer.from(v.json, 'utf8')),
      argon2id_output: hex(a),
      master: hex(sealed.master),
      file_key: hex(sealed.fileKey),
      nonce: hex(sealed.nonce),
      file: hex(sealed.file),
    };
  });
  fs.mkdirSync(path.dirname(vectorFile), { recursive: true });
  fs.writeFileSync(vectorFile, JSON.stringify({ format_version: 1, suite: 1, vectors }, null, 1) + '\n');
  console.log(`wrote ${path.relative(root, vectorFile)} (${vectors.length} vectors)`);
}

const stored = JSON.parse(fs.readFileSync(vectorFile, 'utf8'));
for (const v of stored.vectors) {
  const a = unhex(v.argon2id_output);
  const secretKey = unhex(v.secret_key);
  assert.equal(hex(passwordBytes(v.password)), v.password_utf8_nfc, 'password bytes');
  assert.equal(hex(Buffer.from(v.json, 'utf8')), v.json_utf8, 'json bytes');

  const sealed = seal(v, a);
  assert.equal(hex(sealed.master), v.master, 'master');
  assert.equal(hex(sealed.fileKey), v.file_key, 'file_key');
  assert.equal(hex(sealed.nonce), v.nonce, 'nonce');
  assert.equal(hex(sealed.file), v.file, 'file');

  // Same derivation through OpenSSL's one-shot HKDF.
  const info = Buffer.concat([SNAPSHOT_LABEL, unhex(v.snapshot_salt)]);
  const oneShot = Buffer.from(hkdfSync('sha512', Buffer.concat([a, secretKey]), MASTER_LABEL, info, 44));
  assert.equal(hex(oneShot), v.file_key + v.nonce, 'one-shot HKDF');

  const file = unhex(v.file);
  assert.equal(open(file, a, secretKey), v.json, 'round trip');

  // Every single-byte change must be rejected.
  for (const at of [0, 4, 5, 8, 24, 31, 32, 36, 40, 44, 60, 92, 95, HEADER_LEN, file.length - 17, file.length - 1]) {
    const bad = Buffer.from(file);
    bad[at] ^= 1;
    assert.throws(() => open(bad, a, secretKey), `modified byte ${at} accepted`);
  }
  const wrongKey = Buffer.from(secretKey);
  wrongKey[0] ^= 1;
  assert.throws(() => open(file, a, wrongKey), 'wrong secret key accepted');
  const wrongA = Buffer.from(a);
  wrongA[31] ^= 1;
  assert.throws(() => open(file, wrongA, secretKey), 'wrong password-derived key accepted');

  console.log(`ok  ${v.name} (${file.length} B)`);
}
