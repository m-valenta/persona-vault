#!/usr/bin/env node
// Checks the built artefacts in dist/. Run `node scripts/build.mjs` first.

import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const dist = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist');
const read = (name) => fs.readFileSync(path.join(dist, name));
const html = read('vault-bootstrap.html').toString('utf8');
const txt = read('vault-bootstrap.txt');
const wasm = read('vault-core.wasm');

const between = (text, open, close) => {
  const start = text.indexOf(open) + open.length;
  return text.slice(start, text.indexOf(close, start));
};
const script = between(html, '<script>', '</script>');
const style = between(html, '<style>', '</style>');
const csp = between(html, 'http-equiv="Content-Security-Policy" content="', '"');
const build = JSON.parse(/^const BUILD = (.*);$/m.exec(script)[1]);
const embedded = Buffer.from(/^const WASM_B64 = '(.*)';$/m.exec(script)[1], 'base64');

const instance = () => new WebAssembly.Instance(new WebAssembly.Module(embedded), {}).exports;
const put = (x, bytes) => {
  const ptr = x.alloc(bytes.length);
  new Uint8Array(x.memory.buffer, ptr, bytes.length).set(bytes);
  return ptr;
};
const hexAt = (x, ptr, len) => Buffer.from(new Uint8Array(x.memory.buffer, ptr, len)).toString('hex');

test('Data URI is one ASCII line that decodes to the HTML artefact', () => {
  const text = txt.toString('latin1');
  const prefix = 'data:text/html;base64,';
  assert.ok(text.startsWith(prefix));
  assert.match(text.slice(prefix.length), /^[A-Za-z0-9+/]+={0,2}$/);
  assert.ok(Buffer.from(text.slice(prefix.length), 'base64').equals(read('vault-bootstrap.html')));
});

test('SHA512SUMS.txt matches the files', () => {
  for (const line of read('SHA512SUMS.txt').toString().trim().split('\n')) {
    const [sum, name] = line.split('  ');
    assert.equal(createHash('sha512').update(read(name)).digest('hex'), sum, name);
  }
});

test('CSP pins the exact inline script and style and allows nothing else', () => {
  const hash = (s) => `'sha256-${createHash('sha256').update(s).digest('base64')}'`;
  const directives = Object.fromEntries(
    csp.split('; ').map((d) => [d.split(' ')[0], d.split(' ').slice(1).join(' ')]),
  );
  assert.equal(directives['default-src'], "'none'");
  assert.equal(directives['script-src'], `${hash(script)} 'wasm-unsafe-eval'`);
  assert.equal(directives['style-src'], hash(style));
  assert.equal(directives['connect-src'], "'none'");
  assert.equal(directives['form-action'], "'none'");
  assert.ok(!csp.includes('unsafe-inline') && !csp.includes("'unsafe-eval'"));
});

test('HTML has one script, one style and no external references', () => {
  assert.equal(html.split('<script').length, 2);
  assert.equal(html.split('<style').length, 2);
  assert.doesNotMatch(html, /\b(src|href)\s*=/i);
  assert.doesNotMatch(html, /https?:\/\//i);
});

test('page script uses no network, storage or HTML injection APIs', () => {
  for (const banned of ['fetch(', 'XMLHttpRequest', 'WebSocket', 'localStorage', 'sessionStorage',
    'indexedDB', 'innerHTML', 'eval(', 'import(', 'Math.random', 'console.']) {
    assert.ok(!script.includes(banned), banned);
  }
});

test('embedded module is the built module and has no imports', () => {
  assert.ok(embedded.equals(wasm));
  assert.equal(build.wasmBytes, wasm.length);
  assert.equal(WebAssembly.Module.imports(new WebAssembly.Module(embedded)).length, 0);
});

test('module self-checks', () => {
  const x = instance();
  assert.equal(x.abi_version(), build.abi);
  assert.equal(x.add(20, 22), 42);
  assert.equal(x.aead_selftest(), 1);
});

test('SHA-512 agrees with Node for assorted inputs', () => {
  const x = instance();
  for (const len of [0, 1, 3, 111, 112, 127, 128, 129, 1000, 65537, 1 << 20]) {
    const data = len === 3 ? Buffer.from('abc') : randomBytes(len);
    const out = x.alloc(64);
    const ptr = len ? put(x, data) : 0;
    assert.equal(x.sha512(ptr, len, out), 0);
    assert.equal(hexAt(x, out, 64), createHash('sha512').update(data).digest('hex'), `len ${len}`);
    if (ptr) x.dealloc(ptr, len);
    x.dealloc(out, 64);
  }
});

test('Argon2id probe: bounds are rejected before allocating', () => {
  const x = instance();
  const pw = put(x, Buffer.from('pw'));
  const salt = put(x, Buffer.from('0123456789abcdef'));
  const out = x.alloc(32);
  const before = x.memory.buffer.byteLength;
  assert.equal(x.argon2id_probe(pw, 2, salt, 16, 262145, 3, 4, out), -2);
  assert.equal(x.argon2id_probe(pw, 2, salt, 16, 0xffffffff, 3, 4, out), -2);
  assert.equal(x.argon2id_probe(pw, 2, salt, 16, 1024, 11, 4, out), -2);
  assert.equal(x.argon2id_probe(pw, 2, salt, 16, 1024, 3, 9, out), -2);
  assert.equal(x.argon2id_probe(0, 2, salt, 16, 1024, 3, 4, out), -1);
  assert.equal(x.memory.buffer.byteLength, before);
});

test('Argon2id probe reproduces the answers recorded at build time', () => {
  for (const [mKib, want] of Object.entries(build.kdf)) {
    const x = instance();
    const pw = Buffer.from('vault-test-password');
    const salt = Buffer.from('vault-test-salt!');
    const out = x.alloc(32);
    assert.equal(x.argon2id_probe(put(x, pw), pw.length, put(x, salt), 16, Number(mKib), 3, 4, out), 0);
    assert.equal(hexAt(x, out, 32), want);
  }
});
