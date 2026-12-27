#!/usr/bin/env node
// Builds the WASM core and the single-file bootstrap. No npm dependencies.
//
//   dist/vault-core.wasm        the module (also embedded in the HTML)
//   dist/vault-bootstrap.html   desktop artefact
//   dist/vault-bootstrap.txt    iOS artefact: one-line Data URI, no newline
//   dist/SHA512SUMS.txt
//
// Hashes are computed last, over the final bytes of each file.

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dist = path.join(root, 'dist');
const src = path.join(root, 'bootstrap', 'src');
const VERSION = 'iteration-1';
const KDF_M_KIB = [16384, 32768, 65536];

// Keep machine-specific paths out of the binary.
const cargoHome = process.env.CARGO_HOME || path.join(os.homedir(), '.cargo');
const rustflags = [`--remap-path-prefix=${cargoHome}=/cargo`, `--remap-path-prefix=${root}=/src`];
execFileSync(
  'cargo',
  ['build', '--release', '--locked', '--offline', '--target', 'wasm32-unknown-unknown', '-p', 'vault-core'],
  { cwd: root, stdio: 'inherit', env: { ...process.env, RUSTFLAGS: rustflags.join(' ') } },
);
const wasm = fs.readFileSync(
  path.join(root, 'target', 'wasm32-unknown-unknown', 'release', 'vault_core.wasm'),
);

// Run the module once here to record the answers the page will compare with.
const module = new WebAssembly.Module(wasm);
if (WebAssembly.Module.imports(module).length !== 0) throw new Error('WASM module has imports');
const utf8 = (s) => new TextEncoder().encode(s);
const put = (x, bytes) => {
  const ptr = x.alloc(bytes.length);
  new Uint8Array(x.memory.buffer, ptr, bytes.length).set(bytes);
  return ptr;
};
const hexAt = (x, ptr, len) => Buffer.from(new Uint8Array(x.memory.buffer, ptr, len)).toString('hex');

const kdf = {};
for (const mKib of KDF_M_KIB) {
  const x = new WebAssembly.Instance(module, {}).exports;
  const pw = utf8('vault-test-password');
  const salt = utf8('vault-test-salt!');
  const out = x.alloc(32);
  const rc = x.argon2id_probe(put(x, pw), pw.length, put(x, salt), salt.length, mKib, 3, 4, out);
  if (rc !== 0) throw new Error(`argon2id_probe(${mKib}) returned ${rc}`);
  kdf[mKib] = hexAt(x, out, 32);
}
const x = new WebAssembly.Instance(module, {}).exports;
const build = {
  version: VERSION,
  abi: x.abi_version(),
  wasmBytes: wasm.length,
  sha512Abc: createHash('sha512').update('abc').digest('hex'), // independent implementation
  kdf,
};

const fill = (text, values) => {
  for (const [key, value] of Object.entries(values)) {
    if (text.split(key).length !== 2) throw new Error(`placeholder ${key} must occur exactly once`);
    text = text.replace(key, () => value);
  }
  return text;
};
const cspHash = (text) => `'sha256-${createHash('sha256').update(text).digest('base64')}'`;

const script = fill(fs.readFileSync(path.join(src, 'app.js'), 'utf8'), {
  __WASM_B64__: wasm.toString('base64'),
  __BUILD_JSON__: JSON.stringify(build),
});
const style = fs.readFileSync(path.join(src, 'style.css'), 'utf8');
if (/<\/script/i.test(script) || /<\/style/i.test(style)) throw new Error('inline content closes its tag');

const csp = [
  "default-src 'none'",
  `script-src ${cspHash(script)} 'wasm-unsafe-eval'`,
  `style-src ${cspHash(style)}`,
  "connect-src 'none'",
  "object-src 'none'",
  "frame-src 'none'",
  "form-action 'none'",
  "base-uri 'none'",
].join('; ');

const html = fill(fs.readFileSync(path.join(src, 'index.html'), 'utf8'), {
  __CSP__: csp,
  __STYLE__: style,
  __SCRIPT__: script,
});
if (/[^\x00-\x7f]/.test(Buffer.from(html, 'utf8').toString('base64'))) throw new Error('unreachable');
const dataUri = 'data:text/html;base64,' + Buffer.from(html, 'utf8').toString('base64');

fs.mkdirSync(dist, { recursive: true });
const files = {
  'vault-core.wasm': wasm,
  'vault-bootstrap.html': Buffer.from(html, 'utf8'),
  'vault-bootstrap.txt': Buffer.from(dataUri, 'ascii'), // no trailing newline
};
let sums = '';
for (const [name, bytes] of Object.entries(files)) {
  fs.writeFileSync(path.join(dist, name), bytes);
  const sum = createHash('sha512').update(bytes).digest('hex');
  sums += `${sum}  ${name}\n`;
  console.log(`${String(bytes.length).padStart(8)} B  ${name}`);
}
fs.writeFileSync(path.join(dist, 'SHA512SUMS.txt'), sums);
console.log('\n' + sums);
