'use strict';
// Personal Vault — iteration 1 bootstrap. TEST ONLY.
// No dependencies, no network, no storage. The build inlines this file into
// the HTML and fills in the two constants below.

const WASM_B64 = '__WASM_B64__';
const BUILD = __BUILD_JSON__;

const KDF_PASSWORD = 'vault-test-password';
const KDF_SALT = 'vault-test-salt!'; // 16 bytes
const KDF_T = 3;
const KDF_P = 4;
const LEGACY_POC_KEY = 'vault-poc-key';
const AUTO_LOCK_MS = 60000;
const MAX_IMPORT_BYTES = 16 * 1024 * 1024;

const $ = (id) => document.getElementById(id);
const utf8 = (s) => new TextEncoder().encode(s);
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (key === 'text') node.textContent = value;
    else if (key === 'onclick') node.onclick = value;
    else node.setAttribute(key, value);
  }
  node.append(...children);
  return node;
}

function logger(id) {
  const lines = [];
  return (line) => {
    lines.push(line);
    $(id).textContent = lines.join('\n');
  };
}
const diag = logger('diag');
const kdfLog = logger('kdfLog');
const eventLog = logger('events');

function base64ToBytes(text) {
  const bin = atob(text);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// ---- WASM -----------------------------------------------------------------

let wasmModule = null; // compiled once
let core = null; // long-lived instance for small calls

async function newInstance() {
  const instance = await WebAssembly.instantiate(wasmModule, {});
  return instance.exports;
}

// Copies bytes into module memory. The caller frees with x.dealloc(ptr, len).
function put(x, bytes) {
  const ptr = x.alloc(bytes.length);
  if (!ptr) throw new Error('alloc selhal');
  new Uint8Array(x.memory.buffer, ptr, bytes.length).set(bytes);
  return ptr;
}

function sha512Hex(bytes) {
  const x = core;
  const out = x.alloc(64);
  const ptr = bytes.length ? put(x, bytes) : 0;
  try {
    if (!out || x.sha512(ptr, bytes.length, out) !== 0) throw new Error('sha512 selhal');
    return hex(new Uint8Array(x.memory.buffer, out, 64));
  } finally {
    if (ptr) {
      new Uint8Array(x.memory.buffer, ptr, bytes.length).fill(0);
      x.dealloc(ptr, bytes.length);
    }
    x.dealloc(out, 64);
  }
}

async function loadCore() {
  const bytes = base64ToBytes(WASM_B64);
  if (bytes.length !== BUILD.wasmBytes) throw new Error('neočekávaná velikost modulu');
  const t0 = performance.now();
  wasmModule = await WebAssembly.compile(bytes);
  if (WebAssembly.Module.imports(wasmModule).length !== 0) throw new Error('modul má importy');
  core = await newInstance();
  const ms = Math.round(performance.now() - t0);
  diag('WASM: ' + bytes.length + ' B, init ' + ms + ' ms');

  const abi = core.abi_version();
  diag('ABI: ' + abi + (abi === BUILD.abi ? ' OK' : ' NESOUHLASÍ (čekáno ' + BUILD.abi + ')'));
  if (abi !== BUILD.abi) throw new Error('nekompatibilní ABI');

  const sum = core.add(20, 22);
  diag('add(20,22): ' + sum + (sum === 42 ? ' OK' : ' FAIL'));
  const aead = core.aead_selftest() === 1;
  diag('AES-256-GCM known answer: ' + (aead ? 'OK' : 'FAIL'));
  const sha = sha512Hex(utf8('abc')) === BUILD.sha512Abc;
  diag('SHA-512("abc"): ' + (sha ? 'OK' : 'FAIL'));
  if (sum !== 42 || !aead || !sha) throw new Error('self-test modulu selhal');
}

// ---- Argon2id benchmark ---------------------------------------------------

async function runKdf(mKib) {
  const label = 'Argon2id ' + mKib / 1024 + ' MiB';
  let x;
  try {
    x = await newInstance();
    const pw = utf8(KDF_PASSWORD);
    const salt = utf8(KDF_SALT);
    const pPw = put(x, pw);
    const pSalt = put(x, salt);
    const pOut = x.alloc(32);
    const t0 = performance.now();
    const rc = x.argon2id_probe(pPw, pw.length, pSalt, salt.length, mKib, KDF_T, KDF_P, pOut);
    const ms = Math.round(performance.now() - t0);
    if (rc !== 0) {
      kdfLog(label + ': chyba ' + rc + (rc === -3 ? ' (nedostatek paměti)' : ''));
      return;
    }
    const got = hex(new Uint8Array(x.memory.buffer, pOut, 32));
    const ok = got === BUILD.kdf[String(mKib)];
    const mem = Math.round(x.memory.buffer.byteLength / 1048576);
    kdfLog(label + ': ' + ms + ' ms, paměť modulu ' + mem + ' MiB, výsledek ' + (ok ? 'OK' : 'NESOUHLASÍ'));
  } catch (e) {
    kdfLog(label + ': FAIL ' + e.message);
  }
}

function renderKdfButtons() {
  for (const mKib of Object.keys(BUILD.kdf).map(Number)) {
    const button = el('button', { type: 'button', text: mKib / 1024 + ' MiB' });
    button.onclick = () => {
      button.disabled = true;
      // Let the browser paint the disabled state before the blocking call.
      setTimeout(async () => {
        await runKdf(mKib);
        button.disabled = false;
      }, 50);
    };
    $('kdfButtons').append(button);
  }
}

// ---- Two-phase unlock (test) ----------------------------------------------

let unlocked = false;
let lockTimer = null;

// Canonical standard Base64 of exactly 32 bytes: 43 characters and one '='.
function decodeSecretKey(text) {
  if (!/^[A-Za-z0-9+/]{43}=$/.test(text)) return null;
  const bytes = base64ToBytes(text);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return bytes.length === 32 && btoa(bin) === text ? bytes : null;
}

function renderKeyForm() {
  const user = el('input', {
    name: 'username', type: 'text', autocomplete: 'username', value: 'vault',
    autocapitalize: 'off', spellcheck: 'false',
  });
  const key = el('input', {
    name: 'password', type: 'password', autocomplete: 'current-password',
    autocapitalize: 'off', spellcheck: 'false',
  });
  const form = el('form', { autocomplete: 'on' },
    el('label', { text: 'Vault ID' }, user),
    el('label', { text: 'Secret key (test)' }, key),
    el('button', { type: 'button', text: 'Potvrdit klíč', onclick: confirmKey }),
  );
  form.onsubmit = (e) => e.preventDefault();
  $('unlock').replaceChildren(form);

  function confirmKey() {
    const value = key.value;
    key.value = '';
    let message;
    if (value === LEGACY_POC_KEY) {
      message = 'Secret key: původní PoC hodnota OK';
    } else {
      const bytes = decodeSecretKey(value);
      if (!bytes) {
        $('unlockStatus').textContent =
          'Secret key: neplatný formát (délka ' + value.length + ', čekáno 44 znaků Base64 = 32 B)';
        return;
      }
      // Fingerprint of a TEST key, for comparison with the provisioning side.
      message = 'Secret key: formát OK, otisk SHA-512 ' + sha512Hex(bytes).slice(0, 16);
      bytes.fill(0);
    }
    $('unlockStatus').textContent = message;
    // The master input must not exist in the DOM while the first form does.
    form.remove();
    renderMasterInput();
  }
}

function renderMasterInput() {
  const master = el('input', {
    type: 'password', autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false',
  });
  const confirm = el('button', { type: 'button', text: 'Odemknout (test)' });
  confirm.onclick = () => {
    const filled = master.value.length > 0;
    master.value = '';
    if (!filled) {
      $('unlockStatus').textContent = 'Master password: prázdné';
      return;
    }
    renderUnlocked();
  };
  $('unlock').replaceChildren(
    el('label', { text: 'Master password (test – zadat ručně)' }, master),
    confirm,
  );
}

function renderUnlocked() {
  unlocked = true;
  $('unlockStatus').textContent = 'Odemčeno (test). Automatický zámek za ' + AUTO_LOCK_MS / 1000 + ' s.';
  const random = new Uint8Array(8);
  crypto.getRandomValues(random);
  const secret = el('input', { type: 'text', readonly: '', value: 'TEST-' + hex(random) });
  const result = el('p');
  const copyExec = el('button', { type: 'button', text: 'Kopírovat (execCommand)' });
  copyExec.onclick = () => {
    secret.focus();
    secret.setSelectionRange(0, secret.value.length);
    let ok = false;
    try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
    result.textContent = 'execCommand("copy"): ' + (ok ? 'vrátilo true – ověř vložením jinde' : 'FAIL');
  };
  const copyApi = el('button', { type: 'button', text: 'Kopírovat (navigator.clipboard)' });
  copyApi.onclick = async () => {
    if (!navigator.clipboard) {
      result.textContent = 'navigator.clipboard: nedostupné';
      return;
    }
    try {
      await navigator.clipboard.writeText(secret.value);
      result.textContent = 'navigator.clipboard: OK – ověř vložením jinde';
    } catch (e) {
      result.textContent = 'navigator.clipboard: FAIL ' + e.message;
    }
  };
  $('unlock').replaceChildren(
    el('label', { text: 'Syntetické tajemství (test kopírování a ručního výběru)' }, secret),
    copyExec, copyApi,
    el('button', { type: 'button', text: 'Zamknout', onclick: () => lock('ručně') }),
    result,
  );
  lockTimer = setTimeout(() => lock('timeout'), AUTO_LOCK_MS);
}

function lock(reason) {
  if (!unlocked) return;
  unlocked = false;
  clearTimeout(lockTimer);
  $('unlockStatus').textContent = 'Zamčeno (' + reason + ').';
  renderKeyForm();
}

// ---- Page lifecycle -------------------------------------------------------

const started = performance.now();
function noteEvent(name) {
  eventLog('+' + ((performance.now() - started) / 1000).toFixed(1) + ' s  ' + name);
}
document.addEventListener('visibilitychange', () => {
  noteEvent('visibilitychange: ' + document.visibilityState + (unlocked ? ' (bylo odemčeno)' : ''));
  if (document.visibilityState === 'hidden') lock('stránka skryta');
});
addEventListener('pagehide', (e) => {
  noteEvent('pagehide' + (e.persisted ? ' (bfcache)' : ''));
  lock('pagehide');
});
addEventListener('pageshow', (e) => {
  noteEvent('pageshow' + (e.persisted ? ' (z bfcache)' : ''));
});

// ---- Synthetic file import/export -----------------------------------------

let imported = null;
$('file').onchange = async () => {
  const file = $('file').files[0];
  imported = null;
  $('export').disabled = true;
  if (!file) return;
  if (file.size > MAX_IMPORT_BYTES) {
    $('fileStatus').textContent = 'Import odmítnut: ' + file.size + ' B je nad limitem';
    return;
  }
  try {
    imported = new Uint8Array(await file.arrayBuffer());
    $('fileStatus').textContent =
      'Import OK: ' + imported.length + ' B, SHA-512 ' + sha512Hex(imported).slice(0, 16);
    $('export').disabled = false;
  } catch (e) {
    $('fileStatus').textContent = 'Import FAIL: ' + e.message;
  }
};
$('export').onclick = () => {
  const blob = new Blob([imported, utf8('\nITERATION-1-EXPORT\n')], { type: 'application/octet-stream' });
  const url = URL.createObjectURL(blob);
  const a = el('a', { href: url, download: 'vault-test-export.bin' });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
};

// ---- Start ----------------------------------------------------------------

(async () => {
  $('diag').textContent = '';
  diag('Build: ' + BUILD.version);
  diag('Protocol: ' + location.protocol);
  diag('Secure context: ' + isSecureContext);
  diag('SubtleCrypto: ' + Boolean(globalThis.crypto && crypto.subtle));
  diag('navigator.clipboard: ' + Boolean(navigator.clipboard));
  try {
    crypto.getRandomValues(new Uint8Array(32));
    diag('CSPRNG: OK');
    await loadCore();
  } catch (e) {
    // Fail closed: no unlock form without a verified module.
    diag('STOP: ' + e.message);
    return;
  }
  renderKdfButtons();
  renderKeyForm();
})();
