#!/usr/bin/env node
// Online check of every crate pinned in Cargo.lock. Uses the network; sends
// only public crate names and versions.
//
//   1. crates.io API: the registry's own SHA-256 for that version must equal
//      the checksum in Cargo.lock, and the version must not be yanked.
//   2. OSV.dev (which mirrors the RustSec advisory database): no known
//      advisory may apply to that exact version.
//
// This shows the pinned crates are the published ones and have no *known*
// vulnerabilities. It is not a review of their source code.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const headers = { 'User-Agent': 'cargo-lock-audit-script', 'Content-Type': 'application/json' };
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const crates = [];
for (const block of fs.readFileSync(path.join(root, 'Cargo.lock'), 'utf8').split('[[package]]')) {
  const name = /^name = "(.+)"$/m.exec(block)?.[1];
  const version = /^version = "(.+)"$/m.exec(block)?.[1];
  const checksum = /^checksum = "(.+)"$/m.exec(block)?.[1];
  if (name && version && checksum) crates.push({ name, version, checksum });
}

async function json(url, init) {
  const response = await fetch(url, { ...init, headers });
  if (!response.ok) throw new Error(`${url}: HTTP ${response.status}`);
  return response.json();
}

const osv = await json('https://api.osv.dev/v1/querybatch', {
  method: 'POST',
  body: JSON.stringify({
    queries: crates.map((c) => ({ package: { ecosystem: 'crates.io', name: c.name }, version: c.version })),
  }),
});

let problems = 0;
for (const [i, crate] of crates.entries()) {
  const notes = [];
  const info = (await json(`https://crates.io/api/v1/crates/${crate.name}/${crate.version}`)).version;
  if (info.checksum !== crate.checksum) notes.push(`CHECKSUM MISMATCH (registry ${info.checksum})`);
  if (info.yanked) notes.push('YANKED');
  const advisories = (osv.results[i].vulns || []).map((v) => v.id);
  if (advisories.length) notes.push(`ADVISORIES: ${advisories.join(', ')}`);
  if (notes.length) problems++;
  const published = info.created_at.slice(0, 10);
  console.log(`${notes.length ? 'FAIL' : 'ok  '}  ${crate.name} ${crate.version} (published ${published}) ${notes.join('; ')}`);
  await sleep(1100); // crates.io asks for at most one request per second
}

console.log(`\n${crates.length} crates checked, ${problems} with findings`);
process.exit(problems ? 1 : 0);
