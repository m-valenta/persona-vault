#!/usr/bin/env node
// Generates docs/SBOM.md from Cargo.lock and the local cargo cache.
// Runs offline. Lists exactly the crates that are compiled into the WASM
// module, and re-checks each cached .crate archive against the SHA-256 that
// Cargo.lock pins.

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TARGET = 'wasm32-unknown-unknown';

const cargo = (...args) =>
  execFileSync('cargo', args, { cwd: root, encoding: 'utf8', maxBuffer: 64 << 20 });

const meta = JSON.parse(
  cargo('metadata', '--offline', '--locked', '--format-version', '1', '--filter-platform', TARGET),
);

// Checksums pinned in Cargo.lock, keyed by "name version".
const pinned = new Map();
for (const block of fs.readFileSync(path.join(root, 'Cargo.lock'), 'utf8').split('[[package]]')) {
  const name = /^name = "(.+)"$/m.exec(block)?.[1];
  const version = /^version = "(.+)"$/m.exec(block)?.[1];
  const checksum = /^checksum = "(.+)"$/m.exec(block)?.[1];
  if (name && version && checksum) pinned.set(`${name} ${version}`, checksum);
}

// Walk only normal (non-build, non-dev) dependencies from the workspace crate:
// that is what ends up in the module.
const nodes = new Map(meta.resolve.nodes.map((n) => [n.id, n]));
const packages = new Map(meta.packages.map((p) => [p.id, p]));
const rootId = meta.workspace_members[0];
const linked = new Set();
const buildOnly = new Set();
const walk = (id) => {
  if (linked.has(id)) return;
  linked.add(id);
  for (const dep of nodes.get(id).deps) {
    const kinds = dep.dep_kinds.map((k) => k.kind ?? 'normal');
    if (kinds.includes('normal')) walk(dep.pkg);
    else if (kinds.includes('build')) buildOnly.add(dep.pkg);
  }
};
walk(rootId);
for (const id of linked) buildOnly.delete(id);

const cargoHome = process.env.CARGO_HOME || path.join(os.homedir(), '.cargo');
const cacheRoot = path.join(cargoHome, 'registry', 'cache');
const cacheDirs = fs.existsSync(cacheRoot) ? fs.readdirSync(cacheRoot) : [];

function cachedCrateStatus(pkg) {
  const want = pinned.get(`${pkg.name} ${pkg.version}`);
  if (!want) return { want: '', status: 'no checksum in Cargo.lock' };
  for (const dir of cacheDirs) {
    const file = path.join(cacheRoot, dir, `${pkg.name}-${pkg.version}.crate`);
    if (fs.existsSync(file)) {
      const got = createHash('sha256').update(fs.readFileSync(file)).digest('hex');
      return { want, status: got === want ? 'ok' : 'MISMATCH' };
    }
  }
  return { want, status: 'not in cache' };
}

let failed = false;
const row = (id) => {
  const pkg = packages.get(id);
  const { want, status } = cachedCrateStatus(pkg);
  if (status !== 'ok') failed = true;
  const repo = (pkg.repository || '').replace(/\.git$/, '');
  return `| ${pkg.name} | ${pkg.version} | ${pkg.license || '?'} | ${repo} | \`${want}\` | ${status} |`;
};
const sortIds = (ids) =>
  [...ids].sort((a, b) => packages.get(a).name.localeCompare(packages.get(b).name));

const header =
  '| Crate | Verze | Licence | Zdroj | SHA-256 archivu .crate (Cargo.lock) | Cache |\n|---|---|---|---|---|---|';
const linkedIds = sortIds([...linked].filter((id) => id !== rootId));
const rustc = execFileSync('rustc', ['--version'], { cwd: root, encoding: 'utf8' }).trim();

const out = `# SBOM — vault-core (${TARGET})

Generováno skriptem \`scripts/sbom.mjs\` z \`Cargo.lock\`, offline. Needitovat ručně.

- Toolchain: \`${rustc}\`
- Registr: crates.io (jediný zdroj; žádné git ani path závislosti mimo workspace)
- Sloupec „Cache" říká, zda archiv v lokální cargo cache odpovídá hashi z \`Cargo.lock\`.
  Je to kontrola shody s lockfilem, ne kontrola, že obsah crate je důvěryhodný.

## Crates zkompilované do WASM (${linkedIds.length})

${header}
${linkedIds.map(row).join('\n')}

## Crates použité jen při buildu (${buildOnly.size})

Spouštějí se na vývojovém stroji jako build skripty, do WASM se nelinkují.

${header}
${sortIds(buildOnly).map(row).join('\n')}
`;

fs.mkdirSync(path.join(root, 'docs'), { recursive: true });
fs.writeFileSync(path.join(root, 'docs', 'SBOM.md'), out);
console.log(`docs/SBOM.md: ${linkedIds.length} linked, ${buildOnly.size} build-only`);
if (failed) {
  console.error('SBOM: some crates are missing from the cache or do not match Cargo.lock');
  process.exit(1);
}
