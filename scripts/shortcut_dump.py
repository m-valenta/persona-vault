#!/usr/bin/env python3
"""Lists the actions inside an Apple-signed .shortcut file, without a Mac or an iPhone.

    python3 scripts/shortcut_dump.py platforms/ios/Vault-template.shortcut

The file is an AEA1 container whose payload is one LZVN-compressed segment holding a
binary property list. This reads the payload only; it does NOT verify Apple's signature.
Use it to compare a shared Shortcut with platforms/ios/SHORTCUT.md before importing it.
"""
import sys, struct, plistlib, json

def lzvn(src, n_raw):
    out = bytearray(); i = 0; D = 0
    def copy(M, D):
        for _ in range(M): out.append(out[-D])
    while len(out) < n_raw:
        op = src[i]
        if op in (0x0e, 0x16): i += 1; continue           # nop
        if op == 0x06: break                               # end of stream
        hi = op >> 4
        if op == 0xe0: L = src[i+1] + 16; i += 2; out += src[i:i+L]; i += L; continue
        if hi == 0xe:  L = op & 15; i += 1; out += src[i:i+L]; i += L; continue
        if op == 0xf0: M = src[i+1] + 16; i += 2; copy(M, D); continue
        if hi == 0xf:  M = op & 15; i += 1; copy(M, D); continue
        if hi in (0xa, 0xb):                               # medium distance
            L = (op >> 3) & 3; w = src[i+1] | (src[i+2] << 8)
            M = (((op & 7) << 2) | (w & 3)) + 3; D = w >> 2; i += 3
        elif hi in (0x7, 0xd) or op in (0x1e, 0x26, 0x2e, 0x36, 0x3e):
            raise ValueError('undefined opcode %#x at %d' % (op, i))
        else:
            L = op >> 6; M = ((op >> 3) & 7) + 3; low = op & 7
            if low == 6: i += 1                            # previous distance
            elif low == 7: D = src[i+1] | (src[i+2] << 8); i += 3
            else: D = (low << 8) | src[i+1]; i += 2
        out += src[i:i+L]; i += L
        copy(M, D)
    return bytes(out)

d = open(sys.argv[1], 'rb').read()
at = d.index(b'bvxn')
n_raw, n_payload = struct.unpack('<II', d[at+4:at+12])
raw = lzvn(d[at+12:at+12+n_payload], n_raw)
assert len(raw) == n_raw, (len(raw), n_raw)
p = plistlib.loads(raw[raw.index(b'bplist00'):])

def clean(o):
    if isinstance(o, bytes): return '<%d bytes>' % len(o)
    if isinstance(o, dict): return {k: clean(v) for k, v in o.items()}
    if isinstance(o, list): return [clean(v) for v in o]
    return o

print('decoded', n_raw, 'bytes; actions:', len(p['WFWorkflowActions']))
for n, a in enumerate(p['WFWorkflowActions'], 1):
    params = clean(a.get('WFWorkflowActionParameters', {}))
    print('#%d %s' % (n, a['WFWorkflowActionIdentifier'].replace('is.workflow.actions.', '')))
    print('   ', json.dumps(params, ensure_ascii=False)[:1200])

import re
print('\nImport questions:')
for q in p.get('WFWorkflowImportQuestions') or []:
    print('  ', json.dumps(clean(q), ensure_ascii=False))
print('device ids:', re.findall(rb'deviceSpecific:[0-9A-F-]+', raw), 'fid:', re.findall(rb'fid=\d+', raw))
print('128-hex strings:', re.findall(rb'[0-9a-f]{128}', raw))
