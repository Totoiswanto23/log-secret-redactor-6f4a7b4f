// Fastest Log Secret Redactor: Mask PII & Keys (byte-exact, lowest CPU wins)
//
// Contract (kit RULES.txt): Node 22 runs main.ts, which imports this file.
// Each run reads the only file /input/<id>.in and writes /output/<id>.out.
// With no input file (the brief's public sample) it reads stdin -> stdout.
//
// The three replacements run in the brief's exact order, each on the text
// left by the previous one:
//   1. /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g            -> [KEY]
//   2. /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   3. /\b(?:\d{4}[- ]?){3}\d{4}\b/g                -> [CARD]
//
// Input is valid UTF-8 and every pattern character is ASCII, so the work
// is done on the raw bytes (a latin1 view): bytes >= 0x80 are never in a
// pattern class and are non-word characters for \b, exactly as decoded
// non-ASCII characters are. Non-sensitive bytes are copied untouched.
//
// Passes 1 and 2 are anchored scanners instead of regexes (the email
// regex alone costs ~8x the whole program below on the practice log):
//   Keys: every key contains "k_" with s/p before it, or m,f before it.
//   Buffer.indexOf jumps between those anchors; a candidate matches iff
//   at least 12 key characters follow, and the greedy tail is consumed
//   whole, so matches are the regex's leftmost non-overlapping ones.
//   Emails: anchor on "@". For a given "@" the regex's local part is the
//   maximal run of local characters ending at the "@" (bounded by the
//   previous match), and its domain part is decided by backtracking over
//   the maximal domain run: the rightmost dot that still has two letters
//   after it, then the greedy letter run. If that fails, every start
//   using this "@" fails, so the scan moves to the next "@".
// Pass 3 keeps the native regex (spelled with explicit [0-9] groups,
// which V8 runs faster than \d{4}); a hand scan over every byte and
// digit-run exec loops both measured slower.
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';

// Character-class flags per byte: 1 key tail, 2 email local, 4 email
// domain, 8 letter.
const T = new Uint8Array(256);
for (let c = 0; c < 256; c++) {
  const al = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  const dg = c >= 48 && c <= 57;
  T[c] =
    (al || dg || c === 95 || c === 45 ? 1 : 0) |
    (al || dg || c === 46 || c === 95 || c === 37 || c === 43 || c === 45 ? 2 : 0) |
    (al || dg || c === 46 || c === 45 ? 4 : 0) |
    (al ? 8 : 0);
}

const K_ = Buffer.from('k_');

function redactKeys(b) {
  const n = b.length;
  const out = Buffer.allocUnsafe(n); // [KEY] is shorter than any key
  let off = 0, last = 0, i = 0;
  while ((i = b.indexOf(K_, i)) >= 0) {
    const p = i > 0 ? b[i - 1] : 0;
    let start = -1;
    if (p === 115 || p === 112) start = i - 1; // sk_ / pk_
    else if (p === 102 && i > 1 && b[i - 2] === 109) start = i - 2; // mfk_
    if (start >= last) {
      let e = i + 2;
      while (e < n && (T[b[e]] & 1)) e++;
      if (e - i >= 14) { // prefix k_ plus at least 12 tail characters
        off += b.copy(out, off, last, start);
        out[off++] = 91; out[off++] = 75; out[off++] = 69; out[off++] = 89; out[off++] = 93;
        last = e;
        i = e;
        continue;
      }
    }
    i += 2;
  }
  if (!last) return b;
  off += b.copy(out, off, last);
  return out.subarray(0, off);
}

function redactEmails(b) {
  const n = b.length;
  // Shortest email is 6 bytes (a@b.co) and becomes 7, so allow growth.
  const out = Buffer.allocUnsafe(n + (n >> 3) + 8);
  let off = 0, last = 0, i = 0;
  while ((i = b.indexOf(64, i)) >= 0) { // '@'
    let a = i;
    while (a > last && (T[b[a - 1]] & 2)) a--;
    if (a < i) {
      const d = i + 1;
      let e = d;
      while (e < n && (T[b[e]] & 4)) e++;
      let p = -1;
      for (let q = e - 3; q > d; q--) {
        if (b[q] === 46 && (T[b[q + 1]] & 8) && (T[b[q + 2]] & 8)) { p = q; break; }
      }
      if (p >= 0) {
        let end = p + 3;
        while (end < e && (T[b[end]] & 8)) end++;
        off += b.copy(out, off, last, a);
        out[off++] = 91; out[off++] = 69; out[off++] = 77; out[off++] = 65;
        out[off++] = 73; out[off++] = 76; out[off++] = 93;
        last = end;
        i = end;
        continue;
      }
    }
    i++;
  }
  if (!last) return b;
  off += b.copy(out, off, last);
  return out.subarray(0, off);
}

const CARD = /\b[0-9][0-9][0-9][0-9][- ]?[0-9][0-9][0-9][0-9][- ]?[0-9][0-9][0-9][0-9][- ]?[0-9][0-9][0-9][0-9]\b/g;

function redact(buf) {
  const s = redactEmails(redactKeys(buf)).toString('latin1');
  return s.replace(CARD, '[CARD]');
}

let name = null;
try {
  for (const f of readdirSync('/input')) {
    if (f.endsWith('.in')) { name = f; break; }
  }
} catch { /* no /input: fall through to the stdin sample mode */ }

if (name) {
  const out = redact(readFileSync('/input/' + name));
  const dest = '/output/' + name.slice(0, -3) + '.out';
  try {
    writeFileSync(dest, out, 'latin1');
  } catch {
    mkdirSync('/output', { recursive: true });
    writeFileSync(dest, out, 'latin1');
  }
} else if (!process.stdin.isTTY) {
  writeFileSync(1, redact(readFileSync(0)), 'latin1');
}
