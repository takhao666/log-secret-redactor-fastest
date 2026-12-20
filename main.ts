// Fastest log secret redactor: exact-order regex replacement, byte-for-byte.
// Reads the single /input/<id>.in, writes /output/<id>.out.
// Local fallback: stdin -> stdout when /input has no .in file.
import { readdirSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';

const KEY = /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const CARD = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

function redact(s) {
  // Cheap presence guards skip whole regex passes on clean text;
  // each guard is a necessary condition for its pattern to match.
  if (s.includes('_')) s = s.replace(KEY, '[KEY]');
  if (s.includes('@')) s = s.replace(EMAIL, '[EMAIL]');
  // a card needs 16 digits; only scan when a digit run could exist
  if (/\d{4}/.test(s)) s = s.replace(CARD, '[CARD]');
  return s;
}

let names = [];
try { names = readdirSync('/input').filter((f) => f.endsWith('.in')); } catch {}
// latin1 keeps every byte 1:1 (patterns are ASCII-only), so output is
// byte-for-byte identical while skipping UTF-8 decode/encode work.
if (names.length) {
  const text = readFileSync('/input/' + names[0], 'latin1');
  mkdirSync('/output', { recursive: true });
  writeFileSync('/output/' + names[0].slice(0, -3) + '.out', redact(text), 'latin1');
} else {
  process.stdout.write(Buffer.from(redact(readFileSync(0, 'latin1')), 'latin1'));
}
