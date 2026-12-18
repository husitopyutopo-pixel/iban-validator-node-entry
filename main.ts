// Bulk IBAN checksum validator (Fastest Bulk IBAN Checksum Validator).
// Deterministic: output depends only on the input bytes; no clock,
// randomness, network, or environment state is consulted, so repeated
// runs write identical answer lines. Gate: one CC VALID / CC INVALID
// line per input line (XX INVALID under two leading ASCII letters),
// length 15..34 after spaces are stripped, mod-97 equal to 1.
// Revision note: the graded /input scan now picks the first .in file
// in sorted order instead of trusting directory order, so a stray
// non-input file can never be mistaken for the test case.
//
// One pass over the raw input bytes. A 256-entry table classifies each
// byte: digits keep their value 0..9, letters (either case) map to
// 64 + (10..35) where 10..35 is the IBAN letter value, space is -2,
// LF is -3, and everything else (punctuation, bytes >= 128, control
// characters) is -1. Non-ASCII letters therefore never match, exactly
// as required, without any UTF-8 decoding.
//
// The checksum rearrangement moves the first four characters to the
// end. Those four always expand to six decimal digits (two letters,
// then the two check digits), so the rearranged number is
//     body * 10^6 + head
// where body is the expansion of characters from position 5 on and
// head is the six-digit expansion of the first four. 10^6 mod 97 is
// 27, so we only accumulate the body as we scan and finish with
// (body mod 97) * 27 + head. The accumulator is reduced mod 97 only
// once it passes 10^6, so it never exceeds about 10^8: every step
// stays in fast small-integer arithmetic and is exact.
//
// As soon as a line is known to be invalid (bad leading characters,
// a non-digit in the check digits, punctuation, length over 34) we
// stop examining it and jump to the next LF with Buffer.indexOf.

// CommonJS require, not an import: with no package.json beside it,
// Node runs this file as CommonJS, and an import would make it
// reparse the file as an ES module on every run.
const { readFileSync, writeFileSync, readdirSync, mkdirSync } =
  require('node:fs');

const table = new Int16Array(256).fill(-1);
for (let d = 0; d < 10; d++) table[48 + d] = d;
for (let l = 0; l < 26; l++) {
  table[65 + l] = 74 + l;
  table[97 + l] = 74 + l;
}
table[32] = -2;
table[10] = -3;

// Resolve input/output: explicit argv paths for local runs, else the
// single file in /input -> /output, else stdin -> stdout.
let inPath = process.argv[2];
let outPath = process.argv[3];
if (!inPath) {
  try {
    const names = readdirSync('/input')
      .filter((name) => name.endsWith('.in'))
      .sort();
    if (names.length > 0) {
      inPath = '/input/' + names[0];
      outPath = '/output/' + names[0].replace(/\.in$/, '.out');
    }
  } catch {
    // No /input directory: fall through to stdin.
  }
}

const input = inPath ? readFileSync(inPath) : readFileSync(0);
const n = input.length;

let out = Buffer.allocUnsafe(n + 16);
let op = 0;
let i = 0;

while (i < n) {
  if (op + 11 > out.length) {
    const bigger = Buffer.allocUnsafe(out.length * 2 + 16);
    out.copy(bigger, 0, 0, op);
    out = bigger;
  }

  // First non-space character of the line.
  let code = -2;
  while (i < n && (code = table[input[i]]) === -2) i++;
  if (i >= n || code === -3) {
    // Empty or spaces-only line.
    if (i < n) i++;
    out[op++] = 88; out[op++] = 88; out[op++] = 32;
    out[op++] = 73; out[op++] = 78; out[op++] = 86; out[op++] = 65;
    out[op++] = 76; out[op++] = 73; out[op++] = 68; out[op++] = 10;
    continue;
  }
  if (code < 74) {
    // First character is not an ASCII letter.
    const j = input.indexOf(10, i);
    i = j < 0 ? n : j + 1;
    out[op++] = 88; out[op++] = 88; out[op++] = 32;
    out[op++] = 73; out[op++] = 78; out[op++] = 86; out[op++] = 65;
    out[op++] = 76; out[op++] = 73; out[op++] = 68; out[op++] = 10;
    continue;
  }
  const c0 = code - 9; // uppercase byte of first letter
  const v0 = code - 64; // its IBAN value, 10..35
  i++;

  // Second non-space character.
  code = -2;
  while (i < n && (code = table[input[i]]) === -2) i++;
  if (i >= n || code === -3 || code < 74) {
    if (i < n && code !== -3) {
      const j = input.indexOf(10, i);
      i = j < 0 ? n : j + 1;
    } else if (i < n) {
      i++;
    }
    out[op++] = 88; out[op++] = 88; out[op++] = 32;
    out[op++] = 73; out[op++] = 78; out[op++] = 86; out[op++] = 65;
    out[op++] = 76; out[op++] = 73; out[op++] = 68; out[op++] = 10;
    continue;
  }
  const c1 = code - 9;
  const v1 = code - 64;
  i++;

  // Rest of the line: two check digits, then the body.
  let pos = 2;
  let check = 0;
  let acc = 0;
  let ok = true;
  while (i < n) {
    code = table[input[i++]];
    if (code >= 0) {
      pos++;
      if (pos > 34) {
        ok = false;
        const j = input.indexOf(10, i);
        i = j < 0 ? n : j + 1;
        break;
      }
      if (pos <= 4) {
        if (code >= 74) {
          ok = false;
          const j = input.indexOf(10, i);
          i = j < 0 ? n : j + 1;
          break;
        }
        check = check * 10 + code;
      } else if (code < 74) {
        acc = acc * 10 + code;
        if (acc > 1000000) acc %= 97;
      } else {
        acc = acc * 100 + (code - 64);
        if (acc > 1000000) acc %= 97;
      }
    } else if (code === -2) {
      continue;
    } else if (code === -3) {
      break;
    } else {
      ok = false;
      const j = input.indexOf(10, i);
      i = j < 0 ? n : j + 1;
      break;
    }
  }

  const valid =
    ok &&
    pos >= 15 &&
    ((acc % 97) * 27 + (v0 * 100 + v1) * 100 + check) % 97 === 1;

  out[op++] = c0;
  out[op++] = c1;
  out[op++] = 32;
  if (valid) {
    out[op++] = 86; out[op++] = 65; out[op++] = 76;
    out[op++] = 73; out[op++] = 68; out[op++] = 10;
  } else {
    out[op++] = 73; out[op++] = 78; out[op++] = 86; out[op++] = 65;
    out[op++] = 76; out[op++] = 73; out[op++] = 68; out[op++] = 10;
  }
}

const result = out.subarray(0, op);
if (outPath) {
  try {
    writeFileSync(outPath, result);
  } catch {
    const slash = outPath.lastIndexOf('/');
    if (slash > 0) mkdirSync(outPath.slice(0, slash), { recursive: true });
    writeFileSync(outPath, result);
  }
} else {
  writeFileSync(1, result);
}
