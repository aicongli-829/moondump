// Crosscheck: the CLI's stack-walk output vs independent extraction from stack_oracle.js.
// Stack-backed frames (unwind-info/cfi/win/fp/scan) must have their exact (slot, address) pair in SLOTS.
// Deterministic cfi/win frames marked `direct` recover a caller in registers without a stack
// slot; their address and module attribution are checked against the independently read MODULES
// list instead. Context frames need no slot. The oracle takes the last overlapping module hit,
// while the CLI takes the first, so an overlap is reported rather than hidden.
//
// Usage (repo root, requires node):
//   node testdata/oracle/stack_oracle.js testdata/test.dmp > /tmp/golden.txt
//   moon run cmd/main --target native -- testdata/test.dmp > /tmp/cli.txt
//   node testdata/oracle/stack_crosscheck.js /tmp/golden.txt test.dmp /tmp/cli.txt
// The last line prints `checked=<non-context frames> direct=<register-only frames> bad=<mismatches>`;
// bad must be 0.
const fs = require("fs");

if (process.argv.length < 5) {
  console.log(
    "usage: node testdata/oracle/stack_crosscheck.js <oracle output> <corpus name> <CLI output>",
  );
  process.exit(2);
}
const gold = fs
  .readFileSync(process.argv[2], "utf8")
  .split("\n");
const slots = {}; // "name|tid|kind" -> { slot: {v, mod, off} }
const moduleTables = {}; // "name|tid|kind" -> independently parsed module ranges
let cur = null;
for (const line of gold) {
  let m = line.match(/^#### (\S+) (\S+) tid=(\d+)/);
  if (m) {
    cur = m[1] + "|" + m[3] + "|" + (m[2] === "exception" ? "exception" : "thread");
    if (!slots[cur]) slots[cur] = {};
    continue;
  }
  if (line.startsWith("MODULES ") && cur) {
    moduleTables[cur] = JSON.parse(line.slice(8));
    continue;
  }
  if (!line.startsWith("SLOTS ") || !cur) continue;
  for (const part of line.slice(6).split(" ")) {
    const t = part.match(/^(0x[0-9a-f]+)=(0x[0-9a-f]+)(?:<([^+]+)\+(0x[0-9a-f]+))?/);
    if (t) slots[cur][t[1]] = { v: t[2], mod: t[3] || "-", off: t[4] || "-" };
  }
}

const name = process.argv[3];
const out = fs.readFileSync(process.argv[4], "utf8").split("\n");
let tid = null;
let kind = "thread";
let bad = 0;
let checked = 0;
let direct = 0;
for (const line of out) {
  let m = line.match(/#\d+\s+thread\s+(\d+)/);
  if (m) {
    tid = m[1];
    continue;
  }
  if (/exception-site context/.test(line)) {
    kind = "exception";
    continue;
  }
  if (/thread-table context/.test(line)) {
    kind = "thread";
    continue;
  }
  m = line.match(/^\s+#(\d+)\s+(0x[0-9a-f]+)\s+(context|unwind-info|cfi|win|fp|scan)\s+(context|direct|slot\s+(0x[0-9a-f]+))\s+(\S.*?)\+(0x[0-9a-f]+)\s*$/);
  if (!m || !tid) continue;
  const [, idx, addr, k, source, slot, mod, off] = m;
  if (k === "context") {
    if (source !== "context") {
      console.log(`CONTEXT-SOURCE ${name} tid=${tid} #${idx}: ${source}`);
      bad++;
    }
    continue;
  }
  checked++;
  if (source === "direct") {
    if (k !== "cfi" && k !== "win") {
      console.log(`DIRECT-KIND ${name} tid=${tid} ${kind} #${idx}: ${k}`);
      bad++;
      continue;
    }
    direct++;
    const value = BigInt(addr);
    let owner = null;
    const modules = moduleTables[name + "|" + tid + "|" + kind] || [];
    for (const candidate of modules) {
      if (value >= BigInt(candidate.base) && value < BigInt(candidate.base) + BigInt(candidate.size)) owner = candidate;
    }
    if (!owner) {
      console.log(`NO-MODULE ${name} tid=${tid} ${kind} #${idx} ${k} ${addr}`);
      bad++;
    } else if (owner.name.toLowerCase() !== mod.toLowerCase() || ("0x" + (value - BigInt(owner.base)).toString(16)) !== off) {
      console.log(`MODULE-DIRECT ${name} tid=${tid} ${kind} #${idx} ${k} ${addr}: cli=${mod}+${off} oracle=${owner.name}+0x${(value - BigInt(owner.base)).toString(16)}`);
      bad++;
    }
    continue;
  }
  const table = slots[name + "|" + tid + "|" + kind];
  if (!table) {
    console.log(`MISSING-ORACLE ${name} tid=${tid} kind=${kind}`);
    bad++;
    continue;
  }
  if (!slot) {
    console.log(`NO-SOURCE ${name} tid=${tid} ${kind} #${idx} ${k} -> ${addr}`);
    bad++;
    continue;
  }
  const g = table[slot];
  if (!g) {
    console.log(`NO-SLOT ${name} tid=${tid} ${kind} #${idx} ${k} ${slot} -> ${addr}`);
    bad++;
  } else if (g.v !== addr) {
    console.log(`VALUE ${name} tid=${tid} ${kind} ${slot}: cli=${addr} oracle=${g.v}`);
    bad++;
  } else if (g.mod.toLowerCase() !== mod.toLowerCase() || g.off !== off) {
    console.log(`MODULE ${name} tid=${tid} ${kind} ${slot} ${addr}: cli=${mod}+${off} oracle=${g.mod}+${g.off}`);
    bad++;
  }
}
console.log(`checked=${checked} direct=${direct} bad=${bad}`);
