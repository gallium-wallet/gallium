// The demo's wallet: made-up coins, addresses, fees and the signer's rules.
// No page code here, so test.js can run it. Nothing is a real key, address
// or transaction: every address fails its checksum (`fake`), so no wallet
// can pay one by mistake.
(function (root) {
  "use strict";
  const BTC = 100000000;
  const DUST = 546;
  const CHARS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

  /** Small seeded generator (mulberry32): the same wallet on every visit. */
  function random(seed) {
    let a = seed >>> 0;
    return () => {
      a = (a + 0x6d2b79f5) >>> 0;
      let t = a;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  /** Whether a bc1 address has a valid bech32 or bech32m checksum. */
  function valid(address) {
    const data = [...address.slice(3)].map((c) => CHARS.indexOf(c));
    if (data.includes(-1)) return false;
    let chk = 1;
    for (const v of [3, 3, 0, 2, 3, ...data]) {
      const top = chk >>> 25;
      chk = ((chk & 0x1ffffff) << 5) ^ v;
      [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3].forEach((g, i) => {
        if ((top >>> i) & 1) chk ^= g;
      });
    }
    chk >>>= 0;
    return chk === 1 || chk === 0x2bc830a3;
  }

  /** `0.12 000 000`, as the app and the signer write amounts. */
  function btc(sats) {
    const f = String(sats % BTC).padStart(8, "0");
    return `${Math.floor(sats / BTC)}.${f.slice(0, 2)} ${f.slice(2, 5)} ${f.slice(5)}`;
  }

  /** Sats of an amount typed in BTC; null if it is not one. */
  function parse(text) {
    const t = text.replace(/\s/g, "").replace(",", ".");
    if (!/^(\d{1,8}(\.\d{0,8})?|\.\d{1,8})$/.test(t)) return null;
    const [whole, frac = ""] = t.split(".");
    return Number(whole || 0) * BTC + Number(frac.padEnd(8, "0"));
  }

  const short = (a) => (a.length > 16 ? `${a.slice(0, 8)}…${a.slice(-6)}` : a);
  const sum = (list, f) => list.reduce((n, x) => n + f(x), 0);

  class Wallet {
    constructor(now, seed = 7) {
      this.rnd = random(seed);
      this.height = 980545;
      this.comps = [
        { id: 0, name: "Default", color: "#8e9aaf" },
        { id: 1, name: "Savings", color: "#4ca3dd" },
        { id: 2, name: "Exchange (KYC)", color: "#e0a03e" },
        { id: 3, name: "P2P", color: "#5fb46f" },
      ];
      this.addrs = [];
      this.coins = [];
      this.txs = []; // newest last
      this.log = []; // what the signer approved
      this.policy = { noMixing: true, perTx: 0, perDay: 0, feeRate: 500, feePercent: 10 };
      this.payees = [
        { label: "Rent December", amount: 12000000, addr: this.fake("p") },
        { label: "Coffee beans", amount: 45000, addr: this.fake("q") },
        { label: "New laptop", amount: 2350000, addr: this.fake("q") },
      ];
      this.thief = this.fake("q", "dem0sta7en");
      this.past(now);
    }

    int(n) {
      return Math.floor(this.rnd() * n);
    }

    hex(n) {
      return Array.from({ length: n }, () => "0123456789abcdef"[this.int(16)]).join("");
    }

    /** An address that looks right, starts bc1?dem0 and is not valid. */
    fake(kind, start = "dem0") {
      let a;
      do {
        a = `bc1${kind}${start}`;
        while (a.length < (kind === "p" ? 62 : 42)) a += CHARS[this.int(32)];
      } while (valid(a));
      return a;
    }

    comp(id) {
      return this.comps.find((c) => c.id === id);
    }

    addComp(name, color) {
      const c = { id: this.comps.length, name, color };
      this.comps.push(c);
      return c;
    }

    /** Coins change compartment; what made them is counted there too. */
    assign(coins, comp) {
      for (const c of coins) {
        c.comp = comp;
        c.tx.outs.find((o) => o.addr === c.addr && o.val === c.val && o.comp !== undefined).comp = comp;
      }
    }

    /** An address and the coins on it. */
    assignAddress(a, comp) {
      a.comp = comp;
      this.assign(this.coins.filter((c) => c.addr === a.addr), comp);
    }

    newAddress(comp, change = false, label = "") {
      const taproot = comp === 1;
      const index = this.addrs.filter((a) => a.taproot === taproot && a.change === change).length;
      const a = {
        addr: this.fake(taproot ? "p" : "q"),
        taproot,
        type: taproot ? "taproot" : "segwit",
        path: `m/${taproot ? 86 : 84}'/0'/0'/${change ? 1 : 0}/${index}`,
        comp,
        change,
        label,
        txs: 0,
      };
      this.addrs.push(a);
      return a;
    }

    /** The compartment's newest unused receiving address. */
    freshAddress(comp) {
      const free = this.addrs.filter((a) => a.comp === comp && !a.change && !a.txs);
      return free[free.length - 1] || this.newAddress(comp);
    }

    address(addr) {
      return this.addrs.find((a) => a.addr === addr);
    }

    conf(height) {
      return height === null ? 0 : this.height - height + 1;
    }

    // ---- history

    past(now) {
      const days = 420;
      const start = now - days * 86400;
      const names = ["Salary", "Savings plan", "Bought on exchange", "Sold bike", "Gift", "", "", "Invoice 104", ""];
      for (let i = 0; i < 64; i++) {
        const time = start + Math.floor(((i + this.rnd() * 0.8) * days * 86400) / 66);
        const height = this.height - Math.ceil((now - time) / 600) - 6;
        const comp = this.int(4);
        const mine = this.coins.filter((c) => c.comp === comp);
        if (this.rnd() < 0.3 && mine.length > 1) {
          const amount = Math.floor(sum(mine, (c) => c.val) * (0.05 + this.rnd() * 0.25));
          const d = this.build({ to: this.fake("q"), amount, comp, rate: 2 + this.int(12) });
          this.send(d, ["Car repair", "Holiday", "", "Furniture"][this.int(4)], time, height);
        } else {
          const val = 100000 + Math.floor(this.rnd() ** 3 * 0.3 * BTC);
          this.receive(comp, val, names[this.int(names.length)], time, height);
        }
      }
      this.receive(1, 48000000, "Savings plan", now - 4200, this.height - 5);
      this.transfer(2, 1, 3500000, now - 3100, this.height - 3);
      this.receive(3, 760000, "", now - 2400, this.height - 2);
      this.receive(0, 273000, "", now - 300, null);
    }

    /** From one compartment to another: only the fee leaves the wallet. */
    transfer(from, to, amount, time, height) {
      const d = this.build({ to: this.freshAddress(to).addr, amount, comp: from, rate: 4 });
      Object.assign(d.outs[0], { kind: "self", comp: to });
      return this.send(d, "", time, height);
    }

    record(tx) {
      tx.id = this.hex(64);
      this.txs.push(tx);
      for (const a of new Set([...tx.ins, ...tx.outs].map((x) => x.addr))) {
        const own = this.address(a);
        if (own) own.txs++;
      }
      tx.outs.forEach((o, vout) => {
        if (o.kind !== "sent") {
          this.coins.push({
            id: `${tx.id}:${vout}`, addr: o.addr, comp: o.comp, val: o.val,
            tx, external: o.kind === "received", frozen: false,
          });
        }
      });
      return tx;
    }

    receive(comp, val, label, time, height = null, to = this.freshAddress(comp)) {
      return this.record({
        ins: [], outs: [{ addr: to.addr, val, kind: "received", comp }],
        net: val, fee: null, comp, label: label || to.label, time, height, rate: 0, vsize: 0,
      });
    }

    mine() {
      this.height++;
      for (const t of this.txs) if (t.height === null) t.height = this.height;
    }

    /** What a transaction did to one compartment. */
    share(tx, comp) {
      const of = (list) => sum(list.filter((x) => x.kind !== "sent" && x.comp === comp), (x) => x.val);
      return of(tx.outs) - of(tx.ins);
    }

    balance() {
      return sum(this.coins, (c) => c.val);
    }

    // ---- the app's side: building a payment

    spendable(comp) {
      return this.coins.filter((c) => c.comp === comp && this.canSpend(c));
    }

    canSpend(c) {
      return !c.frozen && !(c.tx.height === null && c.external);
    }

    /** Throws an Error with the reason, in words for the page. With `dry`
        the figures only: no address is given out. */
    build({ to, amount, max = false, comp, coins = null, rate, rbf = true, split = 1, allowMixing = false, dry = false }) {
      const waits = (c) => (c.tx.height === null ? 1 : 0);
      const pool = coins || this.spendable(comp).sort((a, b) => waits(a) - waits(b) || b.val - a.val);
      if (coins && coins.some((c) => !this.canSpend(c))) throw new Error("A chosen coin is frozen or not confirmed yet.");
      const mixed = new Set(pool.map((c) => c.comp)).size > 1;
      if (coins && mixed && !allowMixing) throw new Error("mixing");
      const size = (ins, outs) => Math.round(10.5 + 57.5 * ins + 43 * outs);
      const fee = (ins, outs) => Math.ceil(size(ins, outs) * rate);
      let ins = [];
      let change = 0;
      let paid;
      let n = max ? 0 : split;
      if (max) {
        ins = pool;
        amount = sum(ins, (c) => c.val) - fee(ins.length, 1);
        if (!ins.length || amount < DUST) throw new Error("Not enough coins here for the fee.");
        paid = fee(ins.length, 1);
      } else {
        if (!(amount >= DUST)) throw new Error(`The smallest amount is ${DUST} sat.`);
        const need = () => amount + fee(ins.length, 1);
        if (coins) ins = pool;
        else for (const c of pool) {
          if (ins.length && sum(ins, (x) => x.val) >= need()) break;
          ins.push(c);
        }
        const have = sum(ins, (c) => c.val);
        if (!ins.length || have < need()) {
          throw new Error(coins ? "The chosen coins are not enough for the amount and the fee." : `Not enough spendable coins in ${this.comp(comp).name}.`);
        }
        while (n > 0 && have - amount - fee(ins.length, 1 + n) < DUST * n) n--;
        change = n ? have - amount - fee(ins.length, 1 + n) : 0;
        paid = have - amount - change;
      }
      if (dry) {
        const vsize = size(ins.length, 1 + n);
        return { ins: ins.map((c) => c.id), amount, change, changes: n, fee: paid, vsize, rate: paid / vsize };
      }
      const outs = [{ addr: to, val: amount, kind: "sent" }];
      let left = change;
      for (let i = 0; i < n; i++) {
        const spare = left - DUST * (n - i);
        const val = i === n - 1 ? left : DUST + Math.floor((spare / (n - i)) * (0.5 + this.rnd()));
        left -= val;
        outs.push({ val, kind: "change", comp, addr: "" });
      }
      const vsize = size(ins.length, outs.length);
      for (const o of outs) if (!o.addr) o.addr = this.newAddress(comp, true).addr;
      return {
        ins: ins.map((c) => ({ id: c.id, addr: c.addr, val: c.val, comp: c.comp })),
        outs, amount, change, fee: paid, vsize, rate: paid / vsize, comp, rbf,
      };
    }

    // ---- the signer's side

    /** The rules a payment breaks, as core::policy::check has them. */
    check(d, now) {
      const p = this.policy;
      const out = [];
      const comps = new Set(d.ins.map((i) => i.comp)).size;
      if (p.noMixing && comps > 1) out.push({ rule: "mixing", args: [comps] });
      if (p.perTx && d.amount > p.perTx) out.push({ rule: "send", args: [btc(d.amount) + " BTC", btc(p.perTx) + " BTC"] });
      const earlier = sum(this.log.filter((a) => a.time + 86400 > now), (a) => a.sent);
      if (p.perDay && d.amount + earlier > p.perDay) {
        out.push({ rule: "daily", args: [btc(d.amount) + " BTC", btc(earlier) + " BTC", btc(p.perDay) + " BTC"] });
      }
      const rate = Math.floor(d.fee / d.vsize);
      if (p.feeRate && rate > p.feeRate) out.push({ rule: "feeRate", args: [rate, p.feeRate] });
      const percent = Math.floor((d.fee * 100) / d.amount);
      if (p.feePercent && percent > p.feePercent) out.push({ rule: "feePercent", args: [percent, p.feePercent] });
      return out;
    }

    summary(d) {
      const o = d.outs[0];
      return `${btc(o.val)} BTC to ${short(o.addr)}; fee ${d.fee} sat`;
    }

    approve(d, now) {
      this.log.push({ time: now, sent: d.amount, fee: d.fee, summary: this.summary(d) });
    }

    /** The signed payment goes out: its coins are spent, change comes in. */
    send(d, label, time, height = null) {
      const spent = new Set(d.ins.map((i) => i.id));
      this.coins = this.coins.filter((c) => !spent.has(c.id));
      return this.record({
        ins: d.ins, outs: d.outs, net: -((d.outs[0].kind === "self" ? 0 : d.amount) + d.fee), fee: d.fee, comp: d.comp, label,
        time, height, rate: d.rate, vsize: d.vsize, rbf: d.rbf,
      });
    }
  }

  // ---- QR codes: byte mode, error correction L, versions 3 and 4, which
  // is all a bc1 address needs. Rows of booleans.

  function qr(text) {
    const v = text.length <= 53 ? 3 : 4;
    if (text.length > 78) throw new Error("too long for a QR code here");
    const [words, ecc] = v === 3 ? [55, 15] : [80, 20];
    const n = 17 + 4 * v;
    let bits = "0100" + text.length.toString(2).padStart(8, "0");
    for (const c of text) bits += c.charCodeAt(0).toString(2).padStart(8, "0");
    bits += "0000";
    const data = bits.match(/.{8}/g).map((b) => parseInt(b, 2));
    for (let i = 0; data.length < words; i++) data.push(i % 2 ? 17 : 236);

    const mul = (a, b) => {
      let r = 0;
      for (; b; b >>= 1) {
        if (b & 1) r ^= a;
        a = (a << 1) ^ (a & 128 ? 0x11d : 0);
      }
      return r;
    };
    let gen = [1];
    for (let i = 0, x = 1; i < ecc; i++, x = mul(x, 2)) {
      const next = [...gen, 0];
      gen.forEach((g, k) => (next[k + 1] ^= mul(g, x)));
      gen = next;
    }
    const rest = [...data, ...Array(ecc).fill(0)];
    for (let i = 0; i < words; i++) {
      const f = rest[i];
      gen.forEach((g, k) => (rest[i + k] ^= mul(g, f)));
    }
    const all = [...data, ...rest.slice(words)].map((b) => b.toString(2).padStart(8, "0")).join("");

    const m = Array.from({ length: n }, () => Array(n).fill(null));
    const square = (r, c, size, dark) => {
      for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
        if (m[r + y] && m[r + y][c + x] !== undefined) m[r + y][c + x] = dark(Math.max(Math.abs(y - (size >> 1)), Math.abs(x - (size >> 1))));
      }
    };
    for (const [r, c] of [[-1, -1], [-1, n - 8], [n - 8, -1]]) square(r, c, 9, (d) => d !== 2 && d !== 4);
    square(n - 9, n - 9, 5, (d) => d !== 1);
    for (let i = 8; i < n - 8; i++) m[6][i] = m[i][6] = i % 2 === 0;
    m[n - 8][8] = true;
    const format = "111011111000100"; // level L, mask 0
    [...format].forEach((b, i) => {
      const on = b === "1";
      if (i < 8) m[8][i < 6 ? i : i + 1] = on;
      else m[i === 8 ? 7 : 14 - i][8] = on;
      if (i < 7) m[n - 1 - i][8] = on;
      else m[8][n - 15 + i] = on;
    });
    let k = 0;
    for (let c = n - 1, up = true; c > 0; c -= 2, up = !up) {
      if (c === 6) c--;
      for (let i = 0; i < n; i++) {
        const r = up ? n - 1 - i : i;
        for (const x of [c, c - 1]) {
          if (m[r][x] === null) m[r][x] = (all[k++] === "1") !== ((r + x) % 2 === 0);
        }
      }
    }
    return m;
  }

  const Model = { Wallet, btc, parse, short, valid, qr, BTC };
  if (typeof module !== "undefined") module.exports = Model;
  else root.Model = Model;
})(typeof window === "undefined" ? globalThis : window);
