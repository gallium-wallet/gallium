// Tests of the demo's model: node site/demo/test.js (make site runs them
// when there is a node).
"use strict";
const test = require("node:test");
const assert = require("node:assert");
const { Wallet, btc, parse, valid, qr, BTC } = require("./model.js");

const NOW = 1798200000;
const wallet = () => new Wallet(NOW);
const total = (list) => list.reduce((n, x) => n + x.val, 0);

test("the checksum test knows real addresses", () => {
  // BIP 173 and BIP 350 examples.
  assert(valid("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"));
  assert(valid("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"));
  assert(!valid("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"));
});

test("no address of the demo can be paid", () => {
  const w = wallet();
  for (let i = 0; i < 200; i++) w.newAddress(i % 4);
  const all = [...w.addrs, ...w.payees].map((a) => a.addr).concat(w.thief, w.txs.flatMap((t) => t.outs.map((o) => o.addr)));
  for (const a of all) {
    assert.match(a, /^bc1[qp]dem0/);
    assert(!valid(a), a);
  }
});

test("amounts", () => {
  assert.equal(btc(12000000), "0.12 000 000");
  assert.equal(btc(1315659228), "13.15 659 228");
  assert.equal(parse("0.12"), 12000000);
  assert.equal(parse("0.12 000 001"), 12000001);
  assert.equal(parse(".5"), BTC / 2);
  for (const bad of ["", ".", "x", "-1", "1.123456789", "1.2.3"]) assert.equal(parse(bad), null, bad);
});

test("history adds up to the coins", () => {
  const w = wallet();
  assert.equal(w.txs.reduce((n, t) => n + t.net, 0), w.balance());
  assert(w.spendable(1).length > 2);
  for (let i = 1; i < w.txs.length; i++) assert(w.txs[i].time >= w.txs[i - 1].time);
  assert(w.txs.every((t) => t.height === null || t.height <= w.height));
});

test("each compartment's history adds up to its coins, also after assigning", () => {
  const w = wallet();
  const adds = () => {
    for (const { id } of w.comps) {
      assert.equal(w.txs.reduce((n, t) => n + w.share(t, id), 0), total(w.coins.filter((c) => c.comp === id)), `compartment ${id}`);
    }
  };
  adds();
  w.assign(w.coins.slice(0, 3), 3);
  w.assignAddress(w.addrs.find((a) => a.addr === w.coins[9].addr), 0);
  adds();
  w.send(w.build({ to: w.payees[0].addr, amount: 1000000, comp: 1, rate: 6 }), "x", NOW);
  adds();
  assert.equal(w.txs.reduce((n, t) => n + t.net, 0), w.balance());
});

test("a transfer to oneself costs only the fee", () => {
  const t = wallet().txs.find((x) => x.outs[0].kind === "self");
  assert.equal(t.net, -t.fee);
  assert.notEqual(t.comp, t.outs[0].comp);
});

test("a payment spends one compartment, keeps every sat and changes back to it", () => {
  const w = wallet();
  for (const split of [1, 3]) {
    const d = w.build({ to: w.payees[0].addr, amount: 12000000, comp: 1, rate: 6, split });
    assert.equal(total(d.ins), total(d.outs) + d.fee);
    assert(d.ins.every((i) => i.comp === 1));
    assert.equal(d.outs.length, 1 + split);
    assert(d.outs.slice(1).every((o) => o.comp === 1 && o.val >= 546));
    assert(d.rate >= 6);
  }
  const before = w.balance();
  const d = w.build({ to: w.payees[0].addr, amount: 12000000, comp: 1, rate: 6 });
  w.send(d, "x", NOW);
  assert.equal(w.balance(), before - d.amount - d.fee);
});

test("the preview has the payment's figures and gives out no address", () => {
  const w = wallet();
  const given = w.addrs.length;
  for (const more of [{}, { split: 3 }, { max: true }]) {
    const ask = { to: w.payees[0].addr, amount: 12000000, comp: 1, rate: 6, ...more };
    const e = w.build({ ...ask, dry: true });
    assert.equal(w.addrs.length, given);
    const d = new Wallet(NOW).build(ask);
    for (const k of ["amount", "change", "fee", "vsize", "rate"]) assert.equal(e[k], d[k], k);
    assert.deepEqual(e.ins, d.ins.map((i) => i.id));
    assert.equal(e.changes, d.outs.length - 1);
  }
});

test("max leaves nothing; too much and too little are refused", () => {
  const w = wallet();
  const d = w.build({ to: "x", max: true, comp: 2, rate: 3 });
  assert.equal(d.change, 0);
  assert.equal(total(d.ins), d.amount + d.fee);
  assert.equal(d.ins.length, w.spendable(2).length);
  assert.throws(() => w.build({ to: "x", amount: 100 * BTC, comp: 2, rate: 3 }), /Not enough/);
  assert.throws(() => w.build({ to: "x", amount: 100, comp: 2, rate: 3 }), /smallest/);
});

test("frozen and unconfirmed coins from others are not spent", () => {
  const w = wallet();
  const c = w.coins.find((x) => x.tx.height === null);
  assert(!w.canSpend(c));
  w.mine();
  assert(w.canSpend(c));
  c.frozen = true;
  assert(!w.canSpend(c));
  assert.throws(() => w.build({ to: "x", amount: 1000, comp: 0, coins: [c], rate: 1 }), /frozen/);
});

test("mixing: the app asks, the signer refuses all the same", () => {
  const w = wallet();
  const coins = [w.spendable(1)[0], w.spendable(2)[0]];
  const ask = { to: "x", amount: 100000, comp: 1, coins, rate: 5 };
  assert.throws(() => w.build(ask), /mixing/);
  const d = w.build({ ...ask, allowMixing: true });
  assert.deepEqual(w.check(d, NOW).map((v) => v.rule), ["mixing"]);
  w.policy.noMixing = false;
  assert.deepEqual(w.check(d, NOW), []);
});

test("limits", () => {
  const w = wallet();
  const d = w.build({ to: "x", amount: 12000000, comp: 1, rate: 6 });
  assert.deepEqual(w.check(d, NOW), []);
  w.policy.perTx = 12000000;
  assert.deepEqual(w.check(d, NOW), []);
  w.policy.perTx = 5000000;
  assert.deepEqual(w.check(d, NOW)[0], { rule: "send", args: ["0.12 000 000 BTC", "0.05 000 000 BTC"] });
  w.policy.perTx = 0;
  w.policy.perDay = 20000000;
  w.approve(d, NOW);
  assert.equal(w.check(d, NOW)[0].rule, "daily");
  assert.deepEqual(w.check(d, NOW + 86400), []);
  const small = w.build({ to: "x", amount: 10000, comp: 1, rate: 50 });
  assert.equal(w.check(small, NOW + 90000)[0].rule, "feePercent");
});

test("QR codes have their fixed patterns", () => {
  for (const [text, n] of [["x".repeat(42), 29], ["x".repeat(62), 33]]) {
    const m = qr(text);
    assert.equal(m.length, n);
    assert(m.every((r) => r.length === n && r.every((x) => typeof x === "boolean")));
    assert.deepEqual(m[0].slice(0, 8), [true, true, true, true, true, true, true, false]);
  }
});
