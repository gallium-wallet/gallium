// The demo page: Gallium on the left, Gallium Signer on the right, drawn
// after the real ones. The wallet is in model.js; nothing leaves the page.
(function () {
  "use strict";
  const { Wallet, btc, parse, short, qr } = window.Model;
  const TEXT = JSON.parse(document.getElementById("texts").textContent);
  const PASSWORD = "demo";
  const HOLD_MS = 1200;
  const WALLET = "Demo wallet 1";
  const $ = (id) => document.getElementById(id);
  const now = () => Math.floor(Date.now() / 1000);

  /** A text of the programs with its {…} filled in, in order. */
  const t = (key, ...args) => TEXT[key].replace(/\{[^}]*\}/g, () => String(args.shift()));
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
  const lines = (s) => esc(s).replace(/\n/g, "<br>");
  const date = (s) => new Date(s * 1000).toISOString().slice(0, 16).replace("T", " ");
  const net = (n) => (n < 0 ? "−" : "+") + btc(Math.abs(n));

  let w, app, signer, wire, done, picked, hacked, drained;

  function reset() {
    w = new Wallet(now());
    app = { open: false, tab: "history", dialog: null, note: "", filter: "", search: "", selected: new Set(), recvComp: 0, recv: null, recvLabel: "", details: false, change: false, send: null };
    app.send = freshSend(0);
    signer = { skin: 0, pages: [], page: 0, wallet: "", password: "", shift: false, then: null, reject: null, hold: 0, led: "idle", menu: false, window: null, status: "" };
    wire = [];
    done = new Set();
    picked = null;
    hacked = drained = false;
    idle();
    draw();
  }

  function freshSend(i) {
    const p = w.payees[i];
    return { payee: i, desc: p.label, amount: btc(p.amount).replace(/ /g, "").replace(/0+$/, ""), max: false, comp: 1, to: null, coins: [], allow: false, mix: "", fee: 1, custom: "", more: false, all: false, rbf: true, split: 1, error: "" };
  }

  // ------------------------------------------------------------ things to try

  const TASKS = [
    ["open", "Open the wallet", `Click <b>Open wallet</b>. The password is asked on the signer, never in the app. It is <b>${PASSWORD}</b>: type it there and press ✓.`],
    ["send", "Prepare a payment", "Go to <b>Send</b>. An example is filled in, and what it costs stands beside it. Click <b>Review transaction…</b> to see where every coin goes, then <b>Continue to signer…</b>"],
    ["sign", "Check it on the signer", "The signer shows what it worked out by itself. Go through it with ✓. On the last page <b>hold ✓</b> until the bar is full."],
    ["broadcast", "Send it", "Back in Gallium, the payment is signed but not sent yet. Click <b>Broadcast</b>. Then add a block below to confirm it."],
    ["receive", "Receive coins", "Go to <b>Receive</b> and click <b>Show on Gallium Signer</b>: the signer works out the address itself, so you can compare the two."],
    ["mix", "Try to mix compartments", "In <b>Coins</b>, tick coins of two colours and use <b>Spend selected…</b> to pay with them. Allow it in the app by typing MIX, then sign. The signer still says no."],
    ["limit", "Set a spending limit", "On the signer, open <b>≡</b> → <b>Settings…</b>, set the most per transaction to 0.05 and save. Then try to send 0.12."],
    ["hack", "Hack the app", "Turn on <b>Pretend Gallium is hacked</b> below and make a payment. The app looks as always. Compare the address on the signer, and press ✕."],
  ];

  const current = () => picked || (TASKS.find(([id]) => !done.has(id)) || [null])[0];

  function finish(id) {
    done.add(id);
    if (picked === id) picked = null;
  }

  function drawCoach() {
    const id = current();
    const task = TASKS.find((x) => x[0] === id);
    $("coach").innerHTML = `
      <div class="now" role="status">${task ? `<strong>${task[1]}</strong><p>${task[2]}</p>` : "<strong>That was everything</strong><p>Keep playing, or start over. The real one is a build away.</p>"}</div>
      <ol>${TASKS.map(([k, title], i) => `<li><button data-do="task" data-arg="${k}" class="${done.has(k) ? "done" : ""}" ${k === id ? 'aria-current="step"' : ""}>${done.has(k) ? "✓" : i + 1} ${title}</button></li>`).join("")}</ol>`;
  }

  // ------------------------------------------------------------ between them

  function pass(from, text) {
    wire.unshift({ from, text });
    wire.length = Math.min(wire.length, 5);
    drawWire(true);
  }

  function drawWire(moving) {
    $("wire").innerHTML = wire.length
      ? wire.map((m, i) => `<li class="${moving && !i ? "new" : ""}"><span>${m.from === "app" ? "Gallium" : "Gallium Signer"}</span><i aria-hidden="true">→</i><span>${m.from === "app" ? "Gallium Signer" : "Gallium"}</span><b>${esc(m.text)}</b></li>`).join("")
      : '<li class="none">Nothing yet. Open the wallet to see what the two programs tell each other.</li>';
  }

  // ------------------------------------------------------------ the signer

  const page = (kind, title, more) => ({ kind, title, big: "", body: "", unit: "", ...more });
  const idlePage = () => page("text", "IDLE", { big: "Ready", body: t("connected", "Gallium", app.open ? `open: ${WALLET}` : "no wallet open") });

  function idle() {
    Object.assign(signer, { pages: [idlePage()], page: 0, idle: true, led: "idle", wallet: "", then: null, reject: null, password: "", hold: 0 });
  }

  /** Shows pages; `then` after the last ✓, `reject` when ✕ ends it. */
  function ask(pages, then, reject, led = "ask") {
    Object.assign(signer, { pages, page: 0, idle: false, led, wallet: WALLET, then, reject, password: "", hold: 0, menu: false, window: null });
    draw();
  }

  function result(ok, body) {
    ask([page("result", "DONE", { big: ok ? "✓" : "✕", body, bad: !ok })], null, null, ok ? "idle" : "alert");
  }

  const busy = () => !signer.idle && signer.pages[0].kind !== "result";

  function next() {
    const p = signer.pages[signer.page];
    if (signer.idle || p.kind === "hold") return;
    if (p.kind === "password") return enterPassword();
    if (signer.page < signer.pages.length - 1) {
      signer.page++;
      return draw();
    }
    confirm();
  }

  function confirm() {
    const then = signer.then;
    idle();
    if (then) then();
    draw();
  }

  function back() {
    if (signer.idle) return;
    if (signer.page > 0) {
      signer.page--;
      return draw();
    }
    const reject = signer.reject;
    if (!busy()) idle();
    else {
      result(false, t("rejected"));
      if (reject) reject();
    }
    draw();
  }

  function enterPassword() {
    const p = signer.pages[signer.page];
    if (signer.password === PASSWORD) return confirm();
    signer.password = "";
    p.unit = t("wrong");
    draw();
  }

  function key(k) {
    const p = signer.pages[signer.page];
    if (p.kind !== "password") return;
    if (k === "ok") return enterPassword();
    if (k === "shift") signer.shift = !signer.shift;
    else if (k === "del") signer.password = signer.password.slice(0, -1);
    else if (signer.password.length < 40) signer.password += signer.shift ? k.toUpperCase() : k;
    drawSigner();
  }

  function reviewPages(d) {
    const pages = [page("text", t("request"), { big: t("signTransaction"), body: `1 recipient${d.change ? " · change" : ""} · fee` })];
    const [to, ...change] = d.outs;
    pages.push(page("amount", "SEND", { big: btc(to.val), unit: "BTC", body: `${to.val} sat` }));
    pages.push(page("address", "TO", { address: to.addr, body: t("someoneElse") }));
    for (const c of change) {
      pages.push(page("address", "CHANGE", { big: `${btc(c.val)} BTC`, address: c.addr, body: `yours: ${w.address(c.addr).path}`, ours: true }));
    }
    pages.push(page("amount", "FEE", { big: String(d.fee), unit: "sat", body: `${d.rate.toFixed(1)} sat/vB · ${d.vsize} vB\n${((d.fee * 100) / d.amount).toFixed(2)} % of the amount` }));
    pages.push(page("hold", t("sign"), { big: `Send ${btc(d.amount)} BTC`, body: t("feeLine", d.fee, d.rbf ? t("replaceable") : "final") }));
    return pages;
  }

  /** The signer's whole answer to a payment: refuse, or show and wait. */
  function signerSigns(d, signed, failed) {
    const broken = w.check(d, now());
    if (broken.length) {
      const pages = [page("text", t("request"), { warn: true, big: t("signTransaction"), body: w.summary(d).replace("; ", "\n") })];
      for (const v of broken) pages.push(page("text", "POLICY", { warn: true, big: t(`${v.rule}Title`), body: t(v.rule, ...v.args) }));
      pages.push(page("text", t("notSigned"), { warn: true, big: "Refused", body: t("notAllowed") }));
      const why = t("refusedByPolicy", broken.map((v) => t(`${v.rule}Title`).toLowerCase()).join(", "));
      return ask(pages, () => {
        result(false, t("refused"));
        failed(why, broken.map((v) => v.rule));
      }, () => failed("rejected on the signer", broken.map((v) => v.rule)), "alert");
    }
    ask(reviewPages(d), () => {
      w.approve(d, now());
      result(true, t("signed"));
      signed();
    }, () => failed("rejected on the signer", []));
  }

  const KEYS = ["1234567890", "qwertyuiop", "asdfghjkl-", "zxcvbnm,./"];

  function screen(p) {
    if (p.kind === "password") {
      return `<p class="phrase">◆ amber falcon ◆</p><p class="tiny line">${t("phrase")}</p><p class="ink">${lines(p.body)}</p>
        <p class="field" aria-label="Password, ${signer.password.length} characters">${"●".repeat(signer.password.length)}<i></i></p><p class="tiny bad" role="alert">${esc(p.unit)}</p>`;
    }
    if (p.kind === "amount") return `<p class="amount"><b>${esc(p.big)}</b> ${p.unit}</p><p>${lines(p.body)}</p>`;
    if (p.kind === "address") {
      const g = p.address.match(/.{1,4}/g);
      return `${p.big ? `<p class="ink"><b>${esc(p.big)}</b></p>` : ""}<p class="groups" aria-label="${p.address}">${g.map((x, i) => `<span class="${!i || i === g.length - 1 ? "end" : ""}">${x}</span>`).join("")}</p>
        <p class="tiny ${p.ours ? "ours" : ""}">${p.ours ? "✓ " : ""}${lines(p.body)}</p>`;
    }
    if (p.kind === "qr") return `<div class="qr">${qrSvg(p.address)}</div><p class="tiny">${lines(p.body)}</p>`;
    if (p.kind === "result") return `<p class="mark ${p.bad ? "bad" : ""}">${p.big}</p><p class="ink">${lines(p.body)}</p>`;
    return `<h3>${esc(p.big)}</h3><p>${lines(p.body)}</p>${p.kind === "hold" ? '<div class="bar"><i id="bar"></i></div>' : ""}`;
  }

  const SKINS = ["Graphite", "Titanium", "Signal Orange", "Paper"];
  const MODELS = ["S·1", "T·1", "O·1", "E·1"];

  function drawSigner() {
    const p = signer.pages[signer.page];
    const n = signer.pages.length;
    const last = signer.page === n - 1;
    const no = signer.idle || p.kind === "result" ? "" : signer.page ? "✕ back" : "✕ reject";
    const yes = signer.idle ? "" : p.kind === "hold" ? t("holdToSign") : p.kind === "password" ? "✓ enter" : p.kind === "result" ? "✓ done" : last ? "✓ ok" : "✓ next";
    // Where the signer covers the app (phones), what the app says it pays.
    const g = app.dialog;
    const says = !signer.idle && g && g.state === "busy" ? g.draft.outs[0].addr.match(/.{1,4}/g).join(" ") : "";
    keepFocus($("signer"), `
      ${says ? `<p class="says">Gallium says it pays <span class="mono">${says}</span></p>` : ""}
      <div class="device skin${signer.skin}">
        <div class="top"><i class="led ${signer.led}"></i><b>GALLIUM</b><span>${MODELS[signer.skin]}</span>
          <button data-do="menu" data-key="menu" aria-label="Signer menu" aria-expanded="${signer.menu}">≡</button></div>
        ${signer.menu ? `<div class="menu"><small>THEME</small>${SKINS.map((s, i) => `<button data-do="skin" data-arg="${i}">${i === signer.skin ? "✓" : "&nbsp;"} ${s}</button>`).join("")}<hr><button data-do="settings">&nbsp; Settings…</button><button data-do="approvals">&nbsp; Approvals…</button></div>` : ""}
        <div class="bezel"><div class="screen" aria-live="polite">
          <div class="title ${p.warn ? "bad" : ""}"><span>${p.title}</span><span>${n > 1 ? `${signer.page + 1}/${n}` : ""}</span></div>
          ${signer.wallet ? `<div class="wallet">▸ ${signer.wallet}</div>` : ""}
          <div class="page ${p.kind}">${screen(p)}</div>
          <div class="hints"><span>${no}</span><span class="${p.kind === "hold" ? "accent" : ""}">${yes}</span></div>
        </div></div>
        <div class="buttons">
          <button data-do="no" data-key="no" aria-label="✕ ${no ? no.slice(2) : ""}" ${signer.idle ? "disabled" : ""}><svg viewBox="0 0 20 20"><path d="M3 3l14 14M17 3L3 17"/></svg></button>
          <button data-do="yes" data-key="yes" id="yes" class="${p.kind === "hold" ? "ring" : ""}" aria-label="${yes || "✓"}" ${signer.idle ? "disabled" : ""}><svg viewBox="0 0 20 20"><path d="M2 11l6 6L18 4"/></svg></button>
        </div>
        ${p.kind === "password" ? `<div class="keys">${KEYS.map((r) => `<div>${[...r].map((k) => `<button data-do="key" data-arg="${k}" data-key="k${k}">${signer.shift ? k.toUpperCase() : k}</button>`).join("")}</div>`).join("")}
          <div><button data-do="key" data-arg="shift" data-key="shift" aria-label="shift" aria-pressed="${signer.shift}">⇧</button><button class="space" data-do="key" data-arg=" ">space</button><button data-do="key" data-arg="del" data-key="del">del</button><button class="ok" data-do="key" data-arg="ok">ok</button></div></div>` : ""}
        <div class="engraved">${t("offline")}</div>
      </div>`);
    document.body.classList.toggle("signing", !signer.idle);
    drawSignerWindow();
  }

  function drawSignerWindow() {
    const box = $("signer-window");
    box.hidden = !signer.window;
    if (!signer.window) return void (box.innerHTML = "");
    const v = (n) => (n ? String(n / 1e8) : "");
    const p = w.policy;
    box.innerHTML = signer.window === "settings"
      ? `<div role="dialog" aria-label="Gallium Signer settings"><h3>Wallet policy</h3>
          ${app.open ? `<p>${t("policyNote")}</p>
          <label class="check"><input type="checkbox" id="p-mix" ${p.noMixing ? "checked" : ""}> ${t("keepApart")}</label>
          <label>${t("perTx")} <input id="p-tx" inputmode="decimal" placeholder="no limit" value="${v(p.perTx)}"> BTC</label>
          <label>${t("perDay")} <input id="p-day" inputmode="decimal" placeholder="no limit" value="${v(p.perDay)}"> BTC</label>
          <label>${t("maxRate")} <input id="p-rate" inputmode="numeric" placeholder="no limit" value="${p.feeRate || ""}"> sat/vB</label>
          <label>${t("maxFee")} <input id="p-fee" inputmode="numeric" placeholder="no limit" value="${p.feePercent || ""}"> %</label>
          <p role="status">${esc(signer.status)}</p>` : "<p>Open a wallet in Gallium to set its limits.</p>"}
          <div class="row">${app.open ? `<button class="primary" data-do="save-policy">${t("savePolicy")}</button>` : ""}<button data-do="close-window">Close</button></div></div>`
      : `<div role="dialog" aria-label="Gallium Signer approvals"><h3>${t("approvedHere")}</h3>
          ${w.log.length ? `<div class="scroll"><table><tr><th>Time (UTC)</th><th>What was signed</th></tr>${[...w.log].reverse().map((a) => `<tr><td>${date(a.time)}</td><td>${esc(a.summary)}</td></tr>`).join("")}</table></div>` : `<p>${t("nothingApproved")}</p>`}
          <div class="row"><button data-do="close-window">Close</button></div></div>`;
  }

  function savePolicy() {
    const value = (id, of) => {
      const s = $(id).value.trim();
      return s === "" ? 0 : of(s);
    };
    const whole = (s) => (/^\d{1,6}$/.test(s) ? Number(s) : null);
    const p = { noMixing: $("p-mix").checked, perTx: value("p-tx", parse), perDay: value("p-day", parse), feeRate: value("p-rate", whole), feePercent: value("p-fee", whole) };
    if (Object.values(p).includes(null)) signer.status = "One of these is not a number.";
    else {
      w.policy = p;
      signer.status = "Saved.";
    }
    drawSignerWindow();
  }

  // ---- holding ✓

  let holding = false;
  let lastFrame = 0;

  function holdStart() {
    if (holding || signer.pages[signer.page].kind !== "hold") return;
    holding = true;
    lastFrame = performance.now();
    requestAnimationFrame(holdStep);
  }

  function holdStep(time) {
    if (signer.pages[signer.page].kind !== "hold") return void (holding = false);
    const dt = Math.max(0, time - lastFrame);
    lastFrame = time;
    signer.hold = Math.max(0, Math.min(1, signer.hold + (holding ? dt / HOLD_MS : -dt / 200)));
    if ($("bar")) $("bar").style.width = `${signer.hold * 100}%`;
    if (signer.hold >= 1) {
      holding = false;
      swallow = true;
      return confirm();
    }
    if (holding || signer.hold > 0) requestAnimationFrame(holdStep);
  }

  // The release of the press that signed is not another click.
  let swallow = false;

  // ------------------------------------------------------------ the app

  function openWallet() {
    if (busy()) return;
    pass("app", "Please open Demo wallet 1");
    ask([page("password", t("unlock"), { body: t("open", WALLET) })], () => {
      app.open = true;
      app.note = "";
      finish("open");
      pass("signer", "Addresses and history. No password, no keys");
      result(true, `${t("opened")}\n${WALLET}`);
    }, () => {
      app.note = "rejected on the signer";
      pass("signer", "Rejected");
    }, "alert");
  }

  function sendError(e) {
    app.send.error = e;
    draw();
  }

  const sendCoins = () => app.send.coins.map((id) => w.coins.find((c) => c.id === id)).filter(Boolean);
  const mixed = () => sendCoins().some((c) => c.comp !== app.send.comp);

  // Slow, Normal and Fast, with the rough wait; the fourth is one's own.
  const FEES = [["Slow", "~4 h", 2], ["Normal", "~1 h", 6], ["Fast", "~20 min", 12]];
  const agreed = (x) => x.allow && x.mix.trim() === "MIX";
  const many = (n) => `${n} coin${n === 1 ? "" : "s"}`;

  function rate() {
    const s = app.send;
    if (s.fee < 3) return FEES[s.fee][2];
    const r = Number(s.custom.trim().replace(",", ".") || NaN);
    return r >= 1 && r <= 10000 ? r : 0;
  }

  /** What the Send page asks for, with these coins; throws what is missing. */
  function request(coins = sendCoins(), r = rate()) {
    const s = app.send;
    const amount = s.max ? 0 : parse(s.amount);
    if (amount === null) throw new Error(s.amount.trim() ? `invalid amount "${s.amount}"` : "Enter an amount, or tick Max.");
    if (!r) throw new Error("Enter a rate between 1 and 10000 sat/vB.");
    return { to: w.payees[s.payee].addr, amount, max: s.max, comp: s.comp, coins: coins.length ? coins : null, rate: r, rbf: s.rbf, split: s.split, allowMixing: true };
  }

  /** The payment's figures, or why it cannot be made. */
  function estimate(coins, r) {
    try {
      return w.build({ ...request(coins, r), dry: true });
    } catch (e) {
      return { error: e.message };
    }
  }

  function reviewPayment() {
    const s = app.send;
    if (mixed() && !agreed(s)) return sendError(t("mixFirst"));
    try {
      const draft = w.build(request());
      s.error = "";
      app.dialog = { kind: "review", draft, state: "draft", label: s.desc, error: "" };
      draw();
    } catch (e) {
      app.dialog = null;
      sendError(e.message);
    }
  }

  /** The coins of this payment, from Send or from the review. */
  function openPicker() {
    const s = app.send;
    const back = app.dialog;
    if (back) s.desc = back.label;
    const e = estimate();
    const now = s.coins.length ? s.coins : e.ins || [];
    app.dialog = { kind: "picker", back, selected: new Set(now), others: mixed(), hide: true, allow: false, mix: "" };
    draw();
  }

  function usePicked(coins) {
    const g = app.dialog;
    Object.assign(app.send, { coins, allow: coins.length > 0 && g.allow, mix: coins.length ? g.mix : "", error: "" });
    app.dialog = null;
    if (g.back) reviewPayment();
    else draw();
  }

  function signPayment() {
    const g = app.dialog;
    if (busy()) return;
    g.state = "busy";
    g.error = "";
    // A hacked app shows one payment and sends the signer another.
    const asked = hacked ? { ...g.draft, outs: g.draft.outs.map((o, i) => (i ? o : { ...o, addr: w.thief })) } : g.draft;
    finish("send");
    pass("app", "A payment to check, not signed");
    signerSigns(asked, () => {
      g.state = "signed";
      g.signed = asked;
      finish("sign");
      pass("signer", "The signed payment. The keys stay here");
    }, (why, rules) => {
      g.state = "draft";
      g.error = why;
      if (rules.includes("mixing")) finish("mix");
      if (rules.includes("send") || rules.includes("daily")) finish("limit");
      if (hacked && !rules.length) {
        finish("hack");
        app.caught = true;
      }
      pass("signer", rules.length ? "Refused: it breaks this wallet's rules" : "Rejected. Nothing was signed");
    });
  }

  function broadcast() {
    const g = app.dialog;
    w.send(g.signed, g.label.trim(), now());
    drained = g.signed.outs[0].addr === w.thief;
    finish("broadcast");
    app.dialog = null;
    app.send = freshSend(0);
    app.selected.clear();
    app.tab = "history";
    draw();
  }

  function showOnSigner() {
    if (busy()) return;
    const a = app.recv;
    app.note = t("checkSigner");
    pass("app", "Please show this address");
    ask([
      page("address", t("receive"), { address: a.addr, ours: true, body: t("addressBody", a.taproot ? "Taproot (P2TR)" : "Native SegWit (P2WPKH)", a.path, w.comp(a.comp).name) + (a.label ? `\n“${a.label}”` : "") }),
      page("qr", "QR", { address: a.addr, body: t("scan") }),
    ], () => {
      app.note = "";
      finish("receive");
      pass("signer", "Shown");
    }, () => {
      app.note = "";
      pass("signer", "Rejected");
    });
  }

  // ---- drawing it

  const swatch = (id) => `<span class="comp"><i style="background:${w.comp(id).color}"></i>${esc(w.comp(id).name)}</span>`;
  const compOptions = (sel) => w.comps.map((c) => `<option value="${c.id}" ${c.id === sel ? "selected" : ""}>${esc(c.name)}</option>`).join("");
  const activity = (a) => (!a.txs ? "Unused" : a.txs === 1 ? "1 transaction" : `${a.txs} transactions`);
  const sums = (list) => `<div class="sums">${list.map(([k, v]) => `<div><span>${k}</span><b class="mono">${v}</b></div>`).join("")}</div>`;
  /** The tick and the word that coins of several compartments need. */
  const consent = (id, x, text) => `<p class="warn">${text}</p><p><label><input type="checkbox" data-set="${id}-allow" data-key="${id}-allow" ${x.allow ? "checked" : ""}> ${t("allowMixing")}</label> ${x.allow ? `<input class="short" data-set="${id}-mix" data-key="${id}-mix" aria-label="${t("typeMix")}" placeholder="${t("typeMix")}" value="${esc(x.mix)}">` : ""}</p>`;
  const field = (name, value) => `<div class="field-row"><span>${name}</span><div>${value}</div></div>`;

  function qrSvg(text) {
    const m = qr(text);
    const d = m.map((r, y) => r.map((on, x) => (on ? `M${x + 2} ${y + 2}h1v1h-1z` : "")).join("")).join("");
    return `<svg viewBox="0 0 ${m.length + 4} ${m.length + 4}" role="img" aria-label="QR code of the address" shape-rendering="crispEdges"><path fill="#fff" d="M0 0h99v99H0z"/><path d="${d}"/></svg>`;
  }

  function chart() {
    let b = 0;
    const pts = w.txs.map((x) => [x.time, (b += x.net)]);
    const [x0, x1] = [pts[0][0], now()];
    const top = Math.max(1, Math.ceil(Math.max(...pts.map((p) => p[1])) / 1e8));
    const X = (s) => (30 + ((s - x0) / (x1 - x0)) * 560).toFixed(1);
    const Y = (v) => (100 - (v / (top * 1e8)) * 90).toFixed(1);
    const line = pts.map(([s, v], i) => (i ? `H${X(s)}V${Y(v)}` : `M${X(s)} ${Y(v)}`)).join("") + `H${X(x1)}`;
    const grid = [0, top / 2, top].map((v) => `<path class="grid" d="M30 ${Y(v * 1e8)}H590"/><text x="24" y="${+Y(v * 1e8) + 3}" text-anchor="end">${v}</text>`).join("");
    const day = (s) => new Date(s * 1000).toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
    return `<svg class="chart" viewBox="0 0 600 118" role="img" aria-label="Balance over time, now ${btc(b)} BTC">${grid}<path class="line" d="${line}"/><text x="30" y="114">${day(x0)}</text><text x="590" y="114" text-anchor="end">${day(x1)}</text></svg>`;
  }

  const TABS = {
    history() {
      const wait = w.txs.filter((x) => x.height === null);
      const un = wait.reduce((n, x) => n + x.net, 0);
      const frozen = w.coins.filter((c) => c.frozen).reduce((n, c) => n + c.val, 0);
      return `<div class="dash"><dl><dt>Balance</dt><dd><b>${btc(w.balance())} BTC</b></dd>
        <dt>Unconfirmed</dt><dd class="${wait.length ? "warn" : "muted"}">${wait.length ? `${net(un)} BTC (${wait.length} transaction${wait.length > 1 ? "s" : ""})` : "none"}</dd>
        ${frozen ? `<dt>Frozen</dt><dd class="ice">${btc(frozen)} BTC</dd>` : ""}<dt>Transactions</dt><dd>${w.txs.length}</dd></dl>${chart()}</div>
        <div class="tools"><select data-set="filter" aria-label="Compartment"><option value="">All compartments</option>${compOptions(app.filter === "" ? -1 : Number(app.filter))}</select>
        <input data-set="search" data-key="search" placeholder="Search label, address or txid" aria-label="Search" value="${esc(app.search)}"></div>
        <div class="table" id="rows">${historyRows()}</div>`;
    },
    send() {
      const s = app.send;
      const p = w.payees[s.payee];
      const sum = (list) => list.reduce((n, c) => n + c.val, 0);
      const coins = sendCoins();
      const name = esc(w.comp(s.comp).name);
      const held = sum(w.coins.filter((c) => c.comp === s.comp && c.frozen));
      const to = s.to === null ? "" : esc(w.comp(s.to).name);
      return `<div class="send"><div class="form">
        <h3>Payment</h3>
        ${field("Pay to", `<div class="payto">${p.addr}</div><p class="muted">In this demo you can pay: ${w.payees.map((x, i) => `<button class="link" data-do="payee" data-arg="${i}" ${i === s.payee ? 'aria-pressed="true"' : ""}>${x.label}</button>`).join(" · ")}</p>`)}
        ${field("Amount", `<input class="num" data-set="s-amount" aria-label="Amount in BTC" inputmode="decimal" value="${esc(s.max ? "" : s.amount)}" ${s.max ? "disabled" : ""}> BTC <label><input type="checkbox" data-set="s-max" data-key="s-max" ${s.max ? "checked" : ""}> Max</label>`)}
        ${field("Label", `<input data-set="s-desc" aria-label="Label" placeholder="${t("labelHint")}" value="${esc(s.desc)}">`)}
        <hr><h3>Spend from</h3>
        ${field("Compartment", `<select data-set="s-comp" data-key="s-comp" aria-label="Compartment">${compOptions(s.to === null ? s.comp : s.to)}</select> <span class="muted">${t("available", btc(sum(w.spendable(s.comp))) + " BTC", name)}${held ? ` (+${btc(held)} BTC frozen)` : ""}</span>
          ${to ? `<div class="box warned"><p>Switch to ${to}${t("switchClears")}</p><div class="row"><button data-do="switch">Cancel</button><button data-do="switch" data-arg="yes">Switch to ${to}</button></div></div>` : ""}`)}
        ${field("Coins", `<div class="box coins"><div><b>${coins.length ? `${many(coins.length)} chosen` : "Automatic"}</b><p class="muted">${coins.length ? t("allSpent", `${btc(sum(coins))} BTC`) : t("autoCoins", name)}</p>${coins.length ? `<button class="link" data-do="auto-coins">${t("automatic")}</button>` : ""}</div><button data-do="pick" data-key="pick">${coins.length ? "Edit coins…" : "Choose coins…"}</button></div>
          ${mixed() ? `<div class="box warned">${consent("s", s, t("mixWarning") + name + ".")}</div>` : ""}`)}
        <hr><h3>Network fee</h3>
        <div id="fees" class="fees">${feeCards()}</div>
        ${s.fee === 3 ? `<p>Custom rate <input class="short" data-set="s-custom" data-key="s-custom" inputmode="decimal" aria-label="Custom fee rate in sat/vB" value="${esc(s.custom)}"> sat/vB</p>` : ""}
        <hr><p class="ends"><button class="link" data-do="more" data-key="more" aria-expanded="${s.more}">${s.more ? "▾" : "▸"} ${t("advanced")}</button><span class="muted">${s.rbf ? "Replaceable" : "Not replaceable"} · ${s.split} change output${s.split === 1 ? "" : "s"}</span></p>
        ${s.more ? `<p><label><input type="checkbox" data-set="s-rbf" data-key="s-rbf" ${s.rbf ? "checked" : ""}> ${t("rbf")}</label></p>
          <p><label>${t("splitChange")} <input class="tiny-num" type="number" min="1" max="8" data-set="s-split" data-key="s-split" value="${s.split}"></label> <span class="muted">${s.split === 1 ? "output (fresh address)" : "outputs (fresh addresses, uneven amounts)"}</span></p>` : ""}
        </div><div><div id="preview" class="box">${preview()}</div><p class="end"><button class="link" data-do="clear-send">Clear payment</button></p></div></div>`;
    },
    receive() {
      if (!app.recv || app.recv.comp !== app.recvComp) showAddress(w.freshAddress(app.recvComp));
      const a = app.recv;
      const given = w.addrs.filter((x) => x.comp === app.recvComp && !x.change).reverse();
      const type = a.taproot ? "Taproot (P2TR)" : "Native SegWit (P2WPKH)";
      const facts = [["Type", type], ["Address index", a.path.split("/").pop()], ["Key origin", a.path], ["Compartment", esc(w.comp(a.comp).name)]];
      return `<div class="recv"><div class="form">
        ${field("Compartment", `<select data-set="r-comp" data-key="r-comp" aria-label="Compartment">${compOptions(app.recvComp)}</select>`)}
        ${field("Label (optional)", `<input data-set="r-label" aria-label="Label" placeholder="${t("who")}" value="${esc(app.recvLabel)}"><p class="muted">${t("labelNote")}</p>
          <p class="row"><button class="primary" data-do="new-address" data-key="new-address">New address</button><button id="update-label" data-do="update-label" ${app.recvLabel === a.label ? "disabled" : ""}>${t("updateLabel")}</button></p>`)}</div>
        <div class="box address"><div class="qr">${qrSvg(a.addr)}</div>
        <div><h3>Receiving address <span class="pill">${activity(a)}</span></h3><p class="groups">${grouped(a.addr)}</p>
        ${a.txs ? `<p class="warn">${t("usedNote")}</p>` : `<p class="muted">${t("unusedNote")}</p>`}
        <p><button data-do="show-address" data-key="show-address">${t("showOn")}</button></p><p><b>${t("compare")}</b></p>
        <p class="warn">Made up for this demo: it is not a valid address, so nothing can be sent to it.</p></div>
        <div class="wide"><button class="link" data-do="details" data-key="details" aria-expanded="${app.details}">${app.details ? "▾" : "▸"} ${t("details")}</button>
        ${app.details ? `<dl>${facts.map(([k, v]) => `<dt>${k}</dt><dd class="mono">${v}</dd>`).join("")}</dl>` : ""}</div></div></div>
        <h4>${t("given")} · ${esc(w.comp(app.recvComp).name)}</h4>
        <div class="table"><table><tr><th>Address</th><th>Label</th><th>Type</th><th>Activity</th></tr>${given.map((x) => `<tr class="${x === a ? "sel" : ""}"><td class="mono"><button class="link" data-do="pick-address" data-arg="${w.addrs.indexOf(x)}" data-key="a${x.addr}">${x.addr}</button></td><td>${esc(x.label)}</td><td class="muted">${x.type}</td><td class="muted">${activity(x)}</td></tr>`).join("")}</table></div>`;
    },
    addresses() {
      const rows = w.addrs.map((a) => [a, w.coins.filter((c) => c.addr === a.addr).reduce((n, c) => n + c.val, 0)]).filter(([a]) => a.change === app.change).sort((x, y) => y[1] - x[1]);
      return `<div class="tools"><span class="muted push">${rows.length} addresses</span>${["Receiving", "Change"].map((n, i) => `<button class="seg" data-do="kind" data-arg="${i}" data-key="kind${i}" aria-pressed="${app.change === !!i}">${n}</button>`).join("")}</div><div class="table"><table><tr><th>Path</th><th>Address</th><th>Compartment</th><th class="n">Txs</th><th class="n">Balance</th><th>Label</th><th>Type</th></tr>${rows.map(([a, v]) => `<tr style="background:${w.comp(a.comp).color}2e"><td class="mono">${a.path}</td><td class="mono cut">${a.addr}</td><td>${swatch(a.comp)}</td><td class="n">${a.txs}</td><td class="n mono">${btc(v)}</td><td>${esc(a.label)}</td><td class="muted">${a.type}</td></tr>`).join("")}</table></div>`;
    },
    coins() {
      const sel = w.coins.filter((c) => app.selected.has(c.id));
      const off = sel.length ? "" : "disabled";
      return `<div class="tools"><button data-do="freeze" ${off}>Freeze</button><button data-do="unfreeze" ${off}>Unfreeze</button>
        <select id="move-to" aria-label="Move to compartment" ${off}>${compOptions(0)}</select><button data-do="move" ${off}>Move</button>
        <span class="muted push">${w.coins.length} coins · ${sel.length} selected (${btc(sel.reduce((n, c) => n + c.val, 0))} BTC)</span><button class="primary" data-do="spend" ${off}>Spend selected…</button></div>
        ${new Set(sel.map((c) => c.comp)).size > 1 ? `<p class="warn">${t("coinsMixed")}</p>` : ""}
        <div class="table"><table><tr><th></th><th>Compartment</th><th class="n">Amount</th><th>Address</th><th class="n">Conf.</th><th>Notes</th></tr>${[...w.coins].sort((a, b) => b.val - a.val).map((c) => `<tr style="background:${w.comp(c.comp).color}2e"><td><input type="checkbox" data-set="coin" data-arg="${c.id}" data-key="${c.id}" aria-label="Select ${btc(c.val)} BTC from ${esc(w.comp(c.comp).name)}" ${app.selected.has(c.id) ? "checked" : ""}></td><td>${swatch(c.comp)}</td><td class="n mono">${btc(c.val)}</td><td class="mono cut">${c.addr}</td><td class="n">${c.tx.height === null ? '<span class="warn">pending</span>' : w.conf(c.tx.height)}</td><td>${c.frozen ? '<span class="ice">❄ frozen</span> ' : ""}${esc(c.tx.label)}</td></tr>`).join("")}</table></div>`;
    },
    compartments() {
      return `<p class="muted">${t("compsNote")}</p><div class="table"><table><tr><th>Compartment</th><th class="n">Confirmed</th><th class="n">Unconfirmed</th><th class="n">Frozen</th><th class="n">Coins</th><th class="n">Total</th></tr>${w.comps.map((c) => {
        const all = w.coins.filter((x) => x.comp === c.id);
        const of = (f) => all.filter(f).reduce((n, x) => n + x.val, 0);
        const cell = (v, k = "") => `<td class="n mono ${k}">${v ? btc(v) : ""}</td>`;
        return `<tr><td><b>${swatch(c.id)}</b></td>${cell(of((x) => !x.frozen && x.tx.height !== null))}${cell(of((x) => !x.frozen && x.tx.height === null), "warn")}${cell(of((x) => x.frozen), "ice")}<td class="n">${all.length}</td><td class="n mono"><b>${btc(of(() => true))}</b></td></tr>`;
      }).join("")}</table></div><div class="tools"><input id="comp-name" maxlength="24" placeholder="New compartment name" aria-label="New compartment name"><button data-do="add-comp">Add</button></div>`;
    },
  };

  function feeCards() {
    const s = app.send;
    return [...FEES, ["Custom", "", 0]].map(([name, wait, r], i) => {
      const own = i === 3;
      const e = own && s.fee !== 3 ? {} : estimate(undefined, own ? rate() : r);
      const line = own ? (s.fee === 3 && rate() ? `${rate()} sat/vB` : "your own rate") : `${r} sat/vB`;
      return `<button role="radio" aria-checked="${s.fee === i}" data-do="fee" data-arg="${i}" data-key="fee${i}"><b>${name}${wait ? ` · ${wait}` : ""}</b><span>${line}</span>${e.fee ? `<span>${e.fee} sat</span>` : ""}</button>`;
    }).join("");
  }

  /** What the payment does, before anything is made. */
  function preview() {
    const s = app.send;
    const e = estimate();
    const open = mixed() && !agreed(s);
    const button = `<button class="primary" data-do="review" data-key="review" ${e.error || open ? "disabled" : ""}>${t("review")}</button>`;
    if (e.error) return `<h3>${t("preview")}</h3><p class="error" role="status">${esc(e.error)}</p>${button}`;
    const ins = e.ins.map((id) => w.coins.find((c) => c.id === id));
    const row = (k, v) => `<div class="ends"><span class="muted">${k}</span><span class="mono">${v}</span></div>`;
    return `<h3 class="ends">${t("preview")} <span class="pill">Estimate</span></h3>
      ${row("To others", `${btc(e.amount)} BTC`)}${row("Network fee", `${e.fee} sat`)}${row(t("changeTo", esc(w.comp(s.comp).name)), `${btc(e.change)} BTC`)}
      <hr><span class="muted">${t("decrease")}</span><p class="total">${btc(e.amount + e.fee)} BTC</p>
      <span class="muted">${e.vsize} vB · ${e.changes ? `${e.changes} change output${e.changes > 1 ? "s" : ""}` : "no change"}</span>
      <hr><div class="ends"><b>${s.coins.length ? "Chosen coins" : "Proposed coins"}</b><button class="link" data-do="pick">Edit selection…</button></div>
      ${ins.slice(0, s.all ? ins.length : 3).map((c) => `<div class="coin" style="--c:${w.comp(c.comp).color}"><div class="ends"><b>${esc(w.address(c.addr).label || w.comp(c.comp).name)}</b><span class="mono">${btc(c.val)}</span></div><span class="mono">${c.addr}</span></div>`).join("")}
      ${ins.length > 3 ? `<button class="link" data-do="all-coins">${s.all ? "Show fewer" : `Show all ${ins.length} coins`}</button>` : ""}
      <p class="muted">${s.coins.length ? t("onlyChosen") : t("inOrder")}</p>${button}
      ${open ? `<p class="muted">${t("mixFirst")}</p>` : ""}<p class="error" role="alert">${esc(s.error)}</p>`;
  }

  /** What is typed changes the figures, not the field it is typed in. */
  function drawPreview() {
    app.send.error = "";
    if ($("preview")) $("preview").innerHTML = preview();
    if ($("fees")) $("fees").innerHTML = feeCards();
  }

  function showAddress(a) {
    app.recv = a;
    app.recvLabel = a.label;
  }

  function picker(g) {
    const s = app.send;
    const name = esc(w.comp(s.comp).name);
    const rows = w.coins.filter((c) => g.selected.has(c.id) || ((g.others || c.comp === s.comp) && (!g.hide || w.canSpend(c)))).sort((a, b) => b.val - a.val);
    const picked = w.coins.filter((c) => g.selected.has(c.id));
    const cross = picked.some((c) => c.comp !== s.comp);
    const e = picked.length ? estimate(picked) : { error: t("pickOne") };
    const why = (c) => (w.canSpend(c) ? "" : `<span class="warn">${c.frozen ? "frozen" : "not confirmed yet"}</span>`);
    const wide = picked.reduce((n, c) => n + c.val, 0);
    return `<div class="dialog" role="dialog" aria-label="${t("pickTitle")}"><h3 class="ends">${t("pickTitle")} <span class="pill">${g.others ? "All compartments" : name}</span></h3>
      <p class="muted">${t("pickNote")}${name}.</p>
      <div class="table"><table><tr><th></th><th>Label / Address</th><th>Compartment</th><th class="n">Conf.</th><th class="n">BTC</th></tr>${rows.map((c) => `<tr style="background:${w.comp(c.comp).color}2e"><td><input type="checkbox" data-set="pick" data-arg="${c.id}" data-key="p${c.id}" aria-label="${btc(c.val)} BTC from ${esc(w.comp(c.comp).name)}" ${g.selected.has(c.id) ? "checked" : ""}></td><td>${c.tx.label ? `<b>${esc(c.tx.label)}</b> ` : ""}${why(c)}<span class="mono muted under">${c.addr}</span></td><td>${swatch(c.comp)}</td><td class="n">${c.tx.height === null ? '<span class="warn">pending</span>' : w.conf(c.tx.height)}</td><td class="n mono">${btc(c.val)}</td></tr>`).join("")}</table></div>
      <div class="tools"><button data-do="pick-none" ${picked.length ? "" : "disabled"}>${t("clearCoins")}</button><label class="push"><input type="checkbox" data-set="p-hide" data-key="p-hide" ${g.hide ? "checked" : ""}> ${t("hide")}</label><label><input type="checkbox" data-set="p-others" data-key="p-others" ${g.others ? "checked" : ""}> ${t("others")}</label></div>
      ${sums([[`${many(picked.length)} selected`, `${btc(wide)} BTC`], ["Estimated fee", e.error ? "—" : `${e.fee} sat`], ["Estimated change", e.error ? "—" : `${btc(e.change)} BTC`]])}
      ${e.error ? `<p class="error" role="status">${esc(e.error)}</p>` : ""}
      ${cross ? `<div class="box warned"><b>${t("across")}</b>${consent("p", g, t("pickMix") + name + ".")}</div>` : ""}
      <div class="actions"><button class="link left" data-do="auto-coins">${t("automatic")}</button><button data-do="close-dialog">Cancel</button><button class="primary" id="use-coins" data-do="use-coins" ${e.error || (cross && !agreed(g)) ? "disabled" : ""}>Use ${many(picked.length)}</button></div></div>`;
  }

  function historyRows() {
    let b = 0;
    const q = app.search.trim().toLowerCase();
    const rows = w.txs.map((x, i) => ({ x, i, b: (b += x.net) })).reverse().filter(({ x }) =>
      (app.filter === "" || x.comp === Number(app.filter)) &&
      (!q || x.label.toLowerCase().includes(q) || x.id.includes(q) || x.outs.some((o) => o.addr.includes(q))));
    return `<table><tr><th>Status</th><th>Date (UTC)</th><th>Compartment</th><th>Description</th><th class="n">Amount</th><th class="n">Balance</th></tr>${rows.map(({ x, i, b: after }) => {
      const conf = w.conf(x.height);
      const status = x.height === null ? '<span class="warn">unconfirmed</span>' : conf < 6 ? `<span class="warn">${conf}/6</span>` : "✓";
      return `<tr><td>${status}</td><td class="mono">${date(x.time)}</td><td>${swatch(x.comp)}</td><td class="cut"><button class="link" data-do="tx" data-arg="${i}">${x.net < 0 ? "↑" : "↓"} ${esc(x.label || x.outs[0].addr)}</button></td><td class="n mono ${x.net < 0 ? "minus" : "plus"}">${net(x.net)}</td><td class="n mono muted">${btc(after)}</td></tr>`;
    }).join("")}</table>${rows.length ? "" : '<p class="muted">Nothing found.</p>'}`;
  }

  /** A whole address in groups of 4, the first and the last one bold. */
  function grouped(addr) {
    const g = addr.match(/.{1,4}/g);
    return g.map((x, i) => `<span class="${!i || i === g.length - 1 ? "end" : ""}">${x}</span>`).join(" ");
  }

  // A card of the flow and its margins, as high as demo.css makes it.
  const ROW = 86;

  /** Inputs on the left, outputs and fee on the right, ribbons as wide as
      the amounts. */
  function flow(d) {
    const own = (c) => w.comp(c);
    const ins = d.ins.length
      ? d.ins.map((i) => ({ name: own(i.comp).name, color: own(i.comp).color, val: i.val, addr: i.addr }))
      : [{ name: "From someone else", color: "#9aa0a8", val: d.outs.reduce((n, o) => n + o.val, 0) }];
    const outs = d.outs.map((o) => (o.kind === "sent"
      ? { name: "Sent to", color: "#9aa0a8", val: o.val, addr: o.addr }
      : { name: (o.kind === "change" ? "Change → " : "") + own(o.comp).name, color: own(o.comp).color, val: o.val, addr: o.addr }));
    if (d.fee) outs.push({ name: "Fee", color: "#e0723e", val: d.fee, note: `${d.rate.toFixed(1)} sat/vB · ${d.vsize} vB` });
    const H = Math.max(ins.length, outs.length) * ROW;
    const total = ins.reduce((n, x) => n + x.val, 0);
    const side = (list, left) => {
      let at = H / 2 - 28;
      return list.map((x, i) => {
        const y = (H - list.length * ROW) / 2 + i * ROW + ROW / 2;
        const wide = Math.max(2, (x.val / total) * 56);
        const mid = at + wide / 2;
        at += wide;
        const [xa, ya, xb, yb] = left ? [0, y, 98, mid] : [102, mid, 200, y];
        const c = (xa + xb) / 2;
        return `<path stroke="${x.color}" stroke-width="${Math.min(46, wide).toFixed(1)}" d="M${xa} ${ya}C${c} ${ya} ${c} ${yb} ${xb} ${yb}"/>`;
      }).join("");
    };
    const card = (x) => `<div class="card ${x.addr ? "" : "bare"}" style="--c:${x.color}">${x.addr ? qrSvg(x.addr) : ""}<b>${esc(x.name)}</b><span class="mono">${btc(x.val)} BTC</span>${x.addr ? `<p class="groups">${grouped(x.addr)}</p>` : `<small>${x.note || ""}</small>`}</div>`;
    return `<div class="flow"><div>${ins.map(card).join("")}</div><svg viewBox="0 0 200 ${H}" style="height:${H}px" preserveAspectRatio="none" aria-hidden="true">${side(ins, true)}${side(outs, false)}<path class="knot" d="M100 ${H / 2 - 32}v64"/></svg><div>${outs.map(card).join("")}</div></div>`;
  }

  function dialog() {
    const g = app.dialog;
    if (!g) return "";
    if (g.kind === "tx") {
      const x = g.tx;
      return `<div class="dialog" role="dialog" aria-label="Transaction details">
        ${field("Transaction ID", `<span class="mono wrap">${x.id}</span>`)}
        ${field("Status", x.height === null ? "unconfirmed, in mempool" : `${w.conf(x.height)} confirmations (block ${x.height})`)}
        ${field("Date", `${date(x.time)} UTC`)}${field("Net amount", `${net(x.net)} BTC`)}
        ${x.fee ? field("Fee", `${x.fee} sat · ${x.rate.toFixed(1)} sat/vB · ${x.vsize} vB`) : ""}
        ${field("Compartments", esc(w.comp(x.comp).name))}${x.label ? field("Label", esc(x.label)) : ""}
        ${flow(x)}<div class="actions"><button data-do="close-dialog" data-key="close">Close</button></div></div>`;
    }
    if (g.kind === "picker") return picker(g);
    const d = g.draft;
    const name = w.comp(d.comp).name;
    const buttons = {
      draft: `<button data-do="close-dialog">Cancel</button><button class="primary" data-do="sign" data-key="sign">${t("continue")}</button>`,
      busy: `<button disabled>Cancel</button><button class="primary" disabled>${t("continue")}</button>`,
      signed: '<button data-do="close-dialog">Discard</button><button class="primary" data-do="broadcast" data-key="sign">Broadcast</button>',
    }[g.state];
    return `<div class="dialog" role="dialog" aria-label="Review transaction"><h3>${t("reviewTitle")}</h3><p class="muted">${t("reviewNote")}</p>
      ${sums([["To others", `${btc(d.amount)} BTC`], [`Fee · ${d.vsize} vB · ${d.rbf ? "replaceable" : "not replaceable"}`, `${d.fee} sat · ${d.rate.toFixed(1)} sat/vB`], [t("decrease"), `${btc(d.amount + d.fee)} BTC`]])}
      ${field("Label", `<input data-set="d-label" aria-label="Label" value="${esc(g.label)}">`)}
      <div class="ends"><span><b>${many(d.ins.length)}${app.send.coins.length ? " · Chosen by you" : esc(t("autoFrom", name))}</b> ${g.state === "draft" ? '<button class="link" data-do="pick" data-key="pick">Edit selection…</button>' : ""}</span>
      <span class="muted">${d.change ? esc(t("changeLine", name, `${btc(d.change)} BTC`, d.outs.length > 2 ? `, split into ${d.outs.length - 1} outputs` : "")) : ""}</span></div>
      ${flow(d)}
      ${g.state === "busy" ? `<p class="warn">${t("onSigner")}</p>` : ""}${g.state === "signed" ? `<p class="good">${t("signedNotSent")}</p>` : ""}
      ${g.error ? `<p class="error" role="alert">${esc(g.error)}</p>` : ""}<div class="actions">${buttons}</div></div>`;
  }

  function drawApp() {
    const names = { history: "History", send: "Send", receive: "Receive", addresses: "Addresses", coins: "Coins", compartments: "Compartments" };
    const status = `<footer>${app.open ? `<b>Balance: ${btc(w.balance())} BTC</b>` : ""}<span class="muted">${esc(app.note)}</span><span class="demo push">DEMO · nothing is broadcast</span><span><i class="dot"></i> Signer ready</span><span><i class="dot"></i> demo chain · block ${w.height}</span></footer>`;
    const scroll = $("app").querySelector(".table")?.scrollTop || 0;
    keepFocus($("app"), app.open
      ? `<div class="wallets"><span class="wtab"><span class="demo">DEMO</span> <b>${WALLET}</b><button data-do="close-wallet" aria-label="Close the wallet">×</button></span></div>
         <div class="tabs" role="tablist">${Object.entries(names).map(([k, n]) => `<button role="tab" data-do="tab" data-arg="${k}" data-key="tab-${k}" aria-selected="${k === app.tab}">${n}</button>`).join("")}</div>
         <main class="tab-${app.tab}" ${app.dialog ? "inert" : ""}>${TABS[app.tab]()}</main>${dialog()}${status}`
      : `<div class="start"><p class="logo"><img src="icon.svg" alt="" width="52" height="52"> Gallium</p><h3>Wallets</h3>
         <div class="list"><table><tr><th>Wallet</th><th>Network</th><th>Last saved</th></tr><tr class="sel"><td>🔒 ${WALLET} (demo)</td><td>Mainnet</td><td>${date(now())}</td></tr></table></div>
         <button class="primary" data-do="open" data-key="open" ${signer.idle || !busy() ? "" : "disabled"}>Open wallet</button></div>${status}`);
    const table = $("app").querySelector(".table");
    if (table) table.scrollTop = scroll;
  }

  /** Redraws a part and puts the focus back on the control it was on. */
  function keepFocus(el, html) {
    const on = el.contains(document.activeElement) && document.activeElement.dataset.key;
    el.innerHTML = html;
    if (on) el.querySelector(`[data-key="${CSS.escape(on)}"]`)?.focus({ preventScroll: true });
  }

  function drawWorld() {
    $("hacked").checked = hacked;
    $("pay-me").disabled = $("mine").disabled = !app.open;
    $("news").innerHTML = drained
      ? "<p class=\"lost\"><b>The coins went to the thief.</b> Gallium showed your payment, but gave the signer another address. The signer showed that address before you held ✓. That is why you compare it there.</p>"
      : app.caught
        ? "<p class=\"caught\"><b>You caught it.</b> The hacked app could not change what the signer shows, and nothing was signed.</p>"
        : hacked ? "<p>Gallium now puts a thief's address into every payment, without showing it. Try to send one.</p>" : "";
  }

  function draw() {
    document.body.classList.toggle("hacked", hacked);
    if (signer.idle) signer.pages = [idlePage()];
    drawApp();
    drawSigner();
    drawCoach();
    drawWire(false);
    drawWorld();
  }

  // ------------------------------------------------------------ what clicks do

  const selected = () => w.coins.filter((c) => app.selected.has(c.id));

  const DO = {
    task: (k) => { picked = k; drawCoach(); },
    open: openWallet,
    "close-wallet": () => {
      if (busy()) return;
      Object.assign(app, { open: false, dialog: null, tab: "history" });
      pass("app", "Close Demo wallet 1");
      idle();
      draw();
    },
    tab: (k) => { app.tab = k; app.note = ""; draw(); },
    payee: (i) => { app.send = { ...app.send, ...(({ payee, desc, amount }) => ({ payee, desc, amount }))(freshSend(Number(i))), max: false, error: "" }; draw(); },
    fee: (i) => { app.send.fee = Number(i); app.send.error = ""; draw(); },
    more: () => { app.send.more = !app.send.more; draw(); },
    "all-coins": () => { app.send.all = !app.send.all; draw(); },
    switch: (yes) => {
      const s = app.send;
      if (yes) Object.assign(s, { comp: s.to, coins: [], allow: false, mix: "", error: "" });
      s.to = null;
      draw();
    },
    pick: openPicker,
    "pick-none": () => { app.dialog.selected.clear(); draw(); },
    "use-coins": () => usePicked([...app.dialog.selected]),
    "auto-coins": () => {
      if (app.dialog) return usePicked([]);
      Object.assign(app.send, { coins: [], allow: false, mix: "", error: "" });
      draw();
    },
    "clear-send": () => { app.send = freshSend(app.send.payee); draw(); },
    review: reviewPayment,
    sign: signPayment,
    broadcast,
    "close-dialog": () => { app.dialog = app.dialog.back || null; draw(); },
    tx: (i) => { app.dialog = { kind: "tx", tx: w.txs[i] }; draw(); },
    // A label typed for the next address is its; an earlier one's is not.
    "new-address": () => { showAddress(w.newAddress(app.recvComp, false, app.recvLabel === app.recv.label ? "" : app.recvLabel.trim())); draw(); },
    "update-label": () => { app.recv.label = app.recvLabel.trim(); showAddress(app.recv); draw(); },
    "pick-address": (i) => { showAddress(w.addrs[i]); draw(); },
    kind: (i) => { app.change = i === "1"; draw(); },
    details: () => { app.details = !app.details; draw(); },
    "show-address": showOnSigner,
    freeze: () => { selected().forEach((c) => (c.frozen = true)); draw(); },
    unfreeze: () => { selected().forEach((c) => (c.frozen = false)); draw(); },
    move: () => { const to = Number($("move-to").value); selected().forEach((c) => (c.comp = to)); draw(); },
    spend: () => {
      const s = selected();
      const total = s.reduce((n, c) => n + c.val, 0);
      app.send = { ...freshSend(app.send.payee), coins: s.map((c) => c.id), comp: s[0].comp };
      if (parse(app.send.amount) > total * 0.9) app.send.amount = String(Math.floor(total / 2) / 1e8);
      app.tab = "send";
      draw();
    },
    "add-comp": () => { const n = $("comp-name").value.trim(); if (n && w.comps.length < 12) { w.addComp(n); draw(); } },
    no: back,
    yes: () => { if (swallow) swallow = false; else next(); },
    key,
    menu: () => { signer.menu = !signer.menu; drawSigner(); },
    skin: (i) => { signer.skin = Number(i); signer.menu = false; drawSigner(); },
    settings: () => { Object.assign(signer, { menu: false, window: "settings", status: "" }); drawSigner(); },
    approvals: () => { Object.assign(signer, { menu: false, window: "approvals" }); drawSigner(); },
    "save-policy": savePolicy,
    "close-window": () => { signer.window = null; drawSigner(); },
    "pay-me": () => {
      // To the address on the page, if it shows one.
      const to = app.tab === "receive" ? app.recv : w.freshAddress(0);
      w.receive(to.comp, 5000000, "", now(), null, to);
      draw();
    },
    mine: () => { w.mine(); draw(); },
    reset,
  };

  const SET = {
    filter: (v) => { app.filter = v; draw(); },
    search: (v) => { app.search = v; $("rows").innerHTML = historyRows(); },
    "s-desc": (v) => (app.send.desc = v),
    "s-amount": (v) => { app.send.amount = v; drawPreview(); },
    "s-max": (_, on) => { app.send.max = on; draw(); },
    "s-comp": (v) => {
      const s = app.send;
      const to = Number(v);
      // Chosen coins are not dropped without asking.
      if (s.coins.length && to !== s.comp) s.to = to;
      else Object.assign(s, { comp: to, to: null, error: "" });
      draw();
    },
    "s-allow": (_, on) => { app.send.allow = on; draw(); },
    "s-mix": (v) => { app.send.mix = v; drawPreview(); },
    "s-custom": (v) => { app.send.custom = v; drawPreview(); },
    "s-rbf": (_, on) => { app.send.rbf = on; draw(); },
    "s-split": (v) => { app.send.split = Math.max(1, Math.min(8, Math.floor(Number(v)) || 1)); draw(); },
    pick: (_, on, id) => { app.dialog.selected[on ? "add" : "delete"](id); Object.assign(app.dialog, { allow: false, mix: "" }); draw(); },
    "p-hide": (_, on) => { app.dialog.hide = on; draw(); },
    "p-others": (_, on) => { app.dialog.others = on; draw(); },
    "p-allow": (_, on) => { app.dialog.allow = on; draw(); },
    "p-mix": (v) => {
      const g = app.dialog;
      g.mix = v;
      $("use-coins").disabled = !agreed(g) || !!estimate(w.coins.filter((c) => g.selected.has(c.id))).error;
    },
    "r-comp": (v) => {
      const typed = app.recvLabel === app.recv.label ? null : app.recvLabel;
      app.recvComp = Number(v);
      showAddress(w.freshAddress(app.recvComp));
      if (typed !== null) app.recvLabel = typed;
      draw();
    },
    "r-label": (v) => { app.recvLabel = v; $("update-label").disabled = v === app.recv.label; },
    "d-label": (v) => (app.dialog.label = v),
    coin: (_, on, id) => { app.selected[on ? "add" : "delete"](id); draw(); },
    hacked: (_, on) => { hacked = on; drained = app.caught = false; draw(); },
  };

  document.addEventListener("click", (e) => {
    const b = e.target.closest("[data-do]");
    if (b && !b.disabled) DO[b.dataset.do](b.dataset.arg);
    else if (signer.menu && !e.target.closest(".menu")) {
      signer.menu = false;
      drawSigner();
    }
  });
  document.addEventListener("input", (e) => {
    const f = SET[e.target.dataset.set];
    if (f) f(e.target.value, e.target.checked, e.target.dataset.arg);
  });
  document.addEventListener("pointerdown", (e) => {
    swallow = false;
    if (e.target.closest("#yes")) holdStart();
  });
  for (const end of ["pointerup", "pointercancel", "blur"]) window.addEventListener(end, () => (holding = false));
  document.addEventListener("contextmenu", (e) => { if (e.target.closest("#yes")) e.preventDefault(); });

  // Keys as on the signer: Enter and → are ✓ (held to sign), Esc and ← are
  // ✕; on its password page typing goes to it.
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && signer.window) return DO["close-window"]();
    if (e.key === "Escape" && signer.idle && app.dialog && !["busy", "signed"].includes(app.dialog.state)) return DO["close-dialog"]();
    if (signer.idle || signer.window || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.target.matches("input, select, textarea")) return;
    const onYes = e.target.id === "yes";
    if (e.target.closest("button") && !onYes && (e.key === "Enter" || e.key === " ")) return;
    const kind = signer.pages[signer.page].kind;
    if (e.key === "Enter" || (onYes && e.key === " ") || (e.key === "ArrowRight" && kind !== "password")) {
      e.preventDefault();
      if (kind === "hold") holdStart();
      else if (!e.repeat) next();
    } else if (e.key === "Escape" || (e.key === "ArrowLeft" && kind !== "password")) {
      e.preventDefault();
      back();
    } else if (kind === "password" && (e.key.length === 1 || e.key === "Backspace")) {
      e.preventDefault();
      if (e.key === "Backspace") signer.password = signer.password.slice(0, -1);
      else if (signer.password.length < 40) signer.password += e.key;
      drawSigner();
    }
  });
  document.addEventListener("keyup", () => (holding = false));

  reset();
})();
