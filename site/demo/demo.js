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
  const count = (n) => String(n).replace(/\B(?=(\d{3})+$)/g, " ");
  const net = (n) => (n < 0 ? "−" : "+") + btc(Math.abs(n));

  let w, app, signer, wire, done, picked, hacked, drained;

  function reset() {
    w = new Wallet(now());
    app = { open: false, tab: "history", dialog: null, note: "", hist: { comp: "", search: "", kind: 0 }, range: 4, coins: list(3), selected: new Set(), addrs: list(3), picked: new Set(), label: "", compSel: 0, compHelp: false, recvComp: 0, recv: null, recvLabel: "", details: false, change: false, send: null };
    app.send = freshSend(0);
    signer = { skin: 0, pages: [], page: 0, wallet: "", password: "", shift: false, then: null, reject: null, hold: 0, led: "idle", menu: false, window: null, status: "" };
    wire = [];
    done = new Set();
    picked = null;
    hacked = drained = false;
    idle();
    draw();
  }

  // What a list shows and how it is sorted (column, ascending).
  const list = (col) => ({ comp: "", search: "", which: 0, col, asc: false });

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
    ["mix", "Try to mix compartments", "In <b>Coins</b>, tick the boxes of coins of two colours and use <b>Spend selected…</b> to pay with them. Allow it in the app by typing MIX, then sign. The signer still says no."],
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
  const many = (n, one = "coin", more = one + "s") => `${count(n)} ${n === 1 ? one : more}`;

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
    app.hist = { comp: "", search: "", kind: 0 };
    draw();
  }

  function showOnSigner(a) {
    if (busy()) return;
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

  const RANGES = [["1M", 30], ["3M", 91], ["6M", 182], ["1Y", 365], ["All", 0]];

  function chart() {
    let b = 0;
    const all = w.txs.map((x) => [x.time, (b += x.net)]);
    const x1 = now();
    const days = RANGES[app.range][1];
    const x0 = days ? Math.max(all[0][0], x1 - days * 86400) : all[0][0];
    // It opens with the balance before the range.
    const before = all.filter(([s]) => s < x0).pop();
    const pts = [[x0, before ? before[1] : 0], ...all.filter(([s]) => s >= x0)];
    const top = Math.max(1, Math.ceil(Math.max(...pts.map((p) => p[1])) / 1e8));
    const X = (s) => (30 + ((s - x0) / (x1 - x0)) * 560).toFixed(1);
    const Y = (v) => (100 - (v / (top * 1e8)) * 90).toFixed(1);
    const line = pts.map(([s, v], i) => (i ? `H${X(s)}V${Y(v)}` : `M${X(s)} ${Y(v)}`)).join("") + `H${X(x1)}`;
    const grid = [0, top / 2, top].map((v) => `<path class="grid" d="M30 ${Y(v * 1e8)}H590"/><text x="24" y="${+Y(v * 1e8) + 3}" text-anchor="end">${v}</text>`).join("");
    const day = (s) => new Date(s * 1000).toLocaleDateString("en-GB", x1 - x0 > 200 * 86400 ? { month: "short", year: "numeric", timeZone: "UTC" } : { day: "numeric", month: "short", timeZone: "UTC" });
    return `<svg class="chart" viewBox="0 0 600 118" role="img" aria-label="Balance over time, now ${btc(b)} BTC">${grid}<path class="area" d="${line}V100H30z"/><path class="line" d="${line}"/><circle cx="590" cy="${Y(b)}" r="3.5"/>${[0, 0.25, 0.5, 0.75, 1].map((f) => `<text x="${30 + f * 560}" y="114" text-anchor="${f === 0 ? "start" : f === 1 ? "end" : "middle"}">${day(x0 + f * (x1 - x0))}</text>`).join("")}</svg>`;
  }

  // ---- what the three lists share

  const total = (coins) => coins.reduce((n, c) => n + c.val, 0);
  const conf = (h) => {
    const n = w.conf(h);
    return n === 0 ? '<span class="state">Pending</span>' : n < 6 ? `<span class="state">${n} of 6</span>` : `<span class="muted done">✓ ${count(n)}</span>`;
  };
  /** The first column: a title with the address below it, or that alone. */
  const mainCell = (title, detail, addr) => `<td class="main"><div>${title ? `<b>${title}</b><span class="under muted">${detail}${addr ? `<span class="mono">${addr}</span>` : ""}</span>` : `<span class="mono">${addr}</span>`}</div></td>`;
  const tick = (set, id, on, name) => `<td class="tick"><input type="checkbox" data-set="${set}" data-arg="${id}" data-key="${set}${id}" aria-label="Select ${name}" ${on ? "checked" : ""}></td>`;
  const segments = (names, now, what, label) => `<div class="segs" role="group" aria-label="${label}">${names.map((n, i) => `<button data-do="${what}" data-arg="${i}" data-key="${what}${i}" aria-pressed="${i === now}">${n}</button>`).join("")}</div>`;
  const pickComp = (what, sel) => `<select data-set="${what}-comp" data-key="${what}-comp" aria-label="Compartment"><option value="">All compartments</option>${compOptions(sel === "" ? -1 : Number(sel))}</select>`;
  const pickWhich = (what, names, sel, label) => `<select data-set="${what}-which" data-key="${what}-which" aria-label="${label}">${names.map((n, i) => `<option value="${i}" ${i === sel ? "selected" : ""}>${n}</option>`).join("")}</select>`;
  const find = (what, value, hint) => `<input data-set="${what}-search" data-key="${what}-search" placeholder="${hint}" aria-label="${hint}" value="${esc(value)}">`;
  const has = (q, ...texts) => texts.some((x) => x.toLowerCase().includes(q.trim().toLowerCase()));

  /** A header that sorts: again, the other way; numbers largest first. */
  const sorter = (what, name, col) => {
    const o = app[what];
    return `<button class="sort" data-do="sort" data-arg="${what} ${col}" data-key="${what}-sort${col}" aria-pressed="${o.col === col}">${o.col === col ? `${o.asc ? "▲" : "▼"} ` : ""}${name}</button>`;
  };
  const sorted = (rows, o, key) => rows.map((r) => [key(r), r]).sort(([a], [b]) => {
    if (a === "" || b === "") return (a === "") - (b === ""); // empty ones last
    const d = typeof a === "number" ? a - b : a.localeCompare(b);
    return o.asc ? d : -d;
  }).map(([, r]) => r);
  const shares = (groups) => `<div class="shares">${groups.map(([id, n, v]) => `${swatch(id)}<span class="muted">${n} · ${btc(v)} BTC</span>`).join("")}</div>`;
  const clear = (what) => `<button class="link" data-do="clear" data-arg="${what}">Clear filters</button>`;
  const filtered = (o) => o.comp !== "" || o.search.trim() !== "" || !!o.which || !!o.kind;

  // ---- transactions, in the app's words

  const WHAT = { received: ["↓", "Received", "received"], sent: ["↑", "Sent", "sent"], self: ["⇄", "To yourself", "transfer"] };
  const what = (x) => WHAT[x.outs[0].kind];
  const happened = (x) => t(what(x)[2]);
  const icon = (x) => `<i class="ico ${x.outs[0].kind}" aria-hidden="true">${what(x)[0]}</i>`;
  const between = (x) => (x.outs[0].kind === "self" && x.outs[0].comp !== x.comp ? swatch(x.comp) + ` → ${esc(w.comp(x.outs[0].comp).name)}` : swatch(x.ins.length ? x.comp : x.outs[0].comp));

  function coinTitle(c) {
    const a = w.address(c.addr);
    if (c.external) return c.tx.label || a.label;
    const kind = a.change ? "Change" : t("fromYourself");
    return c.tx.label ? `${kind} · ${c.tx.label}` : kind;
  }
  const coinNotes = (c) => [c.frozen ? "Frozen" : "", w.address(c.addr).txs > 1 ? "address reused" : ""].filter(Boolean).join(", ");

  const TABS = {
    history() {
      const wait = w.txs.filter((x) => x.height === null);
      const frozen = total(w.coins.filter((c) => c.frozen));
      const row = (k, v, c = "") => `<div class="ends"><span class="muted">${k}</span><span class="${c}">${v}</span></div>`;
      const flow = (f) => wait.filter((x) => f(x.net)).reduce((n, x) => n + x.net, 0);
      const [into, out] = [flow((n) => n > 0), flow((n) => n < 0)];
      return `<div class="dash"><div class="box"><div class="ends"><b>Wallet balance</b><span class="muted">All compartments</span></div><p class="figure">${btc(w.balance())} BTC</p>
        ${row(t("available2"), `${btc(total(w.coins.filter((c) => w.canSpend(c))))} BTC`)}${frozen ? row("Frozen", `${btc(frozen)} BTC`, "ice") : ""}
        ${into ? row("Pending in", `${net(into)} BTC`, "warn") : ""}${out ? row("Pending out", `${net(out)} BTC`, "warn") : ""}
        ${wait.length ? `<button class="waiting" data-do="hist-kind" data-arg="4"><b>${many(wait.length, "pending transaction")}</b><span aria-hidden="true">›</span></button>` : ""}</div>
        <div class="box"><div class="ends"><b>${t("overTime")}BTC</b>${segments(RANGES.map(([n]) => n), app.range, "range", "Balance over")}</div>${chart()}</div></div>
        <div class="tools">${pickComp("hist", app.hist.comp)}${find("hist", app.hist.search, t("searchTx"))}<span id="count" class="muted"></span><span class="push">${segments(["All", "Received", "Sent", "Transfers", "Pending"], app.hist.kind, "hist-kind", "Show transactions")}</span></div>
        <div class="table tall" id="rows"></div>`;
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
      const o = app.addrs;
      return `<div class="tools"><span class="subtabs">${["Receiving", "Change"].map((n, i) => `<button class="seg" data-do="kind" data-arg="${i}" data-key="kind${i}" aria-pressed="${app.change === !!i}">${n}</button>`).join("")}</span>${pickComp("addrs", o.comp)}${find("addrs", o.search, t("searchAddr"))}${pickWhich("addrs", ["All addresses", "With balance", "Used", "Never used"], o.which, "Which addresses")}<span id="count" class="muted push"></span></div>
        <div class="table tall" id="rows"></div><div id="panel"></div>`;
    },
    coins() {
      const o = app.coins;
      return `<p class="muted">${t("coinsNote")}</p><div class="tools">${pickComp("coins", o.comp)}${find("coins", o.search, "Search label, address or outpoint")}${pickWhich("coins", ["All coins", "Available to spend", "Frozen", "Pending", "Selected"], o.which, "Which coins")}<span id="count" class="muted push"></span><button data-do="coins-all" data-key="coins-all">${filtered(o) ? "Select all shown" : "Select all"}</button></div>
        <div class="table tall" id="rows"></div><div id="panel"></div>`;
    },
    compartments() {
      const c = w.comp(app.compSel);
      const of = (id) => w.coins.filter((x) => x.comp === id);
      const facts = [["Receiving", "helpReceiving"], ["Spending", "helpSpending"], ["Assigning", "helpAssigning"], ["Not a wallet", "helpNotWallet"]];
      const cell = (coins, k = "") => `<td class="n mono ${k}">${coins.length ? btc(total(coins)) : ""}</td>`;
      const act = (name, to) => `<button data-do="comp-act" data-arg="${to}" data-key="comp-${to}">${name}</button>`;
      const coins = of(c.id);
      return `<div class="ends top-line"><div><h3>${t("compsTitle")}</h3><p class="muted">${t("compsNote")}</p></div><button data-do="comp-new" data-key="comp-new">${t("newComp")}…</button></div>
        <div><button class="link" data-do="comp-help" data-key="comp-help" aria-expanded="${app.compHelp}">${app.compHelp ? "▾" : "▸"} ${t("compsHelp")}</button>${app.compHelp ? `<dl class="facts">${facts.map(([k, v]) => `<dt>${k}</dt><dd>${t(v)}</dd>`).join("")}</dl>` : ""}</div>
        <div class="table"><table><tr><th>Compartment</th><th class="n">Confirmed</th><th class="n">Pending</th><th class="n">Frozen</th><th class="n">Coins</th><th class="n">Total (BTC)</th></tr>${w.comps.map((k) => {
        const all = of(k.id);
        return `<tr class="pickable ${k.id === c.id ? "sel" : ""}" data-do="comp-pick" data-arg="${k.id}"><td><button class="link name" data-do="comp-pick" data-arg="${k.id}" data-key="comp${k.id}" aria-pressed="${k.id === c.id}">${swatch(k.id)}</button></td>${cell(all.filter((x) => !x.frozen && x.tx.height !== null))}${cell(all.filter((x) => !x.frozen && x.tx.height === null), "warn")}${cell(all.filter((x) => x.frozen), "ice")}<td class="n">${all.length}</td><td class="n mono"><b>${btc(total(all))}</b></td></tr>`;
      }).join("")}</table></div><p class="muted">${t("compsSum")}</p>
        <div class="box"><div class="ends"><h3>${swatch(c.id)}</h3><button data-do="comp-edit" data-key="comp-edit">Edit…</button></div>
        ${sums([[t("available2"), `${btc(total(coins.filter((x) => w.canSpend(x))))} BTC`], ["Frozen", `${btc(total(coins.filter((x) => x.frozen)))} BTC`], ["Total", `${btc(total(coins))} BTC`]])}
        <div class="row">${act(t("receiveHere"), "receive")}${act(t("sendHere"), "send")}<span class="push row">${act("Show coins", "coins")}${act("Show addresses", "addresses")}${act("Show history", "history")}</span></div></div>`;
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

  // ---- the lists: typing in a search redraws only these

  const LISTS = {
    history() {
      const o = app.hist;
      const comp = o.comp === "" ? null : Number(o.comp);
      const is = [() => true, (x) => x.outs[0].kind === "received", (x) => x.outs[0].kind === "sent", (x) => x.outs[0].kind === "self", (x) => x.height === null][o.kind];
      let b = 0;
      const rows = w.txs.map((x, i) => {
        const n = comp === null ? x.net : w.share(x, comp);
        return { x, i, n, b: (b += n) };
      }).reverse().filter(({ x }) => is(x) && (comp === null || [...x.ins, ...x.outs].some((y) => y.kind !== "sent" && y.comp === comp)) &&
        has(o.search, x.label, x.id, ...[...x.ins, ...x.outs].map((y) => y.addr)));
      // Some of the transactions only: their balances would not follow.
      const running = !o.search.trim() && !o.kind;
      return {
        count: `${filtered(o) ? `${count(rows.length)} of ` : ""}${many(w.txs.length, "transaction")}${filtered(o) ? ` ${clear("hist")}` : ""}`,
        rows: `<table><tr><th>Transaction</th><th>Date (UTC)</th><th>Compartment</th><th>Confirmations</th><th class="n">Net amount (BTC)</th>${running ? `<th class="n">${comp === null ? "Balance (BTC)" : "Compartment balance"}</th>` : ""}</tr>${rows.map(({ x, i, n, b: after }) => {
          const self = x.outs[0].kind === "self";
          const title = `${icon(x)}<button class="link name" data-do="tx" data-arg="${i}" data-key="tx${i}">${esc(x.label || happened(x))}</button>`;
          return `<tr class="pickable" data-do="tx" data-arg="${i}">${mainCell(title, (x.label ? `${what(x)[1]} · ` : "") + (self ? `${btc(x.outs[0].val)} BTC moved · fee ${count(x.fee)} sat` : ""), self ? "" : x.outs[0].addr)}<td class="mono">${date(x.time)}</td><td>${between(x)}</td><td>${conf(x.height)}</td><td class="n mono ${n < 0 ? "minus" : "plus"}">${net(n)}</td>${running ? `<td class="n mono muted">${btc(after)}</td>` : ""}</tr>`;
        }).join("")}</table>${rows.length ? "" : `<p class="none">${t("noTxs")}</p>`}`,
      };
    },
    coins() {
      const o = app.coins;
      const rows = shownCoins();
      const key = [coinTitle, (c) => c.addr, (c) => w.comp(c.comp).name, (c) => c.val, (c) => w.conf(c.tx.height), null, coinNotes][o.col];
      const sel = selected();
      const free = sel.filter((c) => w.canSpend(c));
      const hidden = sel.filter((c) => !rows.includes(c)).length;
      const comps = [...new Set(sel.map((c) => c.comp))].sort();
      const [thaw, ice] = [sel.filter((c) => c.frozen).length, sel.filter((c) => !c.frozen).length];
      const head = (n, col) => sorter("coins", n, col);
      const freeze = (n, name, to) => (n ? `<button data-do="${to}" data-key="${to}">${name}${n === sel.length ? "" : ` ${n}`}</button>` : "");
      return {
        count: `${filtered(o) ? `${clear("coins")} ${count(rows.length)} of ` : ""}${many(w.coins.length)} · ${btc(total(rows))} BTC`,
        rows: `<table><tr><th></th><th>${head("Label", 0)}${head("Address", 1)}</th><th>${head("Compartment", 2)}</th><th class="n">${head("Amount (BTC)", 3)}</th><th>${head("Confirmations", 4)}</th><th>${head("Notes", 6)}</th></tr>${sorted(rows, o, key).map((c) => `<tr class="pickable tint ${app.selected.has(c.id) ? "sel" : ""}" style="--c:${w.comp(c.comp).color}" data-do="coin-row" data-arg="${c.id}">${tick("coin", c.id, app.selected.has(c.id), `${btc(c.val)} BTC from ${esc(w.comp(c.comp).name)}`)}${mainCell(esc(coinTitle(c)), "", c.addr)}<td>${swatch(c.comp)}</td><td class="n mono">${c.frozen ? '<span class="ice">❄</span> ' : ""}${btc(c.val)}</td><td>${conf(c.tx.height)}</td><td class="warn">${coinNotes(c)}</td></tr>`).join("")}</table>${rows.length ? "" : '<p class="none">No coins match.</p>'}`,
        panel: sel.length ? `<div class="box"><div class="ends"><span class="row"><b class="large" role="status">${many(sel.length)} selected</b>${comps.length === 1 ? swatch(comps[0]) : ""}${hidden ? `<span class="warn">⚠ ${hidden}${t("notInView")}</span><button class="link" data-do="coins-show">${t("showSelected")}</button>` : ""}</span>
          <span class="row"><span class="muted">${free.length === sel.length ? "" : free.length ? t("someNow", `${btc(total(free))} BTC`) : t("noneNow")}</span><b class="large mono">${btc(total(sel))} BTC</b></span></div>
          ${comps.length > 1 ? `<p class="warn">⚠ Coins from ${comps.length}${t("coinsMixed")}</p>${shares(comps.map((id) => [id, many(sel.filter((c) => c.comp === id).length), total(sel.filter((c) => c.comp === id))]))}` : ""}
          <div class="row"><button data-do="coins-none" data-key="coins-none">Clear selection</button>${freeze(ice, "Freeze", "freeze")}${freeze(thaw, "Unfreeze", "unfreeze")}<button data-do="assign" data-arg="coins" data-key="assign">${t("assignTitle")}…</button><button class="primary push" data-do="spend" data-key="spend" ${free.length ? "" : "disabled"}>${t("spendSelected")}</button></div></div>` : "",
      };
    },
    addresses() {
      const o = app.addrs;
      const all = w.addrs.filter((a) => a.change === app.change);
      const rows = all.filter((a) => (o.comp === "" || a.comp === Number(o.comp)) && has(o.search, a.addr, a.label) && [true, held(a) > 0, a.txs > 0, !a.txs][o.which]);
      const key = [(a) => a.label, (a) => a.addr, (a) => w.comp(a.comp).name, held, (a) => a.txs, (a) => a.path][o.col];
      const sel = pickedAddrs();
      const coins = sel.flatMap(coinsOn);
      const can = coins.some((c) => w.canSpend(c)) ? "" : "disabled";
      const head = (n, col) => sorter("addrs", n, col);
      const hidden = sel.filter((a) => !rows.includes(a)).length;
      const a = sel[0];
      const at = a && w.addrs.indexOf(a);
      const comps = [...new Set(sel.map((x) => x.comp))].sort();
      return {
        count: `${filtered(o) ? `${clear("addrs")} ${count(rows.length)} of ` : ""}${many(all.length, "address", "addresses")}`,
        rows: `<table><tr><th></th><th>${head("Label", 0)}${head("Address", 1)}</th><th>${head("Compartment", 2)}</th><th class="n">${head("Transactions", 4)}</th><th class="n">${head("Balance (BTC)", 3)}</th><th>${head("Path", 5)}</th></tr>${sorted(rows, o, key).map((x) => `<tr class="pickable tint ${app.picked.has(x.addr) ? "sel" : ""}" style="--c:${w.comp(x.comp).color}" data-do="addr-row" data-arg="${x.addr}">${tick("addr", x.addr, app.picked.has(x.addr), x.addr)}${mainCell(esc(x.label), "", x.addr)}<td>${swatch(x.comp)}</td><td class="n ${x.txs > 1 ? "warn" : ""}">${x.txs}</td><td class="n mono">${btc(held(x))}</td><td class="mono muted">${x.path.split("/").slice(-2).join("/")}</td></tr>`).join("")}</table>${rows.length ? "" : '<p class="none">No addresses match.</p>'}`,
        panel: sel.length === 1 ? `<div class="box"><div class="ends"><span class="row"><b>${a.change ? "Change address" : "Receiving address"}</b>${swatch(a.comp)}${hidden ? '<span class="warn">⚠ Not in view</span>' : ""}</span><span class="row"><input data-set="a-label" data-key="a-label" placeholder="Label" aria-label="Label of the selected address" value="${esc(app.label)}"><button data-do="addr-label" data-key="addr-label">Save label</button></span></div>
          <p class="groups small">${grouped(a.addr)}</p>${sums([["Balance", `${btc(held(a))} BTC`], ["Transactions", a.txs], ["Type", a.taproot ? "Taproot (P2TR)" : "Native SegWit (P2WPKH)"], ["Path", a.path]])}
          <div class="row"><button data-do="addr-show" data-arg="${at}" data-key="addr-show">Show on signer</button><button data-do="addr-txs" data-key="addr-txs">${t("addrTxs")}</button>${coins.length ? '<button data-do="addr-coins" data-key="addr-coins">Show coins</button>' : ""}<button data-do="assign" data-arg="addrs" data-key="assign">${t("assignTitle")}…</button><button class="primary push" data-do="addr-spend" data-key="addr-spend" ${can}>${t("spendAddress")}</button></div></div>`
          : sel.length ? `<div class="box"><div class="ends"><span class="row"><b class="large" role="status">${sel.length} addresses selected</b>${hidden ? `<span class="warn">⚠ ${hidden}${t("notInView")}</span>` : ""}</span><b class="large mono">${btc(total(coins))} BTC</b></div>
          ${shares(comps.map((id) => { const own = sel.filter((x) => x.comp === id); return [id, many(own.length, "address", "addresses"), total(own.flatMap(coinsOn))]; }))}
          <div class="row"><button data-do="addrs-none" data-key="addrs-none">Clear selection</button><button data-do="assign" data-arg="addrs" data-key="assign">${t("assignTitle")}…</button><button class="primary push" data-do="addr-spend" data-key="addr-spend" ${can}>Spend from ${sel.length} addresses…</button></div></div>` : "",
      };
    },
  };

  const coinsOn = (a) => w.coins.filter((c) => c.addr === a.addr);
  const held = (a) => total(coinsOn(a));
  const pickedAddrs = () => w.addrs.filter((a) => app.picked.has(a.addr));

  function shownCoins() {
    const o = app.coins;
    return w.coins.filter((c) => (o.comp === "" || c.comp === Number(o.comp)) && has(o.search, coinTitle(c), c.addr, c.id) &&
      [true, w.canSpend(c), c.frozen, c.tx.height === null, app.selected.has(c.id)][o.which]);
  }

  function drawList() {
    const l = app.open && LISTS[app.tab] && LISTS[app.tab]();
    if (!l) return;
    $("count").innerHTML = l.count;
    $("rows").innerHTML = l.rows;
    if ($("panel")) $("panel").innerHTML = l.panel;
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
      ? d.ins.map((i) => ({ name: `From ${own(i.comp).name}`, color: own(i.comp).color, val: i.val, addr: i.addr }))
      : [{ name: "From outside your wallet", color: "#9aa0a8", val: d.outs.reduce((n, o) => n + o.val, 0) }];
    const outs = d.outs.map((o) => (o.kind === "sent"
      ? { name: "↑ Sent to", color: "#9aa0a8", val: o.val, addr: o.addr }
      : { name: { change: "↩ Change → ", self: "⇄ To yourself · ", received: "↓ To your wallet · " }[o.kind] + own(o.comp).name, color: own(o.comp).color, val: o.val, addr: o.addr }));
    if (d.fee) outs.push({ name: "Network fee", color: "#e0723e", val: d.fee, note: `${d.rate.toFixed(1)} sat/vB · ${d.vsize} vB` });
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

  const COLOURS = [["#8e9aaf", "Grey"], ["#4ca3dd", "Light blue"], ["#2f6fd0", "Blue"], ["#3eb8b0", "Teal"], ["#5fb46f", "Green"], ["#8bbf3c", "Lime"], ["#c9b24a", "Mustard"], ["#e0a03e", "Amber"], ["#e0723e", "Orange"], ["#d95f76", "Pink"], ["#d04a4a", "Red"], ["#b57edc", "Lilac"], ["#7a5fd0", "Violet"], ["#a0785a", "Brown"], ["#5a6475", "Slate"]];

  /** What a transaction did first; the technical part folded below. */
  function txWindow(g) {
    const x = g.tx;
    const kind = x.outs[0].kind;
    const change = total(x.outs.filter((o) => o.kind === "change"));
    const fee = x.fee ? `${count(x.fee)} sat · ${x.rate.toFixed(1)} sat/vB` : "";
    const to = esc(w.comp(x.outs[0].comp)?.name || "");
    const figures = {
      received: [[x.height === null ? "Amount coming in" : "Amount received", `${btc(x.net)} BTC`], ["To", to]],
      sent: [["To the recipient", `${btc(x.outs[0].val)} BTC`], ...(change ? [["Change returned", `${btc(change)} BTC`]] : []), ["Network fee", fee], ["Left the wallet", `${btc(-x.net)} BTC`]],
      self: [["Moved", `${btc(x.outs[0].val)} BTC`], ["From", esc(w.comp(x.comp).name)], ["To", to], ["Network fee", fee]],
    }[kind];
    const n = w.conf(x.height);
    const mine = w.coins.filter((c) => c.tx === x);
    const spend = kind !== "received" || !mine.length ? "" : t(mine.every((c) => w.canSpend(c)) ? "spendAlready" : "spendLater");
    const comps = [...new Set([...x.ins, ...x.outs].filter((y) => y.kind !== "sent").map((y) => w.comp(y.comp).name))].join(", ");
    const facts = [["Transaction ID", x.id], ["Block", x.height === null ? "none" : count(x.height)], ...(x.fee ? [["Size", `${x.vsize} vB`], ["Network fee", fee], ["Signals RBF", x.rbf ? "yes" : "no"]] : []), ["Compartments", esc(comps)], ["Known from", kind === "received" ? "the server" : "sent from this wallet"]];
    return `<div class="dialog" role="dialog" aria-label="Transaction"><div class="ends heading"><span class="row">${icon(x)}<span><b class="large">${happened(x)}</b><span class="under muted">${date(x.time)} UTC · ${WALLET}</span></span></span><span>${n < 6 ? conf(x.height).replace(" of 6", " of 6 confirmations") : `<span class="muted">✓ ${count(n)} confirmations</span>`}</span></div>
      ${n ? "" : `<p class="warn">${t("waiting")}${spend}</p>`}${sums(figures)}${kind === "received" ? `<p class="muted">${t("allYours")}</p>` : ""}
      <div class="label-row"><span class="muted">Label</span><input data-set="t-label" data-key="t-label" aria-label="Label" value="${esc(g.label)}"><button data-do="tx-label" data-key="tx-label">Save</button></div>
      ${flow(x)}<div><button class="link" data-do="tx-details" data-key="tx-details" aria-expanded="${!!g.details}">${g.details ? "▾" : "▸"} ${t("txDetails")}</button>${g.details ? `<dl class="facts">${facts.map(([k, v]) => `<dt>${k}</dt><dd class="mono">${v}</dd>`).join("")}</dl>` : ""}</div>
      <div class="actions"><button data-do="close-dialog" data-key="close">Close</button></div></div>`;
  }

  function dialog() {
    const g = app.dialog;
    if (!g) return "";
    if (g.kind === "tx") return txWindow(g);
    if (g.kind === "assign") {
      const n = g.of === "coins" ? many(g.list.length) : many(g.list.length, "address", "addresses");
      return `<div class="dialog small" role="dialog" aria-label="${t("assignTitle")}"><h3>Assign ${n} to a compartment</h3>
        ${field("Now in", esc([...new Set(g.list.map((x) => w.comp(x.comp).name))].join(", ")))}
        ${field("Assign to", `<select data-set="g-comp" data-key="g-comp" aria-label="Assign to">${compOptions(g.to)}</select>`)}
        <p class="muted">${t(g.of === "coins" ? "assignCoins" : "assignAddrs")}</p>
        <div class="actions"><button data-do="close-dialog">Cancel</button><button class="primary" data-do="do-assign" data-key="do">Assign</button></div></div>`;
    }
    if (g.kind === "comp") {
      const title = t(g.id === null ? "newComp" : "editComp");
      return `<div class="dialog small" role="dialog" aria-label="${title}"><h3>${title}</h3>
        <p><b>Name</b></p><input data-set="g-name" data-key="g-name" maxlength="24" aria-label="Name" placeholder="${t("compHint")}" value="${esc(g.name)}">
        <p><b>Colour</b></p><div class="row colours" role="radiogroup" aria-label="Colour">${COLOURS.map(([c, n]) => `<button role="radio" aria-checked="${c === g.color}" aria-label="${n}" data-do="colour" data-arg="${c}" data-key="c${c}" style="background:${c}"></button>`).join("")}</div>
        <p class="muted">${t("compColour")}</p>
        <div class="actions"><button data-do="close-dialog">Cancel</button><button class="primary" id="save-comp" data-do="save-comp" data-key="do" ${g.name.trim() ? "" : "disabled"}>${g.id === null ? t("createComp") : "Save"}</button></div></div>`;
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
         <button class="primary" data-do="open" data-key="open" ${signer.idle || !busy() ? "" : "disabled"}>Open wallet</button></div>${status}`, () => {
      drawList();
      const table = $("app").querySelector(".table");
      if (table) table.scrollTop = scroll;
    });
  }

  /** Redraws a part and puts the focus back on the control it was on. */
  function keepFocus(el, html, then = () => {}) {
    const on = el.contains(document.activeElement) && document.activeElement.dataset.key;
    el.innerHTML = html;
    then();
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

  function spendCoins(coins) {
    const sum = total(coins);
    app.send = { ...freshSend(app.send.payee), coins: coins.map((c) => c.id), comp: coins[0].comp };
    if (parse(app.send.amount) > sum * 0.9) app.send.amount = String(Math.floor(sum / 2) / 1e8);
    app.tab = "send";
    draw();
  }

  function pickAddr(set) {
    app.picked = set;
    app.label = pickedAddrs()[0]?.label || "";
    draw();
  }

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
    tx: (i) => { app.dialog = { kind: "tx", tx: w.txs[i], label: w.txs[i].label }; draw(); },
    "tx-label": () => { app.dialog.tx.label = app.dialog.label.trim(); draw(); },
    "tx-details": () => { app.dialog.details = !app.dialog.details; draw(); },
    range: (i) => { app.range = Number(i); draw(); },
    "hist-kind": (i) => { app.hist.kind = Number(i); draw(); },
    clear: (k) => { Object.assign(app[k], k === "hist" ? { comp: "", search: "", kind: 0 } : { comp: "", search: "", which: 0 }); draw(); },
    sort: (arg) => {
      const [k, col] = arg.split(" ");
      const o = app[k];
      o.asc = o.col === Number(col) ? !o.asc : !["3", "4"].includes(col);
      o.col = Number(col);
      draw();
    },
    // A label typed for the next address is its; an earlier one's is not.
    "new-address": () => { showAddress(w.newAddress(app.recvComp, false, app.recvLabel === app.recv.label ? "" : app.recvLabel.trim())); draw(); },
    "update-label": () => { app.recv.label = app.recvLabel.trim(); showAddress(app.recv); draw(); },
    "pick-address": (i) => { showAddress(w.addrs[i]); draw(); },
    kind: (i) => { app.change = i === "1"; draw(); },
    details: () => { app.details = !app.details; draw(); },
    "show-address": () => showOnSigner(app.recv),
    freeze: () => { selected().forEach((c) => (c.frozen = true)); draw(); },
    unfreeze: () => { selected().forEach((c) => (c.frozen = false)); draw(); },
    spend: () => spendCoins(selected()),
    "coin-row": (id) => { app.selected = new Set([id]); draw(); },
    "coins-all": () => { shownCoins().forEach((c) => app.selected.add(c.id)); draw(); },
    "coins-none": () => { app.selected.clear(); draw(); },
    "coins-show": () => { Object.assign(app.coins, { comp: "", search: "", which: 4 }); draw(); },
    "addr-row": (a) => pickAddr(new Set([a])),
    "addrs-none": () => pickAddr(new Set()),
    "addr-label": () => { pickedAddrs()[0].label = app.label.trim(); draw(); },
    "addr-show": (i) => showOnSigner(w.addrs[i]),
    "addr-txs": () => { app.hist = { comp: "", search: pickedAddrs()[0].addr, kind: 0 }; app.tab = "history"; draw(); },
    "addr-coins": () => { Object.assign(app.coins, { comp: "", search: pickedAddrs()[0].addr, which: 0 }); app.tab = "coins"; draw(); },
    "addr-spend": () => spendCoins(pickedAddrs().flatMap(coinsOn).filter((c) => w.canSpend(c))),
    assign: (of) => {
      const items = of === "coins" ? selected() : pickedAddrs();
      const other = w.comps.find((c) => !items.some((x) => x.comp === c.id)) || w.comps[0];
      app.dialog = { kind: "assign", of, list: items, to: other.id };
      draw();
    },
    "do-assign": () => {
      const g = app.dialog;
      if (g.of === "coins") w.assign(g.list, g.to);
      else g.list.forEach((a) => w.assignAddress(a, g.to));
      app.dialog = null;
      draw();
    },
    "comp-pick": (id) => { app.compSel = Number(id); draw(); },
    "comp-help": () => { app.compHelp = !app.compHelp; draw(); },
    "comp-new": () => { if (w.comps.length < 12) { app.dialog = { kind: "comp", id: null, name: "", color: COLOURS.find(([c]) => !w.comps.some((x) => x.color === c))[0] }; draw(); } },
    "comp-edit": () => { const c = w.comp(app.compSel); app.dialog = { kind: "comp", ...c }; draw(); },
    colour: (c) => { app.dialog.color = c; draw(); },
    "save-comp": () => {
      const g = app.dialog;
      const name = g.name.trim();
      if (g.id === null) app.compSel = w.addComp(name, g.color).id;
      else Object.assign(w.comp(g.id), { name, color: g.color });
      app.dialog = null;
      app.compHelp = false; // room for the list
      draw();
      $("app").querySelector("tr.sel")?.scrollIntoView({ block: "nearest" });
    },
    "comp-act": (to) => {
      const id = app.compSel;
      if (to === "receive") app.recvComp = id;
      else if (to === "send") app.send = { ...freshSend(app.send.payee), comp: id };
      else if (to === "history") app.hist = { comp: id, search: "", kind: 0 };
      else Object.assign(app[to === "coins" ? "coins" : "addrs"], { comp: id, search: "", which: 0 });
      app.tab = to;
      draw();
    },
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
    "hist-comp": (v) => { app.hist.comp = v; draw(); },
    "hist-search": (v) => { app.hist.search = v; drawList(); },
    "coins-comp": (v) => { app.coins.comp = v; draw(); },
    "coins-which": (v) => { app.coins.which = Number(v); draw(); },
    "coins-search": (v) => { app.coins.search = v; drawList(); },
    "addrs-comp": (v) => { app.addrs.comp = v; draw(); },
    "addrs-which": (v) => { app.addrs.which = Number(v); draw(); },
    "addrs-search": (v) => { app.addrs.search = v; drawList(); },
    addr: (_, on, a) => { const set = new Set(app.picked); set[on ? "add" : "delete"](a); pickAddr(set); },
    "a-label": (v) => (app.label = v),
    "t-label": (v) => (app.dialog.label = v),
    "g-comp": (v) => (app.dialog.to = Number(v)),
    "g-name": (v) => { app.dialog.name = v; $("save-comp").disabled = !v.trim(); },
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
    // A box in a row that can be clicked is for itself.
    if (b && e.target.closest("input, select")) return;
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
