//! The Trezor driver against Trezor's emulator (`make trezor-sim`):
//! puts the standard test seed on it, then reads the accounts, shows an
//! address, signs a message and a transaction with one input of each
//! kind, and checks every answer against keys worked out here from the
//! same seed. Screens are confirmed through the emulator's debug link; the
//! Safe 7's pairing code and the Model One's PIN grid too. The Safe 7 then
//! does accounts, an address and a transaction over its Bluetooth port.
//!
//!     emulator MODEL [ADDR]   (MODEL: T1B1 T2T1 T3B1 T3T1 T3W1)

use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bitcoin::bip32::{DerivationPath, Fingerprint, Xpriv, Xpub};
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::{All, Secp256k1};
use bitcoin::{
    Address, Amount, CompressedPublicKey, Network, OutPoint, ScriptBuf, Sequence, Transaction,
    TxIn, TxOut, Txid, Witness, absolute, transaction,
};
use gallium_core::types::ScriptType;
use gallium_hw::radio::{Nearby, Radio, RadioLink, Same, Search};
use gallium_hw::{Ask, Driver, Error, Prompt, Question, Ui, Via, Zeroizing, account_path};
use gallium_hw_trezor::link::{Link, Udp};
use gallium_hw_trezor::proto::{self, ty};
use gallium_hw_trezor::{Trezor, thp, v1};
use prost::Message;

const SEED: &str = "all all all all all all all all all all all all";
const NET: Network = Network::Testnet;
/// The Model One gets a PIN, to go through the grid, and the Safe 7, to be
/// typed on it.
const PIN: &str = "1234";

/// The emulator's debug link (protocol v1 over UDP, always).
struct Debug {
    link: Udp,
    reader: v1::Reader,
}

impl Debug {
    fn send(&mut self, t: u16, m: &impl Message) {
        v1::write(&mut self.link, t, &m.encode_to_vec()).expect("debug link");
    }

    fn call<R: Message + Default>(&mut self, t: u16, m: &impl Message, expect: u16) -> R {
        self.send(t, m);
        let until = Instant::now() + Duration::from_secs(20);
        while Instant::now() < until {
            if let Some((got, d)) =
                v1::read(&mut self.link, &mut self.reader, Duration::from_millis(200))
                    .expect("debug link")
                && got == expect
            {
                return R::decode(&d[..]).expect("debug message");
            }
        }
        panic!("debug link: no answer {expect}");
    }

    /// Whether `what` is on the screen now.
    fn shows(&mut self, what: &str) -> bool {
        self.screen().contains(what)
    }

    /// The screen, as JSON.
    fn screen(&mut self) -> String {
        let s: proto::DebugLinkState = self.call(
            ty::DEBUG_GET_STATE,
            &proto::DebugLinkGetState {
                wait_layout: Some(0),
            },
            ty::DEBUG_STATE,
        );
        s.tokens.concat()
    }
}

/// Bluetooth as the emulator has it: the data port (USB's plus 4), and
/// the one (plus 5) that takes what its radio reports. Packets take as
/// long as measured on a real Safe 7 (60 to 126 ms there and back).
#[derive(Clone)]
struct Air {
    host: String,
    port: u16,
}

/// The next connections, this many, are made but pass nothing on.
static DEAF: AtomicUsize = AtomicUsize::new(0);

/// How many seconds the user takes to type the PIN on the Safe 7.
static TYPING: AtomicUsize = AtomicUsize::new(0);
/// PIN screens that were replaced by another while the user typed.
static RESTARTED: AtomicUsize = AtomicUsize::new(0);

/// Passphrases typed on the Safe 7 (always the same one).
static TYPED: AtomicUsize = AtomicUsize::new(0);

/// The digits of a PIN screen in their scrambled order: another one for
/// every screen.
fn digits(screen: &str) -> String {
    let at = screen
        .find("digits_order")
        .expect("the PIN screen's digits");
    screen[at..]
        .chars()
        .filter(char::is_ascii_digit)
        .take(10)
        .collect()
}

/// The Trezor hears nothing over Bluetooth until then, as a real Safe 7
/// while its user types the PIN.
static QUIET: Mutex<Option<Instant>> = Mutex::new(None);

const MINE: &str = "Trezor Safe 7";
const AIR: &str = "Pair via Bluetooth";

impl Air {
    /// `ble_event_t`: the type and a connection id, both 32 bits, a
    /// length, 6 bytes of address, padding.
    fn report(&self, kind: u8) {
        let mut e = [0u8; 16];
        e[0] = kind;
        e[8] = 6;
        e[9..15].copy_from_slice(&[1, 2, 3, 4, 5, 6]);
        let mut events = Udp::connect(&format!("{}:{}", self.host, self.port + 5)).unwrap();
        events.write(&e).expect("the event port");
        std::thread::sleep(Duration::from_millis(300));
    }
}

impl Radio for Air {
    fn on(&self) -> bool {
        true
    }
    fn look(&self, kind: &'static str) -> Result<Box<dyn Search>, String> {
        assert_eq!(kind, "trezor");
        Ok(Box::new(self.clone()))
    }
}

impl Search for Air {
    fn found(&self) -> Vec<Nearby> {
        let near = |(device, name): (u32, &str)| Nearby {
            device,
            name: name.into(),
            pairing: false,
            full: false,
        };
        [(0, "Another Trezor"), (1, MINE)].map(near).to_vec()
    }
    fn problem(&self) -> Option<String> {
        None
    }
    fn connect(
        self: Box<Self>,
        device: u32,
        _: &dyn Fn() -> bool,
        _: &Same,
    ) -> Result<Box<dyn RadioLink>, String> {
        assert_eq!(device, 1);
        let data = format!("{}:{}", self.host, self.port + 4);
        let link = Udp::connect(&data).map_err(|e| e.to_string())?;
        self.report(1);
        let deaf = DEAF.load(Ordering::Relaxed) > 0;
        if deaf {
            DEAF.fetch_sub(1, Ordering::Relaxed);
        }
        Ok(Box::new(AirLink {
            link,
            air: *self,
            deaf,
        }))
    }
}

struct AirLink {
    link: Udp,
    air: Air,
    deaf: bool,
}

impl RadioLink for AirLink {
    fn write(&mut self, packet: &[u8]) -> Result<(), String> {
        assert_eq!(packet.len(), 244);
        std::thread::sleep(Duration::from_millis(80));
        if self.deaf || QUIET.lock().unwrap().is_some_and(|t| Instant::now() < t) {
            return Ok(());
        }
        self.link.write(packet).map_err(|e| e.to_string())
    }
    fn read(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, String> {
        self.link.read(timeout).map_err(|e| e.to_string())
    }
}

impl Drop for AirLink {
    fn drop(&mut self) {
        self.air.report(2);
    }
}

struct TestUi {
    /// What there was to choose from, each time.
    choices: Mutex<Vec<Vec<String>>>,
    /// The steps told.
    steps: Mutex<Vec<&'static str>>,
    /// ✕.
    stop: Arc<AtomicBool>,
    debug: Mutex<Debug>,
    hook: thp::PairingHook,
    model_one: bool,
    /// Press YES on the emulator while it waits for a button.
    pressing: Arc<AtomicBool>,
    codes_asked: AtomicUsize,
    /// The next pairing is cancelled on the Trezor instead of typed here.
    cancelling: AtomicBool,
    passphrases_asked: AtomicUsize,
    /// What is typed as the passphrase.
    passphrase: Mutex<&'static str>,
    /// The wallet the calls are for.
    wallet: Mutex<Option<Fingerprint>>,
    /// The way chosen in the app.
    via: Mutex<Option<Via>>,
}

impl Ui for TestUi {
    fn prompt(&self, p: Prompt) {
        println!("  prompt: {p:?}");
        let press = matches!(p, Prompt::Confirm | Prompt::Allow | Prompt::Passphrase);
        self.pressing.store(press, Ordering::Relaxed);
    }

    fn cancelled(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    fn stop(&self) -> Option<Arc<AtomicBool>> {
        Some(self.stop.clone())
    }

    fn step(&self, what: &'static str) {
        println!("  step: {what}");
        self.steps.lock().unwrap().push(what);
    }

    fn choose(&self, what: Question, _: &mut dyn FnMut() -> bool) -> Result<Option<usize>, Error> {
        let titles: Vec<String> = what.choices.into_iter().map(|c| c.title).collect();
        println!("  choose: {titles:?}");
        let mine = |t: &String| [MINE, AIR].contains(&t.as_str());
        let picked = titles.iter().position(mine);
        self.choices.lock().unwrap().push(titles);
        Ok(picked)
    }

    fn wallet(&self) -> Option<Fingerprint> {
        *self.wallet.lock().unwrap()
    }

    fn via(&self) -> Option<Via> {
        *self.via.lock().unwrap()
    }

    fn ask_while(
        &self,
        what: Ask,
        moot: &mut dyn FnMut() -> bool,
    ) -> Result<Option<Zeroizing<String>>, Error> {
        if !self.cancelling.swap(false, Ordering::Relaxed) {
            return self.ask(what).map(Some);
        }
        assert_eq!(what, Ask::PairingCode);
        self.pressing.store(false, Ordering::Relaxed);
        // Quiet as long as nothing happens on the Trezor.
        for _ in 0..10 {
            assert!(!moot(), "nothing was cancelled yet");
        }
        // The screen's one button, which cancels.
        self.debug.lock().unwrap().send(
            ty::DEBUG_DECISION,
            &proto::DebugLinkDecision {
                button: Some(1),
                swipe: None,
                input: None,
            },
        );
        let until = Instant::now() + Duration::from_secs(10);
        while !moot() {
            assert!(Instant::now() < until, "the cancel was not noticed");
        }
        Ok(None)
    }

    fn ask(&self, what: Ask) -> Result<Zeroizing<String>, Error> {
        println!("  ask: {what:?}");
        self.pressing.store(false, Ordering::Relaxed);
        let mut d = self.debug.lock().unwrap();
        Ok(Zeroizing::new(match what {
            Ask::PinGrid => {
                // The positions of the PIN's digits in the scrambled grid
                // (as trezorlib's DebugLink.encode_pin).
                let s: proto::DebugLinkState = d.call(
                    ty::DEBUG_GET_STATE,
                    &proto::DebugLinkGetState { wait_layout: None },
                    ty::DEBUG_STATE,
                );
                let matrix = s.matrix.expect("PIN matrix");
                PIN.chars()
                    .map(|c| char::from(b'1' + matrix.find(c).expect("digit") as u8))
                    .collect()
            }
            Ask::Passphrase => {
                self.passphrases_asked.fetch_add(1, Ordering::Relaxed);
                self.passphrase.lock().unwrap().to_string()
            }
            Ask::PairingCode => {
                self.codes_asked.fetch_add(1, Ordering::Relaxed);
                let (id, hh) = self.hook.lock().unwrap().expect("pairing channel");
                let info: proto::DebugLinkPairingInfo = d.call(
                    ty::DEBUG_GET_PAIRING_INFO,
                    &proto::DebugLinkGetPairingInfo {
                        channel_id: Some(id.to_be_bytes().to_vec()),
                        handshake_hash: Some(hh.to_vec()),
                    },
                    ty::DEBUG_PAIRING_INFO,
                );
                format!("{:06}", info.code_entry_code.expect("code"))
            }
            Ask::CardCode { .. }
            | Ask::AccessCode { .. }
            | Ask::Passcode { .. }
            | Ask::Pin { .. } => {
                panic!("a Trezor has no {what:?}")
            }
        }))
    }
}

/// Keys from the test seed, to check the device's answers.
struct Keys {
    secp: Secp256k1<All>,
    master: Xpriv,
}

impl Keys {
    fn new() -> Keys {
        let seed = bip39::Mnemonic::parse(SEED).unwrap().to_seed("");
        Keys {
            secp: Secp256k1::new(),
            master: Xpriv::new_master(NET, &seed).unwrap(),
        }
    }

    fn path(t: ScriptType, rest: &str) -> DerivationPath {
        let base = account_path(t, NET, 0);
        DerivationPath::from_str(&format!("m/{base}/{rest}")).unwrap()
    }

    fn xpub(&self, path: &DerivationPath) -> Xpub {
        Xpub::from_priv(
            &self.secp,
            &self.master.derive_priv(&self.secp, path).unwrap(),
        )
    }

    fn pubkey(&self, path: &DerivationPath) -> CompressedPublicKey {
        CompressedPublicKey(self.xpub(path).public_key)
    }

    fn address(&self, t: ScriptType, path: &DerivationPath) -> Address {
        let pk = self.pubkey(path);
        match t {
            ScriptType::P2pkh => Address::p2pkh(pk, NET),
            ScriptType::P2shP2wpkh => Address::p2shwpkh(&pk, NET),
            ScriptType::P2wpkh => Address::p2wpkh(&pk, NET),
            ScriptType::P2tr => Address::p2tr(&self.secp, pk.0.x_only_public_key().0, None, NET),
            _ => unreachable!(),
        }
    }
}

fn wait_for_emulator(addr: &str) {
    let until = Instant::now() + Duration::from_secs(90);
    let mut u = Udp::connect(addr).unwrap();
    while Instant::now() < until {
        let _ = u.write(b"PINGPING");
        if let Ok(Some(p)) = u.read(Duration::from_millis(500))
            && p.starts_with(b"PONGPONG")
        {
            return;
        }
    }
    panic!("the emulator did not start");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let model = args.get(1).cloned().unwrap_or_else(|| "T3T1".into());
    let addr = args
        .get(2)
        .cloned()
        .unwrap_or_else(|| "127.0.0.1:21324".into());
    let debug_addr = {
        let (host, port) = addr.rsplit_once(':').unwrap();
        format!("{host}:{}", port.parse::<u16>().unwrap() + 1)
    };
    wait_for_emulator(&addr);
    println!("== {model}");

    let dir = std::env::temp_dir().join(format!("gallium-trezor-sim-{}", std::process::id()));
    let air = addr.rsplit_once(':').map(|(host, port)| Air {
        host: host.into(),
        port: port.parse().unwrap(),
    });
    let radio = air.map(|a| Arc::new(a) as Arc<dyn Radio>);
    let radio2 = radio.clone();
    let (trezor, hook) = Trezor::emulator(dir.join("trezor.json"), &addr, radio.clone());
    let model_one = model == "T1B1";
    let ui = TestUi {
        choices: Mutex::default(),
        steps: Mutex::default(),
        stop: Arc::default(),
        debug: Mutex::new(Debug {
            link: Udp::connect(&debug_addr).unwrap(),
            reader: v1::Reader::default(),
        }),
        hook,
        model_one,
        pressing: Arc::new(AtomicBool::new(false)),
        codes_asked: AtomicUsize::new(0),
        cancelling: AtomicBool::new(false),
        passphrases_asked: AtomicUsize::new(0),
        passphrase: Mutex::new(""),
        wallet: Mutex::new(None),
        via: Mutex::new(None),
    };
    // Presses YES every half second while the device waits for a button.
    let pressing = ui.pressing.clone();
    let mut presser = Debug {
        link: Udp::connect(&debug_addr).unwrap(),
        reader: v1::Reader::default(),
    };
    let safe7 = model == "T3W1";
    std::thread::spawn(move || {
        let mut pin_since: Option<Instant> = None;
        let mut order = String::new();
        let mut locked_since: Option<Instant> = None;
        loop {
            std::thread::sleep(Duration::from_millis(500));
            // The Safe 7's PIN, typed when its screen has been there for
            // as long as the user takes.
            let screen = if safe7 {
                presser.screen()
            } else {
                String::new()
            };
            // Nobody asked: the user unlocks it after a few seconds.
            if screen.contains("Homescreen") && screen.contains("\"Unlock\"") {
                let since = *locked_since.get_or_insert_with(Instant::now);
                if since.elapsed() > Duration::from_secs(5) {
                    println!("  user taps to unlock");
                    presser.send(
                        ty::DEBUG_DECISION,
                        &proto::DebugLinkDecision {
                            button: Some(1),
                            swipe: None,
                            input: None,
                        },
                    );
                    locked_since = None;
                }
                continue;
            }
            locked_since = None;
            if screen.contains("PinKeyboard") {
                let now = digits(&screen);
                if pin_since.is_some() && now != order {
                    println!("  PIN SCREEN STARTED OVER");
                    RESTARTED.fetch_add(1, Ordering::Relaxed);
                    pin_since = None;
                }
                order = now;
                let since = *pin_since.get_or_insert_with(Instant::now);
                if since.elapsed().as_secs() >= TYPING.load(Ordering::Relaxed) as u64 {
                    println!("  PIN typed after {:.1}s", since.elapsed().as_secs_f32());
                    presser.send(
                        ty::DEBUG_DECISION,
                        &proto::DebugLinkDecision {
                            button: None,
                            swipe: None,
                            input: Some(PIN.into()),
                        },
                    );
                    pin_since = None;
                }
                continue;
            }
            pin_since = None;
            // Its passphrase, typed there.
            if ["PassphraseKeyboard", "StringKeyboard"]
                .iter()
                .any(|k| screen.contains(k))
            {
                println!("  passphrase typed");
                TYPED.fetch_add(1, Ordering::Relaxed);
                presser.send(
                    ty::DEBUG_DECISION,
                    &proto::DebugLinkDecision {
                        button: None,
                        swipe: None,
                        input: Some("hidden".into()),
                    },
                );
                continue;
            }
            if pressing.load(Ordering::Relaxed) {
                presser.send(
                    ty::DEBUG_DECISION,
                    &proto::DebugLinkDecision {
                        button: Some(1),
                        swipe: None,
                        input: None,
                    },
                );
            }
        }
    });

    let t0 = Instant::now();
    if safe7 {
        ui.cancelling.store(true, Ordering::Relaxed);
        let e = trezor.load_test_seed(&ui, SEED, Some(PIN), false);
        assert_eq!(e, Err(Error::Declined));
        assert!(!ui.cancelling.load(Ordering::Relaxed));
        println!("pairing cancelled on the Trezor: noticed");
    }
    trezor
        .load_test_seed(
            &ui,
            SEED,
            (ui.model_one || model == "T3W1").then_some(PIN),
            ui.model_one,
        )
        .expect("seed");
    println!("seeded ({:.1}s)", t0.elapsed().as_secs_f32());

    let keys = Keys::new();
    let fp = keys.master.fingerprint(&keys.secp);

    // Accounts.
    let wanted: Vec<(ScriptType, u32)> = ScriptType::ALL.iter().map(|&t| (t, 0)).collect();
    let accounts = trezor.accounts(NET, &wanted, &ui).expect("accounts");
    assert_eq!(accounts.len(), wanted.len(), "every single-key type");
    for a in &accounts {
        assert_eq!(a.key.fingerprint, fp, "fingerprint");
        assert_eq!(
            a.key.xpub,
            keys.xpub(&a.key.path),
            "{:?} key",
            a.script_type
        );
        println!("account {} {}", a.script_type.short(), a.key.xpub);
    }

    *ui.wallet.lock().unwrap() = Some(fp);

    // Address on the device.
    let path = Keys::path(ScriptType::P2wpkh, "0/0");
    let shown = trezor
        .show_address(NET, ScriptType::P2wpkh, &path, &ui)
        .expect("show address");
    assert_eq!(shown, keys.address(ScriptType::P2wpkh, &path).to_string());
    println!("address {shown}");

    // Message.
    let message = b"Gallium test";
    let (recid, compact) = trezor
        .sign_message(NET, ScriptType::P2wpkh, &path, message, &ui)
        .expect("sign message");
    let hash = bitcoin::sign_message::signed_msg_hash(std::str::from_utf8(message).unwrap());
    let sig = bitcoin::secp256k1::ecdsa::RecoverableSignature::from_compact(
        &compact,
        bitcoin::secp256k1::ecdsa::RecoveryId::from_i32(i32::from(recid)).unwrap(),
    )
    .unwrap();
    let msg = bitcoin::secp256k1::Message::from_digest(hash.to_byte_array());
    let recovered = keys.secp.recover_ecdsa(&msg, &sig).unwrap();
    assert_eq!(recovered, keys.pubkey(&path).0, "message signature key");
    println!("message signed");

    // A transaction spending one coin of each kind.
    let mut psbt = test_psbt(&keys);
    trezor.sign(&mut psbt, NET, &ui).expect("sign");
    assert!(
        gallium_core::device::finalize(&mut psbt),
        "every input final"
    );
    let tx = psbt.extract_tx_unchecked_fee_rate();
    println!("signed {}", tx.compute_txid());

    // Safe 7: the pairing holds; the next connection asks no code.
    if model == "T3W1" {
        trezor
            .accounts(NET, &wanted[..1], &ui)
            .expect("second connection");
        assert_eq!(ui.codes_asked.load(Ordering::Relaxed), 1, "paired once");
        println!("pairing kept");
    }
    // The wallet stayed open: every call after the first carried on its
    // session, and the Model One's passphrase was typed once.
    let calls = if model == "T3W1" { 5 } else { 4 };
    assert_eq!(
        trezor.resumed.load(Ordering::Relaxed),
        calls - 1,
        "sessions kept"
    );
    if model_one {
        assert_eq!(
            ui.passphrases_asked.load(Ordering::Relaxed),
            1,
            "passphrase once"
        );
    }
    println!("sessions kept");

    // One more wallet read (here the same again) opens a session of its
    // own; one the Trezor does not open is refused, and the first is
    // still there after both, with no new pairing.
    let codes = ui.codes_asked.load(Ordering::Relaxed);
    let is = |fp| *ui.wallet.lock().unwrap() = fp;
    for want in [None, Some(Fingerprint::from([1, 2, 3, 4]))] {
        is(want);
        let resumed = trezor.resumed.load(Ordering::Relaxed);
        match (want, trezor.accounts(NET, &wanted[..1], &ui)) {
            (None, Ok(a)) => assert_eq!(a[0].key.fingerprint, fp),
            (Some(_), Err(e)) => println!("refused: {e}"),
            (w, r) => panic!("{w:?}: {r:?}"),
        }
        assert_eq!(
            trezor.resumed.load(Ordering::Relaxed),
            resumed,
            "new session"
        );
        is(Some(fp));
        trezor.accounts(NET, &wanted[..1], &ui).expect("still open");
        assert_eq!(trezor.resumed.load(Ordering::Relaxed), resumed + 1, "kept");
    }
    assert_eq!(
        ui.codes_asked.load(Ordering::Relaxed),
        codes,
        "still paired"
    );
    println!("another session, the first kept");

    // Two wallets of one Trezor (standard and with a passphrase): both
    // stay open, and each call gets its own.
    if model_one {
        two_wallets(&trezor, &ui, fp, &test_psbt(&keys));
    }
    if model == "T3W1" {
        bluetooth(&trezor, &ui, &keys);
        let again = Trezor::emulator(dir.join("trezor.json"), &addr, radio).0;
        locked(&trezor, &again, &ui);
    }
    multisig(&trezor, &ui);
    gallium_hw::testing::signing_test(&trezor, NET, &wanted, &ui);
    if model == "T3W1" {
        let again = || Trezor::emulator(dir.join("trezor.json"), &addr, radio2.clone()).0;
        hidden(&trezor, &again, &ui, fp);
    }
    let _ = std::fs::remove_dir_all(dir);
    match trezor.old_firmware() {
        Some(o) => println!("old firmware {}: {}", o.version, o.app),
        None => println!("firmware up to date"),
    }
    println!("OK {model} ({:.1}s)", t0.elapsed().as_secs_f32());
}

use bitcoin::hashes::Hash;

/// The Safe 7 over the emulator's Bluetooth port, disconnected after every
/// call: chosen by the user the first time, then found by its name; a
/// channel of its own with 244-byte packets, kept through disconnecting;
/// the pairing made over USB good there too; and back over USB again.
fn bluetooth(trezor: &Trezor, ui: &TestUi, keys: &Keys) {
    let codes = ui.codes_asked.load(Ordering::Relaxed);
    let resumed = || trezor.resumed.load(Ordering::Relaxed);
    let wanted = [(ScriptType::P2wpkh, 0)];
    let read = |what: &str| {
        let a = trezor.accounts(NET, &wanted, ui).expect(what);
        assert_eq!(a[0].key.xpub, keys.xpub(&a[0].key.path), "{what}");
    };
    trezor.emulator_unplugged(true);
    let n = resumed();
    read("over Bluetooth");
    assert_eq!(resumed(), n, "no session carried over from USB");
    let asked = [["Pair via cable", AIR], ["Another Trezor", MINE]];
    assert_eq!(*ui.choices.lock().unwrap(), asked);
    read("over Bluetooth again");
    assert_eq!(resumed(), n + 1, "its session kept through disconnecting");
    let path = Keys::path(ScriptType::P2wpkh, "0/0");
    let shown = trezor
        .show_address(NET, ScriptType::P2wpkh, &path, ui)
        .expect("show address");
    assert_eq!(shown, keys.address(ScriptType::P2wpkh, &path).to_string());
    let mut psbt = test_psbt(keys);
    let t = Instant::now();
    trezor.sign(&mut psbt, NET, ui).expect("sign");
    println!("signed over Bluetooth ({:.1}s)", t.elapsed().as_secs_f32());
    assert!(gallium_core::device::finalize(&mut psbt), "signed");
    assert_eq!(resumed(), n + 3, "one session throughout");
    assert_eq!(*ui.choices.lock().unwrap(), asked, "asked once");
    trezor.emulator_unplugged(false);
    let n = resumed();
    read("over USB after Bluetooth");
    assert_eq!(resumed(), n, "no session carried over from Bluetooth");
    assert_eq!(ui.codes_asked.load(Ordering::Relaxed), codes, "paired once");
    println!("Bluetooth: accounts, address, transaction");

    // Chosen in the app, with the cable in: the known one is offered with
    // the others, and nothing is paired again.
    *ui.via.lock().unwrap() = Some(Via::Bluetooth);
    ui.choices.lock().unwrap().clear();
    read("over Bluetooth, chosen in the app");
    assert_eq!(*ui.choices.lock().unwrap(), [["Another Trezor", MINE]]);
    let n = resumed();
    *ui.via.lock().unwrap() = Some(Via::Usb);
    read("over USB, chosen in the app");
    assert_eq!(resumed(), n, "USB: a channel of its own");
    assert_eq!(ui.choices.lock().unwrap().len(), 1, "nothing asked");
    assert_eq!(ui.codes_asked.load(Ordering::Relaxed), codes, "paired once");
    *ui.via.lock().unwrap() = None;
    println!("the way chosen in the app: used");

    // Quiet for as long as a PIN takes: waited for, on the same channel.
    trezor.emulator_unplugged(true);
    read("over Bluetooth, to keep a session");
    let n = resumed();
    ui.steps.lock().unwrap().clear();
    *QUIET.lock().unwrap() = Some(Instant::now() + Duration::from_secs(20));
    read("after 20 quiet seconds");
    assert_eq!(resumed(), n + 1, "the same channel");
    let again = "No answer: connecting again";
    assert!(!ui.steps.lock().unwrap().contains(&again), "waited");
    println!("quiet for 20 s: waited");
    // ✕ meanwhile: at once.
    *QUIET.lock().unwrap() = Some(Instant::now() + Duration::from_secs(20));
    let stop = ui.stop.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(4));
        stop.store(true, Ordering::Relaxed);
    });
    let t = Instant::now();
    let e = trezor.accounts(NET, &wanted, ui).expect_err("stopped");
    assert_eq!(e, Error::Cancelled);
    assert!(t.elapsed() < Duration::from_secs(6), "{:?}", t.elapsed());
    ui.stop.store(false, Ordering::Relaxed);
    *QUIET.lock().unwrap() = None;
    println!("stopped while quiet ({:.1}s)", t.elapsed().as_secs_f32());

    // Acknowledged and never answered: a new channel, at once.
    read("over Bluetooth, to keep a session");
    ui.steps.lock().unwrap().clear();
    thp::UNANSWERED.store(1, Ordering::Relaxed);
    let t = Instant::now();
    read("not answered");
    assert_eq!(thp::UNANSWERED.load(Ordering::Relaxed), 0);
    assert!(ui.steps.lock().unwrap().contains(&again), "a new channel");
    assert!(t.elapsed() < Duration::from_secs(15), "{:?}", t.elapsed());
    println!(
        "not answered: a new channel ({:.1}s)",
        t.elapsed().as_secs_f32()
    );

    // Connections that pass nothing on: the first gives up on the session
    // kept, the second on a new channel; the third works.
    trezor.emulator_unplugged(true);
    read("over Bluetooth, to keep a session");
    let n = resumed();
    DEAF.store(2, Ordering::Relaxed);
    let t = Instant::now();
    read("after two deaf connections");
    let took = t.elapsed();
    println!("found its way back ({:.1}s)", took.as_secs_f32());
    assert_eq!(DEAF.load(Ordering::Relaxed), 0);
    assert_eq!(resumed(), n + 1, "its session moved to a new channel");
    assert!(took < Duration::from_secs(80), "{took:?}");
    assert_eq!(
        ui.codes_asked.load(Ordering::Relaxed),
        codes,
        "still paired"
    );
    // A third in a row: an error, not a wait without end.
    DEAF.store(3, Ordering::Relaxed);
    let e = trezor.accounts(NET, &wanted, ui).expect_err("deaf");
    assert_eq!(e, thp::silent());
    trezor.emulator_unplugged(false);
}

/// Locked, with a user who takes longer to type the PIN than the Trezor may
/// be silent otherwise: asked once, on one connection, over Bluetooth and
/// USB, on the channel kept and (`again`, the signer started anew) on a new
/// one; and with the PIN's screen opened on the Trezor before the call.
fn locked(trezor: &Trezor, again: &Trezor, ui: &TestUi) {
    let wanted = [(ScriptType::P2wpkh, 0)];
    let mut bad = Vec::new();
    for unplugged in [true, false] {
        for (what, t) in [("kept channel", trezor), ("new channel", again)] {
            for woken in [false, true] {
                let case = format!("{what}, Bluetooth {unplugged}, woken by hand {woken}");
                trezor.emulator_unplugged(unplugged);
                again.emulator_unplugged(unplugged);
                TYPING.store(0, Ordering::Relaxed);
                trezor.accounts(NET, &wanted, ui).expect("before locking");
                trezor.lock(ui).expect("locked");
                TYPING.store(12, Ordering::Relaxed);
                if woken {
                    let mut d = ui.debug.lock().unwrap();
                    let until = Instant::now() + Duration::from_secs(10);
                    while !d.shows("PinKeyboard") {
                        assert!(Instant::now() < until, "no PIN screen");
                        d.send(
                            ty::DEBUG_DECISION,
                            &proto::DebugLinkDecision {
                                button: Some(1),
                                swipe: None,
                                input: None,
                            },
                        );
                        std::thread::sleep(Duration::from_millis(700));
                    }
                }
                ui.steps.lock().unwrap().clear();
                RESTARTED.store(0, Ordering::Relaxed);
                println!("-- locked: {case}");
                let t0 = Instant::now();
                let r = t.accounts(NET, &wanted, ui).map(drop);
                let steps = ui.steps.lock().unwrap().clone();
                println!("-- {r:?} ({:.1}s)", t0.elapsed().as_secs_f32());
                let restarted = RESTARTED.load(Ordering::Relaxed);
                // The Trezor opens its PIN screen itself: once over the
                // user's.
                let may = usize::from(woken);
                if r.is_err() || restarted > may {
                    bad.push(format!("{case}: {r:?}, restarted {restarted}: {steps:?}"));
                }
            }
        }
    }
    TYPING.store(0, Ordering::Relaxed);
    trezor.emulator_unplugged(false);
    assert!(bad.is_empty(), "{bad:#?}");
    println!("locked: the PIN typed slowly, once");
}

/// A Safe 7 with its passphrase on: typed on it, also when it was locked
/// (it says that the passphrase is on only once unlocked), and never its
/// standard wallet `a` without asking.
fn hidden(trezor: &Trezor, again: &dyn Fn() -> Trezor, ui: &TestUi, a: Fingerprint) {
    let wanted = [(ScriptType::P2wpkh, 0)];
    let is = |fp| *ui.wallet.lock().unwrap() = fp;
    let read = |t: &Trezor| t.accounts(NET, &wanted, ui).map(|a| a[0].key.fingerprint);
    is(Some(a));
    trezor.use_passphrase(ui, true).expect("passphrase on");
    is(None);
    let b = read(trezor).expect("hidden wallet");
    assert_ne!(a, b, "a wallet of its own");
    assert_eq!(TYPED.load(Ordering::Relaxed), 1, "typed on the Trezor");
    is(Some(b));
    assert_eq!(read(trezor), Ok(b));
    assert_eq!(TYPED.load(Ordering::Relaxed), 1, "kept open");
    println!("hidden wallet {b}, typed on the Trezor");
    // (what, the driver, the wallet asked for, locked, no answer on the kept
    // channel, passphrases typed)
    let new = again();
    let cases = [
        (
            "kept channel, locked, another wallet",
            trezor,
            None,
            true,
            false,
            1,
        ),
        ("kept channel, locked", trezor, Some(b), true, false, 0),
        ("no answer", trezor, Some(b), false, true, 0),
        ("no answer, locked", trezor, Some(b), true, true, 0),
        (
            "no answer, the standard wallet",
            trezor,
            Some(a),
            false,
            true,
            0,
        ),
        ("no answer, another wallet", trezor, None, false, true, 1),
        ("new channel, locked", &new, Some(b), true, false, 1),
        (
            "new channel, locked, another wallet",
            &again(),
            None,
            true,
            false,
            1,
        ),
    ];
    let mut bad = Vec::new();
    for (what, t, want, lock, silent, typed) in cases {
        println!("-- hidden: {what}");
        is(Some(b));
        read(trezor).expect("before");
        if lock {
            trezor.lock(ui).expect("locked");
        }
        is(want);
        let n = TYPED.load(Ordering::Relaxed);
        thp::UNANSWERED.store(usize::from(silent), Ordering::Relaxed);
        let got = read(t);
        thp::UNANSWERED.store(0, Ordering::Relaxed);
        let n = TYPED.load(Ordering::Relaxed) - n;
        println!("-- {got:?}, typed {n}");
        if got != Ok(want.unwrap_or(b)) || n != typed {
            bad.push(format!("{what}: {got:?}, typed {n}, not {typed}"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
    println!("hidden wallet: locked before, and on a new channel");
}

/// The standard wallet `a` (open already) and one with a passphrase: kept
/// open side by side, forgotten one at a time, a passphrase opening
/// another wallet refused, and both as the two keys of one multisig.
fn two_wallets(trezor: &Trezor, ui: &TestUi, a: Fingerprint, psbt: &Psbt) {
    use gallium_core::{multisig::Policy, types::Chain, wallet::Wallet};
    use gallium_hw::proof::{Proof, on_device};
    let asked = || ui.passphrases_asked.load(Ordering::Relaxed);
    let is = |fp| *ui.wallet.lock().unwrap() = fp;
    let types = |p| *ui.passphrase.lock().unwrap() = p;
    let n = asked();
    // One more is read: always asked, although the first is open.
    is(None);
    types("hidden");
    let wanted = [(ScriptType::P2wpkh, 0)];
    let b = trezor.accounts(NET, &wanted, ui).expect("hidden wallet")[0]
        .key
        .fingerprint;
    assert_ne!(a, b);
    assert_eq!(asked(), n + 1, "its passphrase asked");
    // By turns, none asked again.
    for fp in [a, b, a, b] {
        is(Some(fp));
        let got = trezor.accounts(NET, &wanted, ui).expect("by turns");
        assert_eq!(got[0].key.fingerprint, fp);
    }
    is(Some(a));
    trezor
        .sign(&mut psbt.clone(), NET, ui)
        .expect("the first signs after the second was opened");
    assert_eq!(asked(), n + 1, "both kept open");
    println!("two wallets open");

    // Closed: only that one's passphrase is asked again, and one that
    // opens another wallet is refused.
    trezor.forget(b);
    trezor.accounts(NET, &wanted, ui).expect("the other stays");
    assert_eq!(asked(), n + 1);
    is(Some(b));
    types("mistyped");
    let e = trezor.accounts(NET, &wanted, ui).unwrap_err();
    println!("refused: {e}");
    types("hidden");
    trezor.accounts(NET, &wanted, ui).expect("typed right");
    assert_eq!(asked(), n + 3, "asked again");
    println!("closed and opened again");

    // A 2-of-2 of the two, each of them signing for itself.
    for st in ScriptType::MULTI {
        let path = gallium_core::multisig::device_path("trezor", 1, 0, st).unwrap();
        let keys = [a, b].map(|fp| {
            is(Some(fp));
            trezor.key(NET, &path, ui).expect("multisig key")
        });
        let policy = Policy::new(2, keys.to_vec(), st, NET).expect("policy");
        let mut w = Wallet::watch_only("Both", Chain::Testnet4);
        w.add_multisig(policy).expect("multisig");
        for fp in [a, b] {
            is(Some(fp));
            let proofs = Proof::all(&w, Some(fp), false).unwrap();
            on_device(trezor, &proofs, "Both", ui).expect("signing test");
        }
        println!("multisig {} of both wallets", st.short());
    }
    assert_eq!(asked(), n + 3, "no passphrase for it");
    is(Some(a));
    types("");
}

/// A 2-of-3 with the Trezor as one key, both multisig kinds: its key,
/// an address on its screen, a transaction (with multisig change) that it
/// signs and another key completes.
fn multisig(trezor: &Trezor, ui: &TestUi) {
    use gallium_hw::{Multisig, testing};
    for st in ScriptType::MULTI {
        let p = testing::policy(SEED, NET, st);
        let k = trezor.key(NET, &p.keys[0].path, ui).expect("multisig key");
        assert_eq!(k, p.keys[0], "{} key", st.short());
        let ms = Multisig {
            name: "Gallium test",
            policy: &p,
        };
        let secp = Secp256k1::verification_only();
        let shown = trezor
            .show_multisig_address(NET, ms, false, 3, ui)
            .expect("multisig address");
        assert_eq!(shown, p.address(&secp, false, 3, NET).unwrap().to_string());
        let mut psbt = testing::psbt(&p, NET);
        trezor
            .sign_multisig(&mut psbt, NET, ms, ui)
            .expect("sign multisig");
        assert!(
            psbt.inputs.iter().all(|i| i.partial_sigs.len() == 1),
            "one signature each"
        );
        gallium_hw::check_signatures(&psbt).expect("signatures");
        assert!(
            testing::cosign(&mut psbt, testing::OTHERS[1], NET),
            "complete"
        );
        println!("multisig {} {shown} signed", st.short());
    }
}

fn test_psbt(keys: &Keys) -> Psbt {
    let kinds = ScriptType::ALL;
    let paths: Vec<DerivationPath> = kinds.iter().map(|&t| Keys::path(t, "0/0")).collect();
    let coin = Amount::from_sat(100_000);
    let parent = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([7; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: kinds
            .iter()
            .zip(&paths)
            .map(|(&t, p)| TxOut {
                value: coin,
                script_pubkey: keys.address(t, p).script_pubkey(),
            })
            .collect(),
    };
    let ptxid = parent.compute_txid();
    // To someone else (a key not described in the PSBT) and change.
    let change = Keys::path(ScriptType::P2wpkh, "1/0");
    let spend = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: (0..kinds.len() as u32)
            .map(|vout| TxIn {
                previous_output: OutPoint { txid: ptxid, vout },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![
            TxOut {
                value: Amount::from_sat(150_000),
                script_pubkey: keys
                    .address(ScriptType::P2wpkh, &Keys::path(ScriptType::P2wpkh, "0/5"))
                    .script_pubkey(),
            },
            TxOut {
                value: Amount::from_sat(240_000),
                script_pubkey: keys.address(ScriptType::P2wpkh, &change).script_pubkey(),
            },
        ],
    };
    let fp = keys.master.fingerprint(&keys.secp);
    let mut psbt = Psbt::from_unsigned_tx(spend).unwrap();
    for (i, (&t, p)) in kinds.iter().zip(&paths).enumerate() {
        let input = &mut psbt.inputs[i];
        input.witness_utxo = Some(parent.output[i].clone());
        input.non_witness_utxo = Some(parent.clone());
        let pk = keys.pubkey(p);
        match t {
            ScriptType::P2tr => {
                let x = pk.0.x_only_public_key().0;
                input.tap_internal_key = Some(x);
                input.tap_key_origins.insert(x, (vec![], (fp, p.clone())));
            }
            _ => {
                input.bip32_derivation.insert(pk.0, (fp, p.clone()));
                if t == ScriptType::P2shP2wpkh {
                    input.redeem_script = Some(ScriptBuf::new_p2wpkh(&pk.wpubkey_hash()));
                }
            }
        }
    }
    psbt.outputs[1]
        .bip32_derivation
        .insert(keys.pubkey(&change).0, (fp, change));
    psbt
}
