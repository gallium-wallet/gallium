//! Gallium Signer: the only process that ever sees private keys. It never
//! uses the network. `--pipe`: started by Gallium, talking to it over
//! stdin/stdout. `--preview`: the device's look, skins and every screen,
//! with sample data.

#![cfg_attr(windows, windows_subsystem = "windows")]

slint::include_modules!();

#[cfg(test)]
mod a11y;
mod approvals;
mod device;
mod entropy;
mod export;
mod focus;
#[cfg(target_os = "linux")]
mod front;
mod hw;
mod keyfiles;
mod phrase;
mod pipe;
mod qr;
mod scan;
mod seed_entry;
mod settings;
#[cfg(windows)]
mod shape;
#[cfg(feature = "screenshot")]
mod shot;
mod skin_choice;
mod skins;
mod slip39;
mod spoken;
mod vault;
mod wallets;

use std::rc::Rc;

use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

/// Memory is zeroed when it is freed, whoever allocated it.
#[global_allocator]
static ALLOC: gallium_harden::Wiping = gallium_harden::Wiping::new();

const USAGE: &str = "\
Gallium Signer — offline signing device for Gallium

USAGE:
    gallium-signer --preview      show the device with sample screens and skins
    gallium-signer --pipe         run as Gallium's signer (started by Gallium)
    gallium-signer --self-check   lock down as in --pipe, then print what the OS enforces
    gallium-signer --nfc          list NFC readers and the cards on them
    gallium-signer --tangem       read the Tangem cards on the readers closely, asking
                                  the access code if one is set (changes nothing)
    gallium-signer --cameras      list the cameras that can read QR codes
    gallium-signer --devices      USB hardware wallets: plugged in or not
";

/// The card's access code from the terminal (`--tangem`), not shown
/// while typed where that can be turned off. None when nothing is typed.
fn ask_card_code() -> Option<zeroize::Zeroizing<String>> {
    use std::io::Write;
    // No program (stty) is started for it: the AppArmor profile allows none.
    #[cfg(unix)]
    let unseen = {
        use std::os::fd::AsRawFd;
        gallium_harden::Unseen::new(std::io::stdin().as_raw_fd()).ok()
    };
    #[cfg(not(unix))]
    let unseen: Option<()> = None;
    let how = if unseen.is_some() {
        "not shown"
    } else {
        "it will be shown"
    };
    eprint!("The card has an access code. Type it ({how}), or just Return to skip: ");
    let _ = std::io::stderr().flush();
    let mut line = zeroize::Zeroizing::new(String::new());
    let read = std::io::stdin().read_line(&mut line);
    #[cfg(unix)]
    drop(unseen);
    eprintln!();
    let code = zeroize::Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_string());
    (read.is_ok() && !code.is_empty()).then_some(code)
}

/// Moves the frameless window with the mouse (the OS does the dragging).
/// The OS may keep the button release (Wayland does), so Slint would still
/// think the button is down on the device body and send it every click after
/// that: tell it the button is up, at a point outside every control so
/// nothing is clicked. Only once the press is dealt with: this is called
/// from its handler, and Slint notes that the body holds the mouse after
/// the handler returns.
pub fn drag<T: ComponentHandle + 'static>(ui: &T) {
    use slint::platform::{PointerEventButton, WindowEvent};
    use slint::winit_030::WinitWindowAccessor;
    ui.window().with_winit_window(|w| {
        let _ = w.drag_window();
    });
    let ui = ui.as_weak();
    slint::Timer::single_shot(std::time::Duration::ZERO, move || {
        let Some(ui) = ui.upgrade() else { return };
        ui.window().dispatch_event(WindowEvent::PointerReleased {
            position: slint::LogicalPosition::new(-1.0, -1.0),
            button: PointerEventButton::Left,
        });
        ui.window().dispatch_event(WindowEvent::PointerExited);
    });
}

fn page(kind: i32, title: &str) -> Page {
    Page {
        kind,
        title: title.into(),
        big: SharedString::new(),
        unit: SharedString::new(),
        groups: ModelRc::default(),
        body: SharedString::new(),
        verified: false,
        tone: 0,
        qr: slint::Image::default(),
        choices: ModelRc::default(),
        question: false,
        spoken: SharedString::new(),
    }
}

fn groups(addr: &str) -> ModelRc<SharedString> {
    let g: Vec<SharedString> = addr
        .chars()
        .collect::<Vec<_>>()
        .chunks(4)
        .map(|c| c.iter().collect::<String>().into())
        .collect();
    ModelRc::new(VecModel::from(g))
}

/// A stand-in camera picture: a soft gradient with a QR code in it.
fn sample_picture() -> slint::Image {
    use slint::{Rgb8Pixel, SharedPixelBuffer};
    let (w, h) = (264u32, 149u32);
    // A 16:9 frame; the screen shows its middle.
    let mut buf = SharedPixelBuffer::<Rgb8Pixel>::new(w, h);
    for (i, px) in buf.make_mut_slice().iter_mut().enumerate() {
        let (x, y) = (i as u32 % w, i as u32 / w);
        let v = (60 + x * 50 / w + y * 40 / h) as u8;
        *px = Rgb8Pixel { r: v, g: v, b: v };
    }
    let code = qrcode::QrCode::new(b"UR:CRYPTO-PSBT/5-9/LPAHAXSSCY").ok();
    if let Some(code) = code {
        let n = code.width() as u32;
        let colors = code.to_colors();
        let scale = 3;
        let (ox, oy) = ((w - n * scale) / 2, (h - n * scale) / 2);
        let px = buf.make_mut_slice();
        for y in 0..n * scale {
            for x in 0..n * scale {
                let dark = colors[((y / scale) * n + x / scale) as usize] == qrcode::Color::Dark;
                let v = if dark { 20 } else { 230 };
                px[((oy + y) * w + ox + x) as usize] = Rgb8Pixel { r: v, g: v, b: v };
            }
        }
    }
    slint::Image::from_rgb8(buf)
}

/// Sample requests, as the wallet will send them.
/// A 2-of-3 spend reviewed as one of its keys (test seeds), as
/// `device::review_pages` shows it; with `stray`, as if its change were no
/// address of the wallet; with `far`, as if it went to a high number.
fn multisig_review(stray: bool, far: bool) -> Vec<Page> {
    use gallium_hw::testing;
    let net = bitcoin::Network::Testnet;
    let words = "all all all all all all all all all all all all";
    let p = testing::policy(words, net, gallium_core::types::ScriptType::P2wshMulti);
    let psbt = testing::psbt(&p, net);
    let mut s = gallium_core::secrets::Secrets::empty();
    s.master = Some(Box::new(testing::master(words, net)));
    match gallium_core::device::review_with(&psbt, &s, net, std::slice::from_ref(&p)) {
        Ok(mut r) => {
            r.only_known(&psbt, |_| !stray);
            r.mark_far(&psbt, |_| {
                far.then_some(gallium_core::persist::FarChange {
                    index: 50_000,
                    last: Some(15),
                })
            });
            device::review_pages(&r)
        }
        Err(_) => Vec::new(),
    }
}

pub fn scenarios() -> Vec<(&'static str, i32, Vec<Page>)> {
    let tx = vec![
        Page {
            big: "Sign transaction".into(),
            body: "Demo wallet 1\nfrom compartment Savings\n1 recipient · change · fee".into(),
            ..page(0, "REQUEST")
        },
        Page {
            big: "0.12 000 000".into(),
            unit: "BTC".into(),
            body: "≈ 12 000 000 sat".into(),
            ..page(1, "SEND")
        },
        Page {
            groups: groups("bc1pdem0kpdnjp3aylpnnvxmh90s9uhy0qn5yszplp37tuwv6ngqt3kqnqx9eq"),
            body: "taproot · not in this wallet".into(),
            ..page(2, "TO")
        },
        Page {
            big: "0.35 999 076 BTC".into(),
            groups: groups("bc1pdem0s072ckqs22z7gzzm4rdx3rnvcf6asuy8m97nvq9n70kgqq3s0kfm"),
            body: "yours: m/86'/0'/0'/1/7".into(),
            verified: true,
            ..page(2, "CHANGE → SAVINGS")
        },
        Page {
            big: "924".into(),
            unit: "sat".into(),
            body: "6.0 sat/vB · 154 vB\n0.77 % of the amount".into(),
            ..page(1, "FEE")
        },
        Page {
            big: "Send 0.12 BTC".into(),
            body: "fee 924 sat · replaceable".into(),
            ..page(4, "SIGN?")
        },
    ];
    let message = vec![
        Page {
            body: "I control this address.\nGallium, 2026-12-17".into(),
            ..page(0, "SIGN MESSAGE")
        },
        Page {
            groups: groups("bc1qdem0e4kr609gcawutmrza0j4xv80jy8z306fyu"),
            body: "native segwit · m/84'/0'/0'/0/0".into(),
            ..page(2, "WITH ADDRESS")
        },
        Page {
            big: "Sign message".into(),
            body: "BIP-137 signature".into(),
            ..page(4, "SIGN?")
        },
    ];
    let addr = "bc1qdem0e4kr609gcawutmrza0j4xv80jy8z306fyu";
    let show_address = vec![
        Page {
            groups: groups(addr),
            body: "native segwit · m/84'/0'/0'/0/3\ncompartment Savings".into(),
            verified: true,
            ..page(2, "RECEIVE ADDRESS")
        },
        Page {
            qr: qr::image(addr),
            body: "scan to pay this address".into(),
            ..page(7, "QR")
        },
    ];
    let verify_passport = vec![
        Page {
            qr: qr::image(addr),
            body: "On Passport: Verify Address,\nthen scan this code.".into(),
            ..page(7, "VERIFY ON PASSPORT")
        },
        Page {
            groups: groups(addr),
            body: "native segwit · m/84'/0'/0'/0/3\ncompartment Savings\n\nPassport should say it is\nits own, at this path.".into(),
            ..page(2, "RECEIVE ADDRESS")
        },
    ];
    let by_qr = |p: &gallium_hw_qr::Profile| {
        let up = p.name.to_uppercase();
        let codes = |n: usize| {
            scan::psbt_images(p, &vec![7u8; n])
                .unwrap_or_default()
                .into_iter()
                .next()
                .unwrap_or_default()
        };
        vec![
            Page {
                big: format!("Connect {}", p.name).into(),
                body: format!("On {}: {}\n\n✓ opens the camera here.", p.name, p.export).into(),
                ..page(0, &up)
            },
            Page {
                qr: codes(600),
                body: format!("{}: {}\n✓ once it shows its own.", p.name, p.sign).into(),
                ..page(12, &format!("SCAN WITH {up}"))
            },
            // The densest codes: a transaction as large as it takes.
            Page {
                qr: codes(25_000),
                body: format!(
                    "{}: {}\nIt lists change as a payment.\n✓ once it shows its own.",
                    p.name, p.sign
                )
                .into(),
                ..page(12, &format!("SCAN WITH {up}"))
            },
            Page {
                qr: codes(600),
                body: format!(
                    "{} [73c5da0a]: {}\n✓ once it took it.",
                    p.name, p.multisig_import
                )
                .into(),
                ..page(12, "MULTISIG SETUP")
            },
            Page {
                qr: qr::image(addr),
                body: p.verify_steps(true).into(),
                ..page(7, &format!("VERIFY ON {up}"))
            },
        ]
    };
    let words = [
        "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd",
        "abuse", "access", "accident",
    ];
    let mut seed = vec![Page {
        big: "Seed words".into(),
        body: "Make sure nobody can see the screen.\nWrite each word down on paper.".into(),
        tone: 2,
        ..page(0, "BACKUP")
    }];
    for (i, w) in words.iter().enumerate() {
        seed.push(Page {
            big: (*w).into(),
            body: "never type these into a computer".into(),
            ..page(3, &format!("WORD {} OF 12", i + 1))
        });
    }
    let locked = vec![Page {
        body: "Demo wallet 1 is locked.\nEnter its password.".into(),
        ..page(5, "LOCKED")
    }];
    let locked_wrong = vec![Page {
        body: "Demo wallet 1 is locked.\nEnter its password.".into(),
        unit: "wrong password".into(),
        ..page(5, "LOCKED")
    }];
    let ready = vec![Page {
        big: "Ready".into(),
        body: "Demo wallet 1\n[9cea1104] · Mainnet\nwaiting for a request".into(),
        ..page(0, "IDLE")
    }];
    let signed = vec![Page {
        big: "✓".into(),
        body: "Signed.\nSent back to the wallet.".into(),
        tone: 1,
        ..page(6, "DONE")
    }];
    let rejected = vec![Page {
        big: "✕".into(),
        body: "Rejected.\nNothing was signed.".into(),
        tone: 2,
        ..page(6, "DONE")
    }];
    // As `device::refusal_pages` shows a transaction the policy refuses.
    let refused = vec![
        Page {
            big: "Sign transaction".into(),
            body: "0.80 000 000 BTC to bc1pdem0…qnqx9eq\nfee 924 sat".into(),
            tone: 2,
            ..page(0, "REQUEST")
        },
        Page {
            big: "OVER THE DAILY LIMIT".into(),
            body: "Sends 0.80 000 000 BTC\nafter 0.30 000 000 BTC in 24 hours.\nLimit per 24 hours:\n1.00 000 000 BTC".into(),
            tone: 2,
            ..page(0, "POLICY")
        },
        Page {
            big: "Refused".into(),
            body: "This wallet's policy does not allow it.\nLimits: ≡ menu → Settings… on this device.".into(),
            tone: 2,
            ..page(0, "NOT SIGNED")
        },
    ];
    // As `device::watch_pages` shows an account and an address.
    let watch = vec![
        Page {
            big: "1 of 2".into(),
            groups: groups(addr),
            body: "Native SegWit (P2WPKH)\nxpub6CatWdiZ…3uwtDYB1\n[73c5da0a] m/84'/0'/0'\nfirst receive address"
                .into(),
            ..page(2, "WATCH ACCOUNT")
        },
        Page {
            big: "2 of 2".into(),
            groups: groups("bc1qdem0rrr7xfkvy5l643lydnw9re59gtzzwf5mdq"),
            body: "Native SegWit (P2WPKH)".into(),
            ..page(2, "WATCH ADDRESS")
        },
    ];
    // As `device::new_key` shows it (the key of private key 1, public).
    let new_key = vec![
        Page {
            big: "Back it up".into(),
            body: "Next: the new private key.\nWrite it down, unseen. It is\nnot in older backups of\nPaper keys.".into(),
            tone: 2,
            ..page(0, "NEW KEY")
        },
        Page {
            big: "Private key".into(),
            groups: groups("KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"),
            body: "Whoever has it can take\nthe coins sent to it.".into(),
            ..page(2, "NEW KEY")
        },
        Page {
            big: "Its address".into(),
            groups: groups("bc1qdem0d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
            body: "Native SegWit (P2WPKH)".into(),
            ..page(2, "NEW KEY")
        },
    ];
    vec![
        ("Ready", 0, ready),
        ("Locked", 2, locked),
        ("Wrong password", 2, locked_wrong),
        ("Transaction", 1, tx),
        ("Message", 1, message),
        ("Address", 1, show_address),
        ("Seed", 1, seed),
        ("Signed", 0, signed),
        ("Rejected", 2, rejected),
        ("Policy refusal", 2, refused),
        // Filled in live by `Preview` (see `seed_entry`).
        ("Seed entry", 1, vec![page(8, "ENTER SEED")]),
        (
            "Trezor PIN",
            1,
            vec![Page {
                body: "Trezor Model One: click the places\nof your PIN's digits as they are\nshown on the Trezor's screen.".into(),
                ..page(9, "TREZOR PIN")
            }],
        ),
        (
            "On device",
            1,
            vec![Page {
                big: "Unlock your BitBox02".into(),
                body: "Enter its password on the device.\nThen check that both screens\nshow the same pairing code.".into(),
                ..page(10, "BITBOX02")
            }],
        ),
        (
            "NFC card",
            3,
            vec![device::hw_page(
                "TAPSIGNER",
                &gallium_hw::Prompt::Tap,
                "",
            )],
        ),
        (
            "Card PIN",
            1,
            vec![
                device::pin_page("Keycard", Some(3), false, true),
                device::pin_page("Keycard", Some(1), true, false),
            ],
        ),
        ("Watch", 1, watch),
        ("New key", 1, new_key),
        ("Multisig", 0, multisig_review(false, false)),
        ("Stray change", 0, multisig_review(true, false)),
        ("Far change", 0, multisig_review(false, true)),
        // As `device::show_entropy` shows it, part-way.
        (
            "Randomness",
            1,
            vec![Page {
                big: "45%".into(),
                body: "Move the mouse over the pad\nand type random keys.".into(),
                ..page(11, "RANDOMNESS")
            }],
        ),
        // Asked once, on Linux.
        ("Screen reader", 1, vec![device::reader_page()]),
        // Filled in live by `Preview` (a quiz on the sample words).
        ("Check backup", 1, vec![page(8, "CHECK BACKUP")]),
        // Filled in live: an old Electrum seed's hex digits.
        ("Electrum hex", 1, vec![page(8, "ENTER ELECTRUM SEED")]),
        (
            "Electrum hex check",
            1,
            device::hex_pages(
                "acb740e454c3134901d7c8f16497cc1cacb740e454c3134901d7c8f16497cc1c",
                24,
            ),
        ),
        // Filled in live: a Shamir share's words.
        ("Shamir share", 1, vec![page(8, "ENTER SHARE 1")]),
        // As `device::share_complete` shows it.
        (
            "Share in",
            1,
            vec![Page {
                big: "1 so far".into(),
                body: "group 1: 1 of 2\ngroup 2: 0 of 3\n0 of 2 groups complete\n\n✓ for the next share."
                    .into(),
                ..page(0, "SHARE IN")
            }],
        ),
        // As `device::create_multisig` shows it.
        (
            "Multisig",
            1,
            vec![
                Page {
                    big: "2 of 3".into(),
                    body: "“Family vault”\nMultisig (P2WSH)\non Mainnet\nkeys:\n73c5da0a here\nb8688df1 here\n28645006 elsewhere".into(),
                    ..page(0, "MULTISIG")
                },
                Page {
                    big: "2 of 2".into(),
                    body: "signatures once signed here:\ncomplete.".into(),
                    ..page(0, "MULTISIG")
                },
            ],
        ),
        // As `device::sign_on_device` shows it: the PSBT for Passport.
        (
            "Passport QR",
            1,
            vec![Page {
                qr: scan::psbt_images(&gallium_hw_qr::PASSPORT, &[7u8; 600])
                    .unwrap_or_default()
                    .into_iter()
                    .next()
                    .unwrap_or_default(),
                body: "Passport: Sign with QR Code.\n✓ once it shows its own.".into(),
                ..page(12, "SCAN WITH PASSPORT")
            }],
        ),
        // As `device::scan` shows it, part-way.
        (
            "Camera",
            1,
            vec![Page {
                big: "5 of 9 parts".into(),
                body: "Hold up Passport's\nsigned QR code.\nFaceTime HD Camera".into(),
                qr: sample_picture(),
                ..page(13, "READ SIGNED")
            }],
        ),
        // As `device::on_device` shows a USB device's prompts.
        (
            "BitBox02 pairing",
            2,
            vec![device::hw_page(
                "BitBox02",
                &gallium_hw::Prompt::Pairing("IHDQS TEJ5X\n2L4ZF CEQRY".into()),
                "",
            )],
        ),
        (
            "Bluetooth",
            2,
            vec![
                device::choice_page(&gallium_hw_trezor::air::ways()),
                device::hw_page("Trezor", &gallium_hw::Prompt::Searching { problem: None, cable: true }, ""),
                device::choice_page(&gallium_hw_trezor::air::which(
                    &[(0, "Trezor Safe 7 (4X2)", true), (1, "Trezor Safe 7 (0K9)", false)].map(
                        |(device, name, pairing)| gallium_hw::radio::Nearby {
                            device,
                            name: name.into(),
                            pairing,
                            full: false,
                        },
                    ),
                )),
                device::hw_page(
                    "Trezor",
                    &gallium_hw::Prompt::Linking("Trezor Safe 7 (4X2)".into()),
                    "",
                ),
                device::same_code_page("Trezor Safe 7 (4X2)", "012 345"),
                device::working_page(
                    "Trezor",
                    &[
                        "Starting Bluetooth",
                        "Looking for it nearby",
                        "Connecting",
                        "Resuming the encrypted channel",
                        "Reading its accounts",
                    ],
                ),
                device::hw_page(
                    "Trezor",
                    &gallium_hw::Prompt::Searching { cable: true, problem: Some(
                        "Gallium may not use Bluetooth: allow it in this computer's privacy settings".into(),
                    ) },
                    "",
                ),
            ],
        ),
        (
            "Coldcard connect",
            2,
            vec![device::hw_page("Coldcard", &gallium_hw::Prompt::Connect, "")],
        ),
        (
            "BitBox02 confirm",
            2,
            vec![device::hw_page(
                "BitBox02",
                &gallium_hw::Prompt::Confirm,
                "Check the amounts and\naddresses on its screen,\nthen confirm there.",
            )],
        ),
        (
            "Signing test",
            1,
            vec![device::test_page("Tangem", "73c5da0a")],
        ),
        (
            "Old firmware",
            0,
            vec![device::read_page(
                15,
                "Trezor",
                "73c5da0a",
                &device::old_note(&gallium_hw::OldFirmware {
                    version: "1.12.1".into(),
                    app: "Trezor Suite",
                }),
            )],
        ),
        // As `device::ask_key` shows it.
        (
            "Private key",
            1,
            vec![Page {
                body: "The next key, or nothing\nand ✓ when all are in.".into(),
                ..page(5, "PRIVATE KEY 2")
            }],
        ),
        // The longest names and menu steps of a QR device.
        ("Keycard Shell", 1, by_qr(&gallium_hw_qr::KEYCARD_SHELL)),
        ("Coldcard Q", 1, by_qr(&gallium_hw_qr::COLDCARD_Q)),
        // As `device::address_to_device` shows it for a QR device.
        ("Verify on Passport", 1, verify_passport),
        // A new key file, then a wallet's key file unlocked to sign, then
        // one that is not plugged in (as `device` shows them).
        (
            "Key file",
            1,
            vec![
                device::key_file_page(1),
                Page {
                    body: "New password for\nkey file Savings\nseed [73c5da0a]".into(),
                    ..page(5, "NEW PASSWORD")
                },
                Page {
                    body: "Unlock to sign with\nkey file Savings\nseed [73c5da0a] on drive KEYS"
                        .into(),
                    ..page(5, "KEY FILE")
                },
                Page {
                    big: "Not found".into(),
                    body: "The key file [73c5da0a]\nis in neither the signer's\nkeys folder nor “Gallium\nKeys” on a drive.\nConnect its drive, then ✓.".into(),
                    tone: 2,
                    ..page(0, "KEY FILE")
                },
            ],
        ),
    ]
}

pub struct Preview {
    pub ui: SignerWindow,
    /// Screen and skin pickers (not in headless screenshots).
    controls: Option<PreviewControls>,
    skins: Vec<skins::SkinFile>,
    scenarios: Vec<(&'static str, i32, Vec<Page>)>,
    scenario: std::cell::Cell<usize>,
    /// The "Seed entry" screen's state.
    entry: std::cell::RefCell<Option<seed_entry::SeedEntry>>,
    shuffled: std::cell::Cell<bool>,
}

impl Preview {
    pub fn new(with_controls: bool) -> Result<Rc<Preview>, slint::PlatformError> {
        let ui = SignerWindow::new()?;
        #[cfg(windows)]
        shape::install(&ui);
        let controls = if with_controls {
            Some(PreviewControls::new()?)
        } else {
            None
        };
        let p = Rc::new(Preview {
            ui,
            controls,
            skins: skins::builtin(),
            scenarios: scenarios(),
            scenario: std::cell::Cell::new(0),
            entry: std::cell::RefCell::new(None),
            shuffled: std::cell::Cell::new(false),
        });
        p.ui.set_layout(seed_entry::layout_model(false));
        if let Some(c) = &p.controls {
            c.set_skins(ModelRc::new(VecModel::from(
                p.skins
                    .iter()
                    .map(|s| SharedString::from(s.name.as_str()))
                    .collect::<Vec<_>>(),
            )));
            c.set_scenarios(ModelRc::new(VecModel::from(
                p.scenarios
                    .iter()
                    .map(|s| SharedString::from(s.0))
                    .collect::<Vec<_>>(),
            )));
            let w = Rc::downgrade(&p);
            c.on_pick_skin(move |i| {
                if let Some(p) = w.upgrade() {
                    p.set_skin(i as usize);
                }
            });
            let w = Rc::downgrade(&p);
            c.on_pick_scenario(move |i| {
                if let Some(p) = w.upgrade() {
                    p.set_scenario(i as usize);
                }
            });
        }
        p.ui.set_skins(ModelRc::new(VecModel::from(
            p.skins
                .iter()
                .map(|s| SharedString::from(s.name.as_str()))
                .collect::<Vec<_>>(),
        )));
        let w = Rc::downgrade(&p);
        p.ui.on_pick_skin(move |i| {
            if let Some(p) = w.upgrade() {
                p.set_skin(i as usize);
            }
        });
        p.ui.set_phrase("amber falcon".into());
        p.ui.set_wallet("Demo wallet 1".into());
        p.set_skin(0);
        p.set_scenario(3);
        // Keys from the device keyboard (no OS keystrokes).
        let w = Rc::downgrade(&p);
        p.ui.on_key(move |k| {
            let Some(p) = w.upgrade() else { return };
            if p.entry.borrow().is_some() {
                p.entry_key(&k);
                return;
            }
            let mut pw = p.ui.get_password().to_string();
            match k.as_str() {
                "⌫" => {
                    pw.pop();
                }
                "⏎" => {
                    p.ui.invoke_submit_password(pw.as_str().into());
                    return;
                }
                c => pw.push_str(c),
            }
            p.ui.set_password(pw.into());
        });
        let w = Rc::downgrade(&p);
        p.ui.on_word_edited(move |t| {
            if let Some(p) = w.upgrade() {
                p.show_entry(&t, "");
            }
        });
        let w = Rc::downgrade(&p);
        p.ui.on_word_entered(move |t| {
            if let Some(p) = w.upgrade() {
                p.enter_word(&t);
            }
        });
        let w = Rc::downgrade(&p);
        p.ui.on_start_drag(move || {
            if let Some(p) = w.upgrade() {
                drag(&p.ui);
            }
        });
        p.ui.on_power(|| {
            let _ = slint::quit_event_loop();
        });
        // In the preview, buttons move between the sample screens.
        let w = Rc::downgrade(&p);
        p.ui.on_confirmed(move || {
            if let Some(p) = w.upgrade() {
                let next = match p.scenario.get() {
                    3..=5 => 6, // signed
                    1 | 2 => 0, // unlocked → ready
                    _ => 0,
                };
                p.set_scenario(next);
            }
        });
        let w = Rc::downgrade(&p);
        p.ui.on_rejected(move || {
            if let Some(p) = w.upgrade() {
                p.set_scenario(7);
            }
        });
        let w = Rc::downgrade(&p);
        p.ui.on_submit_password(move |pw| {
            if let Some(p) = w.upgrade() {
                p.ui.set_password("".into());
                p.set_scenario(if pw.is_empty() { 2 } else { 0 });
            }
        });
        Ok(p)
    }

    pub fn set_skin(&self, i: usize) {
        if let Some(s) = self.skins.get(i) {
            self.ui.set_skin(s.to_skin());
            self.ui.set_skin_index(i as i32);
            if let Some(c) = &self.controls {
                c.set_skin_index(i as i32);
            }
        }
    }

    pub fn set_scenario(&self, i: usize) {
        if let Some((name, led, pages)) = self.scenarios.get(i) {
            self.ui.set_idle(*name == "Ready");
            *self.entry.borrow_mut() = match *name {
                "Seed entry" => Some(seed_entry::SeedEntry::new(12)),
                "Electrum hex" => Some(seed_entry::SeedEntry::hex(32)),
                "Shamir share" => Some(seed_entry::SeedEntry::share(20, 1)),
                "Check backup" => seed_entry::SeedEntry::quiz(
                    &[
                        "abandon", "ability", "able", "about", "above", "absent", "absorb",
                        "abstract", "absurd", "abuse", "access", "accident",
                    ],
                    3,
                ),
                _ => None,
            };
            self.ui.set_entropy_mouse(0.7);
            self.ui.set_entropy_keys(0.2);
            self.ui.set_page(0);
            self.ui.set_pages(spoken::pages(pages.clone()));
            self.ui.set_led(*led);
            // Every request names its wallet; the idle screen does not.
            self.ui
                .set_wallet(if i == 0 { "" } else { "Demo wallet 1" }.into());
            self.scenario.set(i);
            if let Some(c) = &self.controls {
                c.set_scenario(i as i32);
            }
            self.ui.set_word("".into());
            self.shuffled.set(false);
            self.set_entry_layout();
            if self.entry.borrow().is_some() {
                self.show_entry("", "");
            }
        }
    }

    /// The signer's keyboard for what is being entered.
    fn set_entry_layout(&self) {
        let shuffled = self.shuffled.get();
        self.ui.set_layout(match &*self.entry.borrow() {
            Some(e) => e.layout(shuffled),
            None => seed_entry::layout_model(shuffled),
        });
    }

    /// Whether the seed entry screen asks for a decoy now.
    pub fn entry_wants_decoy(&self) -> bool {
        matches!(
            self.entry
                .borrow()
                .as_ref()
                .and_then(|e| e.current().cloned()),
            Some(seed_entry::Prompt::Decoy(_) | seed_entry::Prompt::DecoyDigits(_))
        )
    }

    pub fn scenario_index(&self, name: &str) -> Option<usize> {
        self.scenarios.iter().position(|s| s.0 == name)
    }

    /// The seed entry screen for the current prompt, with completions of
    /// `typed` and an error if any.
    pub fn show_entry(&self, typed: &str, error: &str) {
        let entry = self.entry.borrow();
        let Some(e) = entry.as_ref() else { return };
        let page = e.page(typed, error).unwrap_or_else(|| {
            let hex = e.hex_digits().is_some();
            let ok = e.is_quiz() || hex || e.mnemonic().is_some();
            Page {
                big: if ok { "✓" } else { "✕" }.into(),
                body: if ok {
                    if e.is_quiz() {
                        "Backup checked.\n(Preview: nothing is saved.)".to_string()
                    } else if hex {
                        "All digits in.\n(Preview: nothing is saved.)".to_string()
                    } else {
                        format!(
                            "{} words, checksum correct.\n(Preview: nothing is saved.)",
                            e.count()
                        )
                    }
                } else {
                    "The checksum does not match:\na word is wrong or misplaced.".to_string()
                }
                .into(),
                tone: if ok { 1 } else { 2 },
                ..page(6, "SEED")
            }
        });
        self.ui.set_page(0);
        self.ui.set_pages(spoken::pages(vec![page]));
    }

    pub fn enter_word(&self, typed: &str) {
        let r = match self.entry.borrow_mut().as_mut() {
            Some(e) => e.enter(typed),
            None => return,
        };
        match r {
            Ok(()) => {
                self.ui.set_word("".into());
                self.show_entry("", "");
            }
            Err(why) => self.show_entry(typed, why),
        }
    }

    /// A key of the signer's own keyboard on the seed entry screen.
    pub fn entry_key(&self, k: &str) {
        let mut w = self.ui.get_word().to_string();
        match k {
            "⇄" => {
                self.shuffled.set(!self.shuffled.get());
                self.set_entry_layout();
                return;
            }
            "⌫" => {
                w.pop();
            }
            "⏎" => {
                self.enter_word(&w);
                return;
            }
            c => w.push_str(c),
        }
        self.ui.set_word(w.as_str().into());
        self.show_entry(&w, "");
    }

    pub fn skin_count(&self) -> usize {
        self.skins.len()
    }

    pub fn scenario_count(&self) -> usize {
        self.scenarios.len()
    }
}

/// Before anything else in a real session: the OS sandbox (no network, no
/// other programs, on Linux no writing but to its folders and drives), no debugging, no core dumps; and the configuration
/// folder from the OS account, not from the environment the app set.
fn lock_down() {
    if let Some(base) = gallium_harden::config_base() {
        gallium_store::set_config_base(base);
    }
    if let Some(dir) = gallium_store::config_dir() {
        let wallets = gallium_store::wallets_dir();
        let keys = wallets::keys_dir(&wallets);
        gallium_harden::allow_writes(vec![wallets, keys, dir.join("signer")]);
    }
    gallium_harden::screen_readers(!hw::is_off(hw::SCREEN_READER));
    gallium_harden::lock_down(gallium_harden::Role::Signer);
}

fn main() {
    let mut args = std::env::args().skip(1);
    let what = args.next();
    // All but these two print something and end.
    if !matches!(what.as_deref(), Some("--pipe" | "--preview")) {
        gallium_harden::use_console();
    }
    match what.as_deref() {
        Some("--pipe") => {
            // Demo mode with the Ledger emulator: its port is the one
            // network exception (and real Ledger wallets are off). Demo
            // builds only.
            // `--app PID` (macOS): the app, which gets the keyboard back.
            while let (Some(a), Some(v)) = (args.next(), args.next()) {
                match a.as_str() {
                    "--app" => focus::set_app(v.parse().ok()),
                    #[cfg(feature = "demo")]
                    "--ledger-emulator" => {
                        if let Ok(port) = v.parse::<u16>() {
                            gallium_harden::allow_loopback_port(port);
                            hw::use_ledger_emulator(port);
                        }
                    }
                    _ => {}
                }
            }
            lock_down();
            pipe::run()
        }
        Some("--self-check") => {
            // `--self-check --ledger-emulator PORT` (demo builds): also
            // shows that only that port is reachable.
            #[cfg(feature = "demo")]
            let port = (args.next().as_deref() == Some("--ledger-emulator"))
                .then(|| args.next().and_then(|p| p.parse::<u16>().ok()))
                .flatten();
            #[cfg(feature = "demo")]
            if let Some(p) = port {
                gallium_harden::allow_loopback_port(p);
            }
            lock_down();
            let checks = gallium_harden::self_check(gallium_harden::Role::Signer);
            print!("{}", gallium_harden::report_text(&checks));
            #[cfg(feature = "demo")]
            if let Some(p) = port {
                let try_port = |p: u16| match std::net::TcpStream::connect(("127.0.0.1", p)) {
                    Ok(_) => "connected".to_string(),
                    Err(e) => format!("refused ({e})"),
                };
                println!("ledger emulator 127.0.0.1:{p}: {}", try_port(p));
                println!(
                    "other port 127.0.0.1:{}: {}",
                    p.wrapping_add(1),
                    try_port(p.wrapping_add(1))
                );
            }
            println!(
                "config: {}",
                gallium_store::config_dir()
                    .map(|d| d.display().to_string())
                    .unwrap_or_else(|| "none".into())
            );
            let off = checks
                .iter()
                .any(|c| c.state == gallium_harden::State::Off && !cfg!(windows));
            std::process::exit(i32::from(off));
        }
        Some("--camera-test" | "--cameras") if hw::is_off("camera") => {
            println!("the camera is turned off in the signer's Settings (Devices)");
        }
        Some("--camera-test") => {
            // Opens the chosen camera (or the one named) for a few seconds
            // and reports what arrives.
            let id = args.next().or_else(scan::chosen);
            if cfg!(windows) {
                println!("camera: {id:?}");
            } else {
                println!("access: {:?}, camera: {id:?}", gallium_camera::access());
            }
            match gallium_camera::Camera::open(id.as_deref()) {
                Ok(cam) => {
                    println!("opened {}", cam.name());
                    let start = std::time::Instant::now();
                    let mut n = 0;
                    let mut reading = std::time::Duration::ZERO;
                    let mut codes = std::collections::BTreeSet::new();
                    while start.elapsed() < std::time::Duration::from_secs(12) {
                        if let Some(f) = cam.take() {
                            n += 1;
                            let t = std::time::Instant::now();
                            codes.extend(gallium_camera::reader::read(&f));
                            reading += t.elapsed();
                            if n == 1 || n % 30 == 0 {
                                let avg = f.luma.iter().map(|&v| v as u64).sum::<u64>()
                                    / f.luma.len().max(1) as u64;
                                println!(
                                    "{:>5.1}s frame {} {}x{} brightness {avg}/255",
                                    start.elapsed().as_secs_f32(),
                                    f.seq,
                                    f.width,
                                    f.height
                                );
                            }
                        }
                        gallium_camera::pump(0.02);
                    }
                    println!(
                        "{n} frames taken, {} different QR codes read ({} ms per frame)",
                        codes.len(),
                        reading.as_millis() / n.max(1)
                    );
                }
                Err(e) => println!("open failed: {e}"),
            }
        }
        Some("--cameras") => {
            if cfg!(windows) {
                println!("access: known once a camera is opened (--camera-test)");
            } else {
                println!("access: {:?}", gallium_camera::access());
            }
            for d in gallium_camera::devices() {
                println!("{}  ({})", d.name, d.id);
            }
        }
        Some("--devices") => {
            // USB hardware wallets this build has drivers for.
            for (id, name) in gallium_core::types::DEVICES {
                if let Some(d) = hw::driver(id) {
                    let state = if d.present() {
                        "plugged in"
                    } else {
                        "not found"
                    };
                    println!("{name}: {state}");
                }
            }
        }
        Some("--nfc") => match gallium_nfc::readers() {
            Err(e) => println!("NFC: {e}"),
            Ok(r) if r.is_empty() => println!("no NFC reader plugged in"),
            Ok(r) => {
                for reader in r {
                    match &reader.card {
                        Some(atr) => println!(
                            "{}: a card, ATR {}",
                            reader.name,
                            atr.iter().map(|b| format!("{b:02x}")).collect::<String>()
                        ),
                        None => println!("{}: no card", reader.name),
                    }
                }
                let _ = gallium_nfc::each_card(&mut |mut c| {
                    let reader = c.reader().to_string();
                    if let Some(what) = gallium_hw_tangem::card::identify(&mut c) {
                        println!("{reader}: {what}");
                        return;
                    }
                    #[cfg(feature = "keycard")]
                    if let Some(what) = gallium_hw_keycard::identify(&mut c) {
                        println!("{reader}: {what}");
                        return;
                    }
                    #[cfg(feature = "cktap")]
                    if let Some(what) = gallium_hw_cktap::identify(c) {
                        println!("{reader}: {what}");
                        return;
                    }
                    println!("{reader}: not a card Gallium knows");
                });
            }
        },
        Some("--tangem") => {
            let mut cards = 0;
            let r = gallium_nfc::each_card(&mut |mut c| {
                cards += 1;
                let reader = c.reader().to_string();
                match gallium_hw_tangem::card::inspect(&mut c, &mut ask_card_code) {
                    Some(lines) => {
                        for l in lines {
                            println!("{reader}: {l}");
                        }
                    }
                    None => println!("{reader}: not a Tangem card"),
                }
            });
            match r {
                Err(e) => println!("NFC: {e}"),
                Ok(()) if cards == 0 => println!(
                    "no card could be read: lay it on the reader, then run this again (--nfc lists the readers)"
                ),
                Ok(()) => {}
            }
        }
        Some("--preview") => {
            let p = Preview::new(true).expect("window");
            p.ui.show().expect("show");
            if let Some(c) = &p.controls {
                c.show().expect("show");
            }
            slint::run_event_loop().expect("event loop");
        }
        #[cfg(feature = "screenshot")]
        Some("--screenshot") => shot::run(&args.next().unwrap_or_else(|| "shots".into())),
        _ => {
            gallium_harden::say("Gallium Signer", USAGE);
        }
    }
}
