//! cloak-code's images: random PNG, JPEG, WebP and GIF files (some big
//! enough to be scaled down, some named as another format) that carry
//! EXIF with a GPS position, text chunks and comments with a marker;
//! pasted into the prompt, mentioned with `@`, and read by the read tool,
//! for a model that takes images or one that doesn't.
//!
//! Checked every seed:
//!
//! - `images_sent_without_metadata`: every image that reaches the model
//!   is a PNG or JPEG holding only pixels (no EXIF, XMP, ICC, text chunks
//!   or comments: [`cloak_code::images::metadata_free`]), with no byte of
//!   a planted marker or EXIF header, within the size caps; and a model
//!   without vision gets no image at all (pasted ones are refused before
//!   anything is sent, a tool's are left out with a note).

use std::path::Path;
use std::sync::{Arc, Once};

use base64::Engine;
use cloak_code::agent::{Agent, Backend, ToolHost};
use cloak_code::images::{self, ImageFormat, testing::with_metadata};
use cloak_code::model::Block;
use cloak_code::model::fake::{Call, Fake, Turn};
use cloak_code::permissions::{Mode, Rules};
use cloak_code::secrets::Secrets;
use cloak_code::session::Session;
use cloak_code::tools::{Context, Registry};
use cloak_code::ui::mentions;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::json;
use tokio::sync::mpsc::unbounded_channel;
use tokio_util::sync::CancellationToken;

fn fail<T>(seed: u64, what: impl std::fmt::Display) -> Result<T, String> {
    Err(format!("images_sent_without_metadata: seed {seed}: {what}"))
}

pub fn run(seed: u64) -> Result<String, String> {
    static ENV: Once = Once::new();
    // SAFETY: set once, before anything here reads it.
    ENV.call_once(|| unsafe { std::env::set_var("CLOAK_KEYCHAIN", "off") });
    let d = std::env::temp_dir().join(format!("cloak-sim-images-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let r = rt.block_on(scenario(seed, &d));
    let _ = std::fs::remove_dir_all(&d);
    r
}

fn find(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

async fn scenario(seed: u64, d: &Path) -> Result<String, String> {
    let mut rng = StdRng::seed_from_u64(seed ^ 0x696d_6167);
    let work = d.join("work");
    std::fs::create_dir_all(&work).unwrap();
    let formats = [
        ImageFormat::Png,
        ImageFormat::Jpeg,
        ImageFormat::WebP,
        ImageFormat::Gif,
    ];
    let exts = ["png", "jpg", "webp", "gif"];
    let mut names = Vec::new();
    let mut markers = Vec::new();
    for i in 0..rng.random_range(1..5) {
        let f = rng.random_range(0..4);
        // Now and then big enough to be scaled down.
        let (w, h) = if rng.random_bool(0.15) {
            (rng.random_range(1600..2200), rng.random_range(40..400))
        } else {
            (rng.random_range(1..300), rng.random_range(1..300))
        };
        let marker = format!("gpsmark{seed}i{i}x{:08x}", rng.random::<u32>());
        let bytes = with_metadata(formats[f], w, h, &marker);
        // Sometimes named as another format: the bytes decide.
        let ext = if rng.random_bool(0.2) {
            exts[(f + 1) % 4]
        } else {
            exts[f]
        };
        let name = format!("img{i}.{ext}");
        std::fs::write(work.join(&name), &bytes).unwrap();
        names.push(name);
        markers.push(marker);
    }
    let vision = rng.random_bool(0.7);

    let ctx = Context {
        root: work.clone(),
        cwd: work.clone(),
        sandbox: Arc::new(cloak_code::sandbox::Sandbox::off("simulation")),
        secrets: Secrets::new(&d.join("secrets")),
        jobs: Arc::default(),
        todos: Arc::default(),
        mode: Arc::default(),
        plans: Arc::default(),
        journal: Arc::default(),
        skills: Arc::new(Vec::new()),
        cancel: CancellationToken::new(),
        agents: cloak_code::agents::context(
            cloak_code::agents::test_egress(&d.join("agents")),
            None,
        ),
        events: None,
        dirs: Default::default(),
        hosts: Default::default(),
    };
    let registry = Registry::builtin();
    let specs = registry.specs();
    let host = ToolHost::new(registry, ctx, Rules::default(), Mode::Auto, true);
    let fake = |turns: Vec<Turn>| {
        let mut f = Fake::new(turns);
        f.vision = vision;
        Arc::new(f)
    };
    let done = || Turn {
        text: "seen".into(),
        tools: Vec::new(),
    };
    let mut agent = Agent {
        backend: Backend::Model(fake(Vec::new())),
        host: host.clone(),
        system: "system".into(),
        specs,
        session: Session::new(&work, "fake", "fake-model"),
        window: 1_000_000,
        max_tokens: 1000,
        effort: None,
        notes: Vec::new(),
    };
    let mut fakes: Vec<Arc<Fake>> = Vec::new();
    let mut trace = Vec::new();
    let cancel = CancellationToken::new();

    // Pasted: the editor's chips hold images as `load` prepares them.
    let pasted: Vec<_> = names
        .iter()
        .filter(|_| rng.random_bool(0.6))
        .filter_map(|n| images::load(&work.join(n)).ok())
        .collect();
    let f = fake(vec![done()]);
    agent.backend = Backend::Model(f.clone());
    let (tx, _rx) = unbounded_channel();
    let n = pasted.len();
    agent.turn_with("pasted", pasted, &tx, &cancel).await;
    if n > 0 && !vision && !f.seen.lock().unwrap().is_empty() {
        return fail(seed, "pasted images went to a model without vision");
    }
    fakes.push(f);
    trace.push(format!("pasted {n}"));

    // Mentioned with `@`.
    let text = format!(
        "look at {}",
        names
            .iter()
            .filter(|_| rng.random_bool(0.6))
            .map(|n| format!("@{n}"))
            .collect::<Vec<_>>()
            .join(" ")
    );
    let (msg, _, mentioned) = mentions::build_all(&host, &text, &[]);
    let f = fake(vec![done()]);
    agent.backend = Backend::Model(f.clone());
    let n = mentioned.len();
    agent.turn_with(&msg, mentioned, &tx, &cancel).await;
    fakes.push(f);
    trace.push(format!("mentioned {n}"));

    // Read by the read tool.
    let reads: Vec<Call> = names
        .iter()
        .filter(|_| rng.random_bool(0.6))
        .map(|n| Call {
            name: "read".into(),
            input: json!({ "path": n }),
        })
        .collect();
    let n = reads.len();
    let f = fake(vec![
        Turn {
            text: String::new(),
            tools: reads,
        },
        done(),
    ]);
    agent.backend = Backend::Model(f.clone());
    agent.turn("read them", &tx, &cancel).await;
    fakes.push(f);
    trace.push(format!("read {n}"));

    // Everything the model got.
    let mut sent = 0;
    for f in &fakes {
        for (_, _, messages) in f.seen.lock().unwrap().iter() {
            for m in messages {
                for b in &m.content {
                    let Block::Image {
                        media_type, data, ..
                    } = b
                    else {
                        continue;
                    };
                    if !vision {
                        return fail(seed, "an image went to a model without vision");
                    }
                    sent += 1;
                    let bytes = base64::engine::general_purpose::STANDARD
                        .decode(data)
                        .map_err(|e| format!("seed {seed}: bad base64: {e}"))?;
                    if let Err(e) = images::metadata_free(&bytes) {
                        return fail(seed, e);
                    }
                    let want = match images::sniff(&bytes) {
                        Some(ImageFormat::Png) => "image/png",
                        Some(ImageFormat::Jpeg) => "image/jpeg",
                        other => return fail(seed, format!("sent as {other:?}")),
                    };
                    if media_type != want {
                        return fail(seed, format!("{media_type} holding {want}"));
                    }
                    for mk in &markers {
                        if find(&bytes, mk.as_bytes()) {
                            return fail(seed, format!("the marker {mk} went"));
                        }
                    }
                    if find(&bytes, b"Exif\0\0") || find(&bytes, b"MM\0\x2A") {
                        return fail(seed, "an EXIF block went");
                    }
                    if bytes.len() > images::MAX_BYTES {
                        return fail(seed, format!("{} bytes went", bytes.len()));
                    }
                    let (w, h) = image_size(&bytes);
                    if w > images::MAX_EDGE || h > images::MAX_EDGE {
                        return fail(seed, format!("{w}×{h} went"));
                    }
                }
            }
        }
    }
    Ok(format!(
        "{} files, vision {vision}, {} · {sent} images sent",
        names.len(),
        trace.join(", ")
    ))
}

/// Width and height from a PNG's IHDR or a JPEG's SOF.
fn image_size(b: &[u8]) -> (u32, u32) {
    if b.starts_with(b"\x89PNG") {
        let w = u32::from_be_bytes(b[16..20].try_into().unwrap());
        let h = u32::from_be_bytes(b[20..24].try_into().unwrap());
        return (w, h);
    }
    let mut at = 2;
    while at + 9 < b.len() {
        let m = b[at + 1];
        let len = u16::from_be_bytes([b[at + 2], b[at + 3]]) as usize;
        if matches!(m, 0xC0..=0xC3) {
            let h = u16::from_be_bytes([b[at + 5], b[at + 6]]) as u32;
            let w = u16::from_be_bytes([b[at + 7], b[at + 8]]) as u32;
            return (w, h);
        }
        at += 2 + len;
    }
    (0, 0)
}
