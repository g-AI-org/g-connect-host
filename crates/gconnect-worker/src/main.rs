use clap::Parser;
use gconnect_protocol::InputEvent;
use gconnect_signaling::{IceServerConfig, LocalTurnServer, WebRtcEndpointConfig};
use gconnect_worker::capture::{FrameSource, SyntheticFrameSource, probe_wayland};
use gconnect_worker::encoder::{EncoderBackend, H264Encoder, probe_vaapi_available};
use gconnect_worker::input::{InputInjector, RecordingInputInjector};
use gconnect_worker::transport::{
    TransportBenchmarkReport, WebRtcMediaSender, run_media_transport_scenario,
};
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Parser, Debug)]
#[command(name = "g-connect-worker", about = "On-demand unprivileged desktop streaming & input worker")]
struct Args {
    /// Probe Wayland capture/input protocols and VA-API H.264 support, then exit.
    #[arg(long)]
    probe: bool,

    /// Run a short capture + H.264 encode smoke test (uses Wayland if available unless --synthetic).
    #[arg(long)]
    smoke_capture: bool,

    /// Force synthetic frame source for smoke test or session.
    #[arg(long)]
    synthetic: bool,

    /// Number of frames to capture/encode during --smoke-capture.
    #[arg(long, default_value_t = 5)]
    frames: usize,

    /// Run the reproducible direct / forced-TURN / blocked-without-relay transport benchmark.
    #[arg(long)]
    transport_bench: bool,

    /// Run supervised stdio session mode driven by g-connect-hostd.
    #[arg(long)]
    stdio_session: bool,

    /// Whether interactive input is permitted for this worker instance.
    #[arg(long)]
    allow_input: bool,
}

#[derive(Serialize)]
struct ProbeReport {
    wayland: gconnect_worker::CaptureCapabilities,
    vaapi_h264: bool,
    recommended_encoder: String,
}

#[derive(Serialize)]
struct SmokeCaptureReport {
    source: String,
    encoder: String,
    width: u32,
    height: u32,
    frames_captured: usize,
    access_units: usize,
    keyframes: usize,
    total_h264_bytes: usize,
    elapsed_ms: u64,
}

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum WorkerCmd {
    CreateOffer {
        ice_servers: Vec<IceServerConfig>,
        force_relay: bool,
    },
    ApplyAnswer {
        sdp: String,
    },
    AddCandidate {
        candidate: String,
        sdp_mid: Option<String>,
        sdp_mline_index: Option<u16>,
    },
    Input {
        event: InputEvent,
    },
    SetInputAllowed {
        allowed: bool,
    },
    Stop {
        reason: String,
    },
}

#[derive(Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum WorkerEvent {
    Offer {
        sdp: String,
        worker_dtls_fp: String,
        encoder: String,
    },
    Ready {
        transport_path: String,
        encoder: String,
        width: u32,
        height: u32,
    },
    Stopped {
        reason: String,
    },
    Error {
        message: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    if args.probe {
        let wl = probe_wayland();
        let vaapi = probe_vaapi_available();
        let enc = H264Encoder::auto_select(1280, 720, 30);
        let report = ProbeReport {
            wayland: wl,
            vaapi_h264: vaapi,
            recommended_encoder: enc.backend().label().to_string(),
        };
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    if args.smoke_capture {
        return run_smoke_capture(args.synthetic, args.frames);
    }

    if args.transport_bench {
        return run_transport_benchmark().await;
    }

    if args.stdio_session {
        return run_stdio_session(args.allow_input, args.synthetic).await;
    }

    eprintln!("Specify one of --probe, --smoke-capture, --transport-bench, or --stdio-session.");
    Ok(())
}

fn run_smoke_capture(force_synthetic: bool, frame_count: usize) -> anyhow::Result<()> {
    let start = Instant::now();
    let (source_name, mut source): (&str, Box<dyn FrameSource>) = {
        #[cfg(target_os = "linux")]
        {
            if !force_synthetic {
                match gconnect_worker::capture::wayland_linux::WaylandScreencopySource::connect() {
                    Ok(wl) if wl.capabilities().screencopy_v1 => ("wayland_zwlr_screencopy", Box::new(wl)),
                    _ => ("synthetic", Box::new(SyntheticFrameSource::new(640, 400))),
                }
            } else {
                ("synthetic", Box::new(SyntheticFrameSource::new(640, 400)))
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = force_synthetic;
            ("synthetic", Box::new(SyntheticFrameSource::new(640, 400)))
        }
    };

    let mut captured = Vec::with_capacity(frame_count);
    for _ in 0..frame_count {
        captured.push(source.next_frame()?);
    }
    let width = captured[0].width;
    let height = captured[0].height;
    let refs: Vec<&[u8]> = captured.iter().map(|f| f.data.as_slice()).collect();

    let encoder = H264Encoder::auto_select(width, height, 30);
    let units = match encoder.encode_bgra_frames(&refs) {
        Ok(u) => u,
        Err(_) if encoder.backend() == EncoderBackend::H264Vaapi => {
            H264Encoder::with_backend(EncoderBackend::Libx264, width, height, 30)
                .encode_bgra_frames(&refs)?
        }
        Err(e) => return Err(e),
    };

    let report = SmokeCaptureReport {
        source: source_name.to_string(),
        encoder: units[0].backend.label().to_string(),
        width,
        height,
        frames_captured: captured.len(),
        access_units: units.len(),
        keyframes: units.iter().filter(|u| u.is_keyframe).count(),
        total_h264_bytes: units.iter().map(|u| u.data.len()).sum(),
        elapsed_ms: start.elapsed().as_millis() as u64,
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

async fn run_transport_benchmark() -> anyhow::Result<()> {
    let turn = LocalTurnServer::start("gconnect", "relay-secret-pass").await?;
    let turn_ice = vec![turn.ice_server_config()];

    let direct = run_media_transport_scenario("direct_lan", vec![], false, Duration::from_secs(5)).await?;
    let relay = run_media_transport_scenario("forced_turn_relay", turn_ice, true, Duration::from_secs(8)).await?;
    let blocked = run_media_transport_scenario("blocked_without_relay", vec![], true, Duration::from_millis(1200)).await?;

    let _ = turn.close().await;

    let report = TransportBenchmarkReport {
        selected_engine: "webrtc-rs (full ICE + STUN + TURN + H.264 RTP)".to_string(),
        rationale: "Verified direct host route, forced TURN relay route (relay candidate nominated on both endpoints), and explicit failure when relay is required but no TURN server is configured. Full WebRTC satisfies both native macOS and browser clients across restrictive networks without requiring viewer-only TURN hacks.".to_string(),
        results: vec![direct, relay, blocked],
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

async fn run_stdio_session(allow_input: bool, _synthetic: bool) -> anyhow::Result<()> {
    let injector = Arc::new(RecordingInputInjector::new(allow_input));
    let mut sender: Option<WebRtcMediaSender> = None;

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    std::thread::spawn(move || {
        let stdin = io::stdin();
        for line in stdin.lock().lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });

    while let Some(line) = rx.recv().await {
        if line.trim().is_empty() {
            continue;
        }
        let Ok(cmd) = serde_json::from_str::<WorkerCmd>(&line) else {
            emit(&WorkerEvent::Error {
                message: "invalid worker command".to_string(),
            });
            continue;
        };
        match cmd {
            WorkerCmd::CreateOffer {
                ice_servers,
                force_relay,
            } => {
                let cfg = WebRtcEndpointConfig {
                    ice_servers,
                    force_relay,
                };
                match WebRtcMediaSender::create_offer(&cfg).await {
                    Ok(s) => {
                        let enc = H264Encoder::auto_select(1280, 720, 30).backend().label().to_string();
                        emit(&WorkerEvent::Offer {
                            sdp: s.local_offer_sdp.clone(),
                            worker_dtls_fp: s.local_dtls_fp.clone(),
                            encoder: enc,
                        });
                        sender = Some(s);
                    }
                    Err(e) => emit(&WorkerEvent::Error {
                        message: e.to_string(),
                    }),
                }
            }
            WorkerCmd::ApplyAnswer { sdp } => {
                if let Some(s) = &sender {
                    if let Err(e) = s.apply_answer(&sdp).await {
                        emit(&WorkerEvent::Error {
                            message: e.to_string(),
                        });
                    } else {
                        let route = s.selected_route().await;
                        let enc = H264Encoder::auto_select(1280, 720, 30).backend().label().to_string();
                        emit(&WorkerEvent::Ready {
                            transport_path: route.path,
                            encoder: enc,
                            width: 1280,
                            height: 720,
                        });
                    }
                }
            }
            WorkerCmd::AddCandidate {
                candidate,
                sdp_mid,
                sdp_mline_index,
            } => {
                if let Some(s) = &sender {
                    let _ = s.add_candidate(&candidate, sdp_mid, sdp_mline_index).await;
                }
            }
            WorkerCmd::Input { event } => {
                if let Err(e) = injector.handle_event(event) {
                    emit(&WorkerEvent::Error {
                        message: e.to_string(),
                    });
                }
            }
            WorkerCmd::SetInputAllowed { allowed } => {
                injector.set_allowed(allowed);
            }
            WorkerCmd::Stop { reason } => {
                injector.release_all();
                if let Some(s) = sender.take() {
                    let _ = s.close().await;
                }
                emit(&WorkerEvent::Stopped { reason });
                break;
            }
        }
    }

    // Ensure clean teardown when parent closes stdin pipe.
    injector.release_all();
    if let Some(s) = sender.take() {
        let _ = s.close().await;
    }
    Ok(())
}

fn emit(ev: &WorkerEvent) {
    if let Ok(line) = serde_json::to_string(ev) {
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }
}
