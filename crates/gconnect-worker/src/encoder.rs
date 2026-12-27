use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EncoderBackend {
    H264Vaapi,
    Libx264,
    SyntheticAnnexB,
}

impl EncoderBackend {
    pub fn label(self) -> &'static str {
        match self {
            EncoderBackend::H264Vaapi => "h264_vaapi",
            EncoderBackend::Libx264 => "libx264",
            EncoderBackend::SyntheticAnnexB => "synthetic_h264",
        }
    }
}

#[derive(Debug, Clone)]
pub struct EncodedAccessUnit {
    pub data: Vec<u8>,
    pub is_keyframe: bool,
    pub backend: EncoderBackend,
}

/// Checks if `/dev/dri/renderD128` and `ffmpeg` with `h264_vaapi` are usable on this host.
pub fn probe_vaapi_available() -> bool {
    if !Path::new("/dev/dri/renderD128").exists() {
        return false;
    }
    let Ok(out) = Command::new("ffmpeg")
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-vaapi_device",
            "/dev/dri/renderD128",
            "-f",
            "lavfi",
            "-i",
            "color=c=black:s=64x64:d=0.04",
            "-vf",
            "format=nv12,hwupload",
            "-c:v",
            "h264_vaapi",
            "-profile:v",
            "constrained_baseline",
            "-bf",
            "0",
            "-frames:v",
            "1",
            "-f",
            "h264",
            "-",
        ])
        .output()
    else {
        return false;
    };
    out.status.success() && contains_h264_start_code(&out.stdout)
}

pub fn contains_h264_start_code(data: &[u8]) -> bool {
    data.windows(4).any(|w| w == [0, 0, 0, 1]) || data.windows(3).any(|w| w == [0, 0, 1])
}

pub struct H264Encoder {
    backend: EncoderBackend,
    width: u32,
    height: u32,
    fps: u32,
}

impl H264Encoder {
    pub fn auto_select(width: u32, height: u32, fps: u32) -> Self {
        let backend = if probe_vaapi_available() {
            EncoderBackend::H264Vaapi
        } else if ffmpeg_has_libx264() {
            EncoderBackend::Libx264
        } else {
            EncoderBackend::SyntheticAnnexB
        };
        Self {
            backend,
            width,
            height,
            fps,
        }
    }

    pub fn with_backend(backend: EncoderBackend, width: u32, height: u32, fps: u32) -> Self {
        Self {
            backend,
            width,
            height,
            fps,
        }
    }

    pub fn backend(&self) -> EncoderBackend {
        self.backend
    }

    /// Encodes a batch of raw BGRA/BGR0 frames into Annex-B H.264 access units with zero disk I/O.
    pub fn encode_bgra_frames(&self, frames: &[&[u8]]) -> anyhow::Result<Vec<EncodedAccessUnit>> {
        if frames.is_empty() {
            return Ok(vec![]);
        }
        if self.backend == EncoderBackend::SyntheticAnnexB {
            return Ok(frames
                .iter()
                .enumerate()
                .map(|(i, _)| EncodedAccessUnit {
                    data: minimal_synthetic_h264_idr(),
                    is_keyframe: i == 0,
                    backend: EncoderBackend::SyntheticAnnexB,
                })
                .collect());
        }

        let size_arg = format!("{}x{}", self.width, self.height);
        let fps_arg = self.fps.to_string();
        let mut cmd = Command::new("ffmpeg");
        cmd.args(["-hide_banner", "-loglevel", "error"]);

        match self.backend {
            EncoderBackend::H264Vaapi => {
                cmd.args([
                    "-vaapi_device",
                    "/dev/dri/renderD128",
                    "-f",
                    "rawvideo",
                    "-pix_fmt",
                    "bgr0",
                    "-s",
                    &size_arg,
                    "-r",
                    &fps_arg,
                    "-i",
                    "pipe:0",
                    "-vf",
                    "format=nv12,hwupload",
                    "-c:v",
                    "h264_vaapi",
                    "-profile:v",
                    "constrained_baseline",
                    "-bf",
                    "0",
                    "-g",
                    &fps_arg,
                    "-f",
                    "h264",
                    "pipe:1",
                ]);
            }
            EncoderBackend::Libx264 => {
                cmd.args([
                    "-f",
                    "rawvideo",
                    "-pix_fmt",
                    "bgr0",
                    "-s",
                    &size_arg,
                    "-r",
                    &fps_arg,
                    "-i",
                    "pipe:0",
                    "-pix_fmt",
                    "yuv420p",
                    "-c:v",
                    "libx264",
                    "-preset",
                    "ultrafast",
                    "-tune",
                    "zerolatency",
                    "-profile:v",
                    "baseline",
                    "-bf",
                    "0",
                    "-g",
                    &fps_arg,
                    "-f",
                    "h264",
                    "pipe:1",
                ]);
            }
            EncoderBackend::SyntheticAnnexB => unreachable!(),
        }

        let mut child: Child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("spawning ffmpeg H.264 encoder")?;

        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();

        let owned_frames: Vec<Vec<u8>> = frames.iter().map(|f| f.to_vec()).collect();
        let writer = std::thread::spawn(move || {
            for f in owned_frames {
                if stdin.write_all(&f).is_err() {
                    break;
                }
            }
        });

        let mut annex_b = Vec::new();
        stdout.read_to_end(&mut annex_b)?;
        let mut err_buf = String::new();
        let _ = stderr.read_to_string(&mut err_buf);
        let _ = writer.join();
        let status = child.wait()?;

        if !status.success() || annex_b.is_empty() {
            bail!("ffmpeg {} encoding failed: {}", self.backend.label(), err_buf.trim());
        }

        let units = split_annex_b_access_units(&annex_b, self.backend);
        if units.is_empty() {
            bail!("ffmpeg produced no H.264 access units");
        }
        Ok(units)
    }
}

fn ffmpeg_has_libx264() -> bool {
    Command::new("ffmpeg")
        .args(["-hide_banner", "-encoders"])
        .output()
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).contains("libx264"))
        .unwrap_or(false)
}

/// Splits an Annex-B H.264 byte stream into frame-aligned access units (keeping SPS/PPS paired with IDR).
pub fn split_annex_b_access_units(bitstream: &[u8], backend: EncoderBackend) -> Vec<EncodedAccessUnit> {
    let mut offsets = Vec::new();
    let mut i = 0usize;
    while i + 3 < bitstream.len() {
        if bitstream[i] == 0 && bitstream[i + 1] == 0 {
            if bitstream[i + 2] == 1 {
                offsets.push((i, 3usize));
                i += 3;
                continue;
            } else if i + 3 < bitstream.len() && bitstream[i + 2] == 0 && bitstream[i + 3] == 1 {
                offsets.push((i, 4usize));
                i += 4;
                continue;
            }
        }
        i += 1;
    }

    if offsets.is_empty() {
        return vec![];
    }

    let mut out = Vec::new();
    let mut current = Vec::new();
    let mut current_has_vcl = false;
    let mut current_is_key = false;

    for idx in 0..offsets.len() {
        let (start, prefix_len) = offsets[idx];
        let end = if idx + 1 < offsets.len() {
            offsets[idx + 1].0
        } else {
            bitstream.len()
        };
        let nalu = &bitstream[start..end];
        let nal_type = if start + prefix_len < end {
            bitstream[start + prefix_len] & 0x1F
        } else {
            0
        };

        // Start a new access unit on SPS(7), PPS(8), AUD(9), or new slice after a previous VCL slice.
        let starts_new_au = matches!(nal_type, 7 | 9) || (current_has_vcl && matches!(nal_type, 1 | 5));
        if starts_new_au && current_has_vcl {
            out.push(EncodedAccessUnit {
                data: std::mem::take(&mut current),
                is_keyframe: current_is_key,
                backend,
            });
            current_has_vcl = false;
            current_is_key = false;
        }
        current.extend_from_slice(nalu);
        if nal_type == 5 {
            current_has_vcl = true;
            current_is_key = true;
        } else if nal_type == 1 {
            current_has_vcl = true;
        }
    }

    if !current.is_empty() {
        out.push(EncodedAccessUnit {
            data: current,
            is_keyframe: current_is_key,
            backend,
        });
    }
    out
}

/// Minimal valid Annex-B H.264 Constrained Baseline SPS + PPS + IDR slice for environments without ffmpeg.
pub fn minimal_synthetic_h264_idr() -> Vec<u8> {
    vec![
        // SPS (64x64 Baseline)
        0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xc0, 0x0a, 0xd9, 0x01, 0x11, 0xfe, 0x40,
        // PPS
        0x00, 0x00, 0x00, 0x01, 0x68, 0xce, 0x3c, 0x80,
        // IDR Slice
        0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x00, 0x33, 0xff,
    ]
}
