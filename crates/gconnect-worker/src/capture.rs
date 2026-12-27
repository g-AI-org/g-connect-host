use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureCapabilities {
    pub wayland_connected: bool,
    pub screencopy_v1: bool,
    pub virtual_pointer_v1: bool,
    pub virtual_keyboard_v1: bool,
    pub output_width: u32,
    pub output_height: u32,
}

#[derive(Debug, Clone)]
pub struct CapturedFrame {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    /// BGRA/BGR0 4 bytes per pixel.
    pub data: Vec<u8>,
    pub seq: u64,
}

pub trait FrameSource: Send {
    fn next_frame(&mut self) -> anyhow::Result<CapturedFrame>;
}

/// Deterministic synthetic BGRA frame generator for headless / macOS / CI testing.
pub struct SyntheticFrameSource {
    width: u32,
    height: u32,
    seq: u64,
}

impl SyntheticFrameSource {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            seq: 0,
        }
    }
}

impl FrameSource for SyntheticFrameSource {
    fn next_frame(&mut self) -> anyhow::Result<CapturedFrame> {
        self.seq += 1;
        let stride = self.width * 4;
        let mut data = vec![0u8; (stride * self.height) as usize];
        let phase = (self.seq * 7) as u32;
        for y in 0..self.height {
            for x in 0..self.width {
                let idx = (y * stride + x * 4) as usize;
                let band = ((x + phase) / 40) % 4;
                let (b, g, r) = match band {
                    0 => (210u8, 60u8, 30u8),
                    1 => (40, 190, 90),
                    2 => (20, 150, 220),
                    _ => (230, 220, 210),
                };
                data[idx] = b;
                data[idx + 1] = g;
                data[idx + 2] = r;
                data[idx + 3] = 255;
            }
        }
        Ok(CapturedFrame {
            width: self.width,
            height: self.height,
            stride,
            data,
            seq: self.seq,
        })
    }
}

#[cfg(target_os = "linux")]
pub mod wayland_linux {
    use super::{CaptureCapabilities, CapturedFrame, FrameSource};
    use anyhow::{Context, bail};
    use std::fs::File;
    use std::os::fd::{AsFd, FromRawFd, OwnedFd};
    use std::time::Duration;
    use wayland_client::protocol::{wl_buffer, wl_output, wl_registry, wl_shm, wl_shm_pool};
    use wayland_client::{Connection, Dispatch, EventQueue, QueueHandle};
    use wayland_protocols_misc::zwp_virtual_keyboard_v1::client::zwp_virtual_keyboard_manager_v1;
    use wayland_protocols_wlr::screencopy::v1::client::{
        zwlr_screencopy_frame_v1, zwlr_screencopy_manager_v1,
    };
    use wayland_protocols_wlr::virtual_pointer::v1::client::zwlr_virtual_pointer_manager_v1;

    struct WaylandState {
        shm: Option<wl_shm::WlShm>,
        output: Option<wl_output::WlOutput>,
        screencopy: Option<zwlr_screencopy_manager_v1::ZwlrScreencopyManagerV1>,
        has_virtual_pointer: bool,
        has_virtual_keyboard: bool,
        output_width: u32,
        output_height: u32,
        frame_format: Option<wl_shm::Format>,
        frame_width: u32,
        frame_height: u32,
        frame_stride: u32,
        frame_buffer_ready: bool,
        frame_done: bool,
        frame_failed: bool,
    }

    impl Dispatch<wl_registry::WlRegistry, ()> for WaylandState {
        fn event(
            state: &mut Self,
            registry: &wl_registry::WlRegistry,
            event: wl_registry::Event,
            _: &(),
            _: &Connection,
            qh: &QueueHandle<Self>,
        ) {
            if let wl_registry::Event::Global {
                name,
                interface,
                version,
            } = event
            {
                match interface.as_str() {
                    "wl_shm" => {
                        state.shm = Some(registry.bind::<wl_shm::WlShm, _, _>(name, version.min(1), qh, ()));
                    }
                    "wl_output" if state.output.is_none() => {
                        state.output = Some(registry.bind::<wl_output::WlOutput, _, _>(name, version.min(3), qh, ()));
                    }
                    "zwlr_screencopy_manager_v1" => {
                        state.screencopy = Some(
                            registry.bind::<zwlr_screencopy_manager_v1::ZwlrScreencopyManagerV1, _, _>(
                                name,
                                version.min(3),
                                qh,
                                (),
                            ),
                        );
                    }
                    "zwlr_virtual_pointer_manager_v1" => {
                        let _ = registry.bind::<zwlr_virtual_pointer_manager_v1::ZwlrVirtualPointerManagerV1, _, _>(
                            name,
                            version.min(2),
                            qh,
                            (),
                        );
                        state.has_virtual_pointer = true;
                    }
                    "zwp_virtual_keyboard_manager_v1" => {
                        let _ = registry.bind::<zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1, _, _>(
                            name,
                            version.min(1),
                            qh,
                            (),
                        );
                        state.has_virtual_keyboard = true;
                    }
                    _ => {}
                }
            }
        }
    }

    impl Dispatch<wl_shm::WlShm, ()> for WaylandState {
        fn event(_: &mut Self, _: &wl_shm::WlShm, _: wl_shm::Event, _: &(), _: &Connection, _: &QueueHandle<Self>) {}
    }

    impl Dispatch<wl_shm_pool::WlShmPool, ()> for WaylandState {
        fn event(_: &mut Self, _: &wl_shm_pool::WlShmPool, _: wl_shm_pool::Event, _: &(), _: &Connection, _: &QueueHandle<Self>) {}
    }

    impl Dispatch<wl_buffer::WlBuffer, ()> for WaylandState {
        fn event(_: &mut Self, _: &wl_buffer::WlBuffer, _: wl_buffer::Event, _: &(), _: &Connection, _: &QueueHandle<Self>) {}
    }

    impl Dispatch<wl_output::WlOutput, ()> for WaylandState {
        fn event(state: &mut Self, _: &wl_output::WlOutput, event: wl_output::Event, _: &(), _: &Connection, _: &QueueHandle<Self>) {
            if let wl_output::Event::Mode { width, height, .. } = event {
                state.output_width = width.max(0) as u32;
                state.output_height = height.max(0) as u32;
            }
        }
    }

    impl Dispatch<zwlr_screencopy_manager_v1::ZwlrScreencopyManagerV1, ()> for WaylandState {
        fn event(_: &mut Self, _: &zwlr_screencopy_manager_v1::ZwlrScreencopyManagerV1, _: zwlr_screencopy_manager_v1::Event, _: &(), _: &Connection, _: &QueueHandle<Self>) {}
    }

    impl Dispatch<zwlr_virtual_pointer_manager_v1::ZwlrVirtualPointerManagerV1, ()> for WaylandState {
        fn event(_: &mut Self, _: &zwlr_virtual_pointer_manager_v1::ZwlrVirtualPointerManagerV1, _: zwlr_virtual_pointer_manager_v1::Event, _: &(), _: &Connection, _: &QueueHandle<Self>) {}
    }

    impl Dispatch<zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1, ()> for WaylandState {
        fn event(_: &mut Self, _: &zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1, _: zwp_virtual_keyboard_manager_v1::Event, _: &(), _: &Connection, _: &QueueHandle<Self>) {}
    }

    impl Dispatch<zwlr_screencopy_frame_v1::ZwlrScreencopyFrameV1, ()> for WaylandState {
        fn event(
            state: &mut Self,
            _: &zwlr_screencopy_frame_v1::ZwlrScreencopyFrameV1,
            event: zwlr_screencopy_frame_v1::Event,
            _: &(),
            _: &Connection,
            _: &QueueHandle<Self>,
        ) {
            match event {
                zwlr_screencopy_frame_v1::Event::Buffer {
                    format,
                    width,
                    height,
                    stride,
                } => {
                    if let wayland_client::WEnum::Value(fmt) = format {
                        state.frame_format = Some(fmt);
                    }
                    state.frame_width = width;
                    state.frame_height = height;
                    state.frame_stride = stride;
                    state.frame_buffer_ready = true;
                }
                zwlr_screencopy_frame_v1::Event::Ready { .. } => {
                    state.frame_done = true;
                }
                zwlr_screencopy_frame_v1::Event::Failed => {
                    state.frame_failed = true;
                }
                _ => {}
            }
        }
    }

    pub struct WaylandScreencopySource {
        _conn: Connection,
        queue: EventQueue<WaylandState>,
        state: WaylandState,
        seq: u64,
    }

    impl WaylandScreencopySource {
        pub fn connect() -> anyhow::Result<Self> {
            let conn = Connection::connect_to_env().context("connecting to Wayland compositor")?;
            let display = conn.display();
            let mut queue = conn.new_event_queue::<WaylandState>();
            let qh = queue.handle();
            let _registry = display.get_registry(&qh, ());

            let mut state = WaylandState {
                shm: None,
                output: None,
                screencopy: None,
                has_virtual_pointer: false,
                has_virtual_keyboard: false,
                output_width: 0,
                output_height: 0,
                frame_format: None,
                frame_width: 0,
                frame_height: 0,
                frame_stride: 0,
                frame_buffer_ready: false,
                frame_done: false,
                frame_failed: false,
            };
            queue.roundtrip(&mut state)?;
            queue.roundtrip(&mut state)?;

            Ok(Self {
                _conn: conn,
                queue,
                state,
                seq: 0,
            })
        }

        pub fn capabilities(&self) -> CaptureCapabilities {
            CaptureCapabilities {
                wayland_connected: true,
                screencopy_v1: self.state.screencopy.is_some() && self.state.shm.is_some() && self.state.output.is_some(),
                virtual_pointer_v1: self.state.has_virtual_pointer,
                virtual_keyboard_v1: self.state.has_virtual_keyboard,
                output_width: self.state.output_width,
                output_height: self.state.output_height,
            }
        }
    }

    impl FrameSource for WaylandScreencopySource {
        fn next_frame(&mut self) -> anyhow::Result<CapturedFrame> {
            let Some(mgr) = self.state.screencopy.clone() else {
                bail!("zwlr_screencopy_manager_v1 unavailable");
            };
            let Some(shm) = self.state.shm.clone() else {
                bail!("wl_shm unavailable");
            };
            let Some(output) = self.state.output.clone() else {
                bail!("wl_output unavailable");
            };

            self.state.frame_buffer_ready = false;
            self.state.frame_done = false;
            self.state.frame_failed = false;

            let qh = self.queue.handle();
            let frame = mgr.capture_output(1, &output, &qh, ());

            while !self.state.frame_buffer_ready && !self.state.frame_failed {
                self.queue.blocking_dispatch(&mut self.state)?;
            }
            if self.state.frame_failed {
                frame.destroy();
                bail!("Wayland screencopy buffer negotiation failed");
            }

            let width = self.state.frame_width;
            let height = self.state.frame_height;
            let stride = self.state.frame_stride;
            let fmt = self.state.frame_format.unwrap_or(wl_shm::Format::Xrgb8888);
            let size = (stride as usize) * (height as usize);

            // Create anonymous Linux memfd for zero-disk shared-memory capture buffer.
            let cname = std::ffi::CString::new("gconnect-frame").unwrap();
            let raw_fd = unsafe { libc::memfd_create(cname.as_ptr(), libc::MFD_CLOEXEC) };
            if raw_fd < 0 {
                frame.destroy();
                bail!("memfd_create failed");
            }
            let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            let file = File::from(owned_fd);
            file.set_len(size as u64)?;

            let pool = shm.create_pool(file.as_fd(), size as i32, &qh, ());
            let buffer = pool.create_buffer(0, width as i32, height as i32, stride as i32, fmt, &qh, ());

            frame.copy(&buffer);

            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while !self.state.frame_done && !self.state.frame_failed {
                if std::time::Instant::now() > deadline {
                    buffer.destroy();
                    pool.destroy();
                    frame.destroy();
                    bail!("Wayland screencopy frame timed out");
                }
                self.queue.blocking_dispatch(&mut self.state)?;
            }

            let result = if self.state.frame_failed {
                Err(anyhow::anyhow!("Wayland screencopy frame failed"))
            } else {
                use std::io::Read;
                let mut f = file;
                let mut data = vec![0u8; size];
                f.read_exact(&mut data)?;
                self.seq += 1;
                Ok(CapturedFrame {
                    width,
                    height,
                    stride,
                    data,
                    seq: self.seq,
                })
            };

            buffer.destroy();
            pool.destroy();
            frame.destroy();
            result
        }
    }

    pub fn probe_wayland() -> CaptureCapabilities {
        match WaylandScreencopySource::connect() {
            Ok(src) => src.capabilities(),
            Err(_) => CaptureCapabilities {
                wayland_connected: false,
                screencopy_v1: false,
                virtual_pointer_v1: false,
                virtual_keyboard_v1: false,
                output_width: 0,
                output_height: 0,
            },
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn probe_wayland() -> CaptureCapabilities {
    CaptureCapabilities {
        wayland_connected: false,
        screencopy_v1: false,
        virtual_pointer_v1: false,
        virtual_keyboard_v1: false,
        output_width: 0,
        output_height: 0,
    }
}

#[cfg(target_os = "linux")]
pub use wayland_linux::probe_wayland;
