use gconnect_protocol::InputEvent;
use gconnect_worker::capture::{FrameSource, SyntheticFrameSource};
use gconnect_worker::encoder::{H264Encoder, contains_h264_start_code};
use gconnect_worker::input::{InputInjector, RecordingInputInjector};

#[test]
fn synthetic_capture_and_h264_encode_produces_annex_b_keyframe() {
    let mut src = SyntheticFrameSource::new(160, 120);
    let frames: Vec<_> = (0..4).map(|_| src.next_frame().unwrap()).collect();
    let refs: Vec<&[u8]> = frames.iter().map(|f| f.data.as_slice()).collect();
    let enc = H264Encoder::auto_select(160, 120, 30);
    let units = enc.encode_bgra_frames(&refs).unwrap();
    assert!(!units.is_empty());
    assert!(units.iter().any(|u| u.is_keyframe));
    assert!(contains_h264_start_code(&units[0].data));
}

#[test]
fn view_only_rejects_input_and_downgrade_releases_held_keys() {
    let inj = RecordingInputInjector::new(false);
    assert!(inj.handle_event(InputEvent::Key { code: 30, pressed: true }).is_err());

    inj.set_allowed(true);
    inj.handle_event(InputEvent::Key { code: 29, pressed: true }).unwrap();
    inj.handle_event(InputEvent::PointerButton { button: 272, pressed: true }).unwrap();
    assert_eq!(inj.held_keys(), vec![29]);
    assert_eq!(inj.held_buttons(), vec![272]);

    // Downgrade to view-only MUST immediately release held keys & mouse buttons!
    inj.set_allowed(false);
    assert!(inj.held_keys().is_empty());
    assert!(inj.held_buttons().is_empty());
    let events = inj.recorded_events();
    assert!(events.contains(&InputEvent::Key { code: 29, pressed: false }));
    assert!(events.contains(&InputEvent::PointerButton { button: 272, pressed: false }));
    assert!(inj.handle_event(InputEvent::Key { code: 30, pressed: true }).is_err());
}
