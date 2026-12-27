use gconnect_protocol::InputEvent;
use std::collections::HashSet;
use std::sync::Mutex;

pub trait InputInjector: Send + Sync {
    fn set_allowed(&self, allowed: bool);
    fn is_allowed(&self) -> bool;
    fn handle_event(&self, event: InputEvent) -> Result<(), &'static str>;
    fn release_all(&self);
}

struct RecordingState {
    allowed: bool,
    held_keys: HashSet<u32>,
    held_buttons: HashSet<u32>,
    log: Vec<InputEvent>,
}

/// Deterministic input injector for tests and dry-run verification; tracks held keys/buttons
/// and emits synthetic releases on `release_all()` or permission downgrade.
pub struct RecordingInputInjector {
    state: Mutex<RecordingState>,
}

impl RecordingInputInjector {
    pub fn new(allowed: bool) -> Self {
        Self {
            state: Mutex::new(RecordingState {
                allowed,
                held_keys: HashSet::new(),
                held_buttons: HashSet::new(),
                log: vec![],
            }),
        }
    }

    pub fn held_keys(&self) -> Vec<u32> {
        self.state.lock().unwrap().held_keys.iter().copied().collect()
    }

    pub fn held_buttons(&self) -> Vec<u32> {
        self.state.lock().unwrap().held_buttons.iter().copied().collect()
    }

    pub fn recorded_events(&self) -> Vec<InputEvent> {
        self.state.lock().unwrap().log.clone()
    }
}

impl InputInjector for RecordingInputInjector {
    fn set_allowed(&self, allowed: bool) {
        if !allowed {
            self.release_all();
        }
        self.state.lock().unwrap().allowed = allowed;
    }

    fn is_allowed(&self) -> bool {
        self.state.lock().unwrap().allowed
    }

    fn handle_event(&self, event: InputEvent) -> Result<(), &'static str> {
        let mut s = self.state.lock().unwrap();
        if !s.allowed {
            return Err("input not granted");
        }
        match &event {
            InputEvent::Key { code, pressed } => {
                if *pressed {
                    s.held_keys.insert(*code);
                } else {
                    s.held_keys.remove(code);
                }
                s.log.push(event);
            }
            InputEvent::PointerButton { button, pressed } => {
                if *pressed {
                    s.held_buttons.insert(*button);
                } else {
                    s.held_buttons.remove(button);
                }
                s.log.push(event);
            }
            InputEvent::ReleaseAll => {
                let keys: Vec<u32> = s.held_keys.drain().collect();
                let buttons: Vec<u32> = s.held_buttons.drain().collect();
                for k in keys {
                    s.log.push(InputEvent::Key {
                        code: k,
                        pressed: false,
                    });
                }
                for b in buttons {
                    s.log.push(InputEvent::PointerButton {
                        button: b,
                        pressed: false,
                    });
                }
            }
            _ => s.log.push(event),
        }
        Ok(())
    }

    fn release_all(&self) {
        let mut s = self.state.lock().unwrap();
        let keys: Vec<u32> = s.held_keys.drain().collect();
        let buttons: Vec<u32> = s.held_buttons.drain().collect();
        for k in keys {
            s.log.push(InputEvent::Key {
                code: k,
                pressed: false,
            });
        }
        for b in buttons {
            s.log.push(InputEvent::PointerButton {
                button: b,
                pressed: false,
            });
        }
    }
}
