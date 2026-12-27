//! A bounded, process-local tail of already redacted SSH output.
//! No input, commands, forwarding destinations or persistent history.
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

const MAX_BYTES: usize = 16 * 1024;
type Tails = Arc<Mutex<HashMap<String, String>>>;

#[derive(Default, Clone)]
pub(super) struct Live(Tails);

impl Live {
    pub(super) fn open(&self, id: &str) -> Option<Window> {
        let mut entries = self.0.lock().ok()?;
        if entries.contains_key(id) || entries.len() >= 1024 {
            return None;
        }
        entries.insert(id.into(), String::new());
        Some(Window {
            live: self.clone(),
            id: id.into(),
        })
    }
    pub(super) fn read(&self, id: &str) -> Option<String> {
        self.0.lock().ok()?.get(id).cloned()
    }
}

pub(super) struct Window {
    live: Live,
    id: String,
}
impl Window {
    pub(super) fn output(&self, text: &str) {
        let Ok(mut entries) = self.live.0.lock() else {
            return;
        };
        if let Some(tail) = entries.get_mut(&self.id) {
            let text = &text[text.ceil_char_boundary(text.len().saturating_sub(MAX_BYTES))..];
            let remove = (tail.len() + text.len()).saturating_sub(MAX_BYTES);
            tail.drain(..tail.ceil_char_boundary(remove));
            tail.push_str(text);
        }
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        if let Ok(mut entries) = self.live.0.lock() {
            entries.remove(&self.id);
        }
    }
}

#[test]
fn live_window_is_utf8_bounded_and_forgotten_on_disconnect() {
    let live = Live::default();
    let window = live.open("test").unwrap();
    window.output(&"é".repeat(MAX_BYTES));
    window.output("x");
    let text = live.read("test").unwrap();
    assert!(text.len() <= MAX_BYTES && text.ends_with("éx"));
    drop(window);
    assert!(live.read("test").is_none());
}
