use std::cell::RefCell;
use std::rc::Rc;

use anyhow::Result;
use shonkpass::clipboard::{ClipboardBackend, ClipboardGuard};
use zeroize::Zeroizing;

#[derive(Default)]
struct MockState {
    contents: Option<Zeroizing<String>>,
    set_calls: usize,
    clear_calls: usize,
}

#[derive(Clone, Default)]
struct MockClipboard(Rc<RefCell<MockState>>);

impl ClipboardBackend for MockClipboard {
    fn set_secret_text(&mut self, text: &Zeroizing<String>) -> Result<()> {
        let mut s = self.0.borrow_mut();
        s.set_calls += 1;
        s.contents = Some(text.clone());
        Ok(())
    }

    fn get_text(&mut self) -> Result<Zeroizing<String>> {
        Ok(self
            .0
            .borrow()
            .contents
            .clone()
            .unwrap_or_else(|| Zeroizing::new(String::new())))
    }

    fn clear(&mut self) -> Result<()> {
        let mut s = self.0.borrow_mut();
        s.clear_calls += 1;
        s.contents = None;
        Ok(())
    }
}

#[test]
fn copies_and_clears_when_unchanged() {
    let state = MockClipboard::default();
    let mut guard = ClipboardGuard::new(state.clone());
    let secret = Zeroizing::new("Qa!2!^GES7^.,QsXNfv]".to_string());

    guard.copy_secret(&secret).unwrap();
    assert!(guard.has_pending_secret());
    assert!(guard.clear_if_unchanged().unwrap());
    assert!(!guard.has_pending_secret());
    assert_eq!(state.0.borrow().clear_calls, 1);
    assert!(!guard.clear_if_unchanged().unwrap());
}

#[test]
fn does_not_clear_if_user_copied_something_else() {
    let state = MockClipboard::default();
    let mut guard = ClipboardGuard::new(state.clone());
    let secret = Zeroizing::new("my-derived-password".to_string());

    guard.copy_secret(&secret).unwrap();
    state.0.borrow_mut().contents = Some(Zeroizing::new("user-copied-text".to_string()));

    assert!(!guard.clear_if_unchanged().unwrap());
    assert_eq!(
        state.0.borrow().contents.as_deref().map(String::as_str),
        Some("user-copied-text")
    );
    assert_eq!(state.0.borrow().clear_calls, 0);
}

#[test]
fn drop_automatically_clears_unchanged_clipboard() {
    let state = MockClipboard::default();
    {
        let mut guard = ClipboardGuard::new(state.clone());
        guard
            .copy_secret(&Zeroizing::new("secret-pw".to_string()))
            .unwrap();
        assert_eq!(state.0.borrow().set_calls, 1);
    }
    assert!(state.0.borrow().contents.is_none());
    assert_eq!(state.0.borrow().clear_calls, 1);
}
