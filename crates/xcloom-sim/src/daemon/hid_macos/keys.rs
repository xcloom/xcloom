//! Text typing: ASCII to HID usage mapping, pasteboard paste, and modifier-safe key sequences.

use super::*;

const HID_LEFT_SHIFT: u8 = 0xE1;

pub(super) const HID_LEFT_GUI: u8 = 0xE3;

pub(super) const HID_KEY_V: u8 = 0x19;

/// Map printable ASCII characters (plus newline, tab, space) to USB HID Usage Page 0x07
/// `(usage_code, needs_shift)` pairs for native simulator keyboard typing.
pub(crate) fn ascii_char_to_hid(ch: char) -> Option<(u8, bool)> {
    match ch {
        'a'..='z' => Some((4 + (ch as u8 - b'a'), false)),
        'A'..='Z' => Some((4 + (ch as u8 - b'A'), true)),
        '1'..='9' => Some((30 + (ch as u8 - b'1'), false)),
        '0' => Some((39, false)),
        '\n' | '\r' => Some((0x28, false)),
        '\t' => Some((0x2B, false)),
        ' ' => Some((0x2C, false)),
        '-' => Some((0x2D, false)),
        '_' => Some((0x2D, true)),
        '=' => Some((0x2E, false)),
        '+' => Some((0x2E, true)),
        '[' => Some((0x2F, false)),
        '{' => Some((0x2F, true)),
        ']' => Some((0x30, false)),
        '}' => Some((0x30, true)),
        '\\' => Some((0x31, false)),
        '|' => Some((0x31, true)),
        ';' => Some((0x33, false)),
        ':' => Some((0x33, true)),
        '\'' => Some((0x34, false)),
        '"' => Some((0x34, true)),
        '`' => Some((0x35, false)),
        '~' => Some((0x35, true)),
        ',' => Some((0x36, false)),
        '<' => Some((0x36, true)),
        '.' => Some((0x37, false)),
        '>' => Some((0x37, true)),
        '/' => Some((0x38, false)),
        '?' => Some((0x38, true)),
        '!' => Some((30, true)),
        '@' => Some((31, true)),
        '#' => Some((32, true)),
        '$' => Some((33, true)),
        '%' => Some((34, true)),
        '^' => Some((35, true)),
        '&' => Some((36, true)),
        '*' => Some((37, true)),
        '(' => Some((38, true)),
        ')' => Some((39, true)),
        _ => None,
    }
}

pub(super) fn copy_to_sim_pasteboard(udid: &str, text: &str) -> Result<()> {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = xcloom_core::simctl_runner::SimctlCommand::pbcopy(udid)
        .to_command()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            HidGestureError::pre_delivery("pbcopy", format!("spawning simctl pbcopy: {e}"))
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(text.as_bytes()).map_err(|e| {
            HidGestureError::pre_delivery("pbcopy", format!("writing to simctl pbcopy: {e}"))
        })?;
    }
    let out = child.wait_with_output().map_err(|e| {
        HidGestureError::pre_delivery("pbcopy", format!("waiting on simctl pbcopy: {e}"))
    })?;
    if !out.status.success() {
        return Err(HidGestureError::pre_delivery(
            "pbcopy",
            format!(
                "simctl pbcopy failed on {udid}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        )
        .into());
    }
    Ok(())
}

unsafe fn send_legacy_indigo_key(
    fw: &LoadedFrameworks,
    client: ObjcId,
    keycode: u8,
    op: u32,
    partial: bool,
) -> Result<()> {
    unsafe {
        let Some(kbd_fn) = fw.indigo_keyboard else {
            return Err(HidGestureError::pre_delivery(
                "indigo_keyboard",
                "IndigoHIDMessageForKeyboardArbitrary unavailable",
            )
            .into());
        };
        let msg = kbd_fn(u32::from(keycode), op);
        if msg.is_null() {
            let err = if partial {
                HidGestureError::partial_delivery(
                    "type_key",
                    "IndigoHIDMessageForKeyboardArbitrary returned NULL",
                )
            } else {
                HidGestureError::pre_delivery(
                    "type_key",
                    "IndigoHIDMessageForKeyboardArbitrary returned NULL",
                )
            };
            return Err(err.into());
        }
        let send_fn: unsafe extern "C" fn(
            ObjcId,
            ObjcSel,
            *mut c_void,
            bool,
            *mut c_void,
            *mut c_void,
        ) = std::mem::transmute(objc_msgSend as *const c_void);
        send_fn(
            client,
            sel(b"sendWithMessage:freeWhenDone:completionQueue:completion:\0"),
            msg,
            true,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        Ok(())
    }
}

pub(super) fn normalize_crlf_for_typing(text: &str) -> std::borrow::Cow<'_, str> {
    if text.contains("\r\n") {
        std::borrow::Cow::Owned(text.replace("\r\n", "\n"))
    } else {
        std::borrow::Cow::Borrowed(text)
    }
}

/// RAII guard guaranteeing a pressed Shift/Command modifier key-up is sent on early error or drop.
pub(super) struct ModifierKeyUpGuard<F: FnMut()> {
    active: bool,
    release: F,
}

impl<F: FnMut()> ModifierKeyUpGuard<F> {
    pub(super) fn armed(release: F) -> Self {
        Self {
            active: true,
            release,
        }
    }

    pub(super) fn disarm(&mut self) {
        self.active = false;
    }
}

impl<F: FnMut()> Drop for ModifierKeyUpGuard<F> {
    fn drop(&mut self) {
        if self.active {
            (self.release)();
        }
    }
}

pub(super) fn send_hid_modified_key(
    transport: &mut HidTransport,
    fw: &LoadedFrameworks,
    device: ObjcId,
    modifier: u8,
    keycode: u8,
) -> Result<()> {
    match transport {
        HidTransport::DtuXpc(dtu) => {
            unsafe { dtu.ensure_keyboard_channel(fw, device)? };
            unsafe {
                dtu.send_keyboard(modifier, u64::from(INDIGO_OP_DOWN))?;
                let dtu_ref: &DtuHidClient = &*dtu;
                let mut guard = ModifierKeyUpGuard::armed(|| {
                    dtu_ref.send_keyboard_up_best_effort(modifier);
                });
                thread::sleep(Duration::from_millis(12));
                if let Err(err) = dtu_ref.send_keyboard(keycode, u64::from(INDIGO_OP_DOWN)) {
                    return Err(classify_hid_error(err, true, "type_chord_down"));
                }
                thread::sleep(Duration::from_millis(18));
                if let Err(err) = dtu_ref.send_keyboard(keycode, u64::from(INDIGO_OP_UP)) {
                    return Err(classify_hid_error(err, true, "type_chord_up"));
                }
                thread::sleep(Duration::from_millis(10));
                if let Err(err) = dtu_ref.send_keyboard(modifier, u64::from(INDIGO_OP_UP)) {
                    return Err(classify_hid_error(err, true, "type_mod_up"));
                }
                guard.disarm();
            }
            Ok(())
        }
        HidTransport::LegacyIndigo(hid_client) => {
            let client = *hid_client;
            unsafe {
                send_legacy_indigo_key(fw, client, modifier, INDIGO_OP_DOWN, false)?;
                let mut guard = ModifierKeyUpGuard::armed(|| {
                    let _ = send_legacy_indigo_key(fw, client, modifier, INDIGO_OP_UP, true);
                });
                thread::sleep(Duration::from_millis(12));
                send_legacy_indigo_key(fw, client, keycode, INDIGO_OP_DOWN, true)?;
                thread::sleep(Duration::from_millis(18));
                send_legacy_indigo_key(fw, client, keycode, INDIGO_OP_UP, true)?;
                thread::sleep(Duration::from_millis(10));
                send_legacy_indigo_key(fw, client, modifier, INDIGO_OP_UP, true)?;
                guard.disarm();
            }
            Ok(())
        }
    }
}

pub(super) fn send_hid_key_sequence(
    transport: &mut HidTransport,
    fw: &LoadedFrameworks,
    device: ObjcId,
    seq: &[(u8, bool)],
) -> Result<()> {
    match transport {
        HidTransport::DtuXpc(dtu) => {
            unsafe { dtu.ensure_keyboard_channel(fw, device)? };
            let dtu_ref: &DtuHidClient = &*dtu;
            let mut delivered_any = false;
            for &(keycode, shift) in seq {
                unsafe {
                    let mut shift_guard = if shift {
                        if let Err(err) =
                            dtu_ref.send_keyboard(HID_LEFT_SHIFT, u64::from(INDIGO_OP_DOWN))
                        {
                            return Err(classify_hid_error(err, delivered_any, "type_shift_down"));
                        }
                        delivered_any = true;
                        let g = ModifierKeyUpGuard::armed(|| {
                            dtu_ref.send_keyboard_up_best_effort(HID_LEFT_SHIFT);
                        });
                        thread::sleep(Duration::from_millis(6));
                        Some(g)
                    } else {
                        None
                    };
                    if let Err(err) = dtu_ref.send_keyboard(keycode, u64::from(INDIGO_OP_DOWN)) {
                        return Err(classify_hid_error(err, delivered_any, "type_key_down"));
                    }
                    delivered_any = true;
                    thread::sleep(Duration::from_millis(8));
                    if let Err(err) = dtu_ref.send_keyboard(keycode, u64::from(INDIGO_OP_UP)) {
                        return Err(classify_hid_error(err, true, "type_key_up"));
                    }
                    if let Some(ref mut g) = shift_guard {
                        thread::sleep(Duration::from_millis(6));
                        if let Err(err) =
                            dtu_ref.send_keyboard(HID_LEFT_SHIFT, u64::from(INDIGO_OP_UP))
                        {
                            return Err(classify_hid_error(err, true, "type_shift_up"));
                        }
                        g.disarm();
                    }
                    thread::sleep(Duration::from_millis(8));
                }
            }
            Ok(())
        }
        HidTransport::LegacyIndigo(hid_client) => {
            let client = *hid_client;
            let mut delivered_any = false;
            for &(keycode, shift) in seq {
                unsafe {
                    let mut shift_guard = if shift {
                        send_legacy_indigo_key(
                            fw,
                            client,
                            HID_LEFT_SHIFT,
                            INDIGO_OP_DOWN,
                            delivered_any,
                        )?;
                        delivered_any = true;
                        let g = ModifierKeyUpGuard::armed(|| {
                            let _ = send_legacy_indigo_key(
                                fw,
                                client,
                                HID_LEFT_SHIFT,
                                INDIGO_OP_UP,
                                true,
                            );
                        });
                        thread::sleep(Duration::from_millis(6));
                        Some(g)
                    } else {
                        None
                    };
                    send_legacy_indigo_key(fw, client, keycode, INDIGO_OP_DOWN, delivered_any)?;
                    delivered_any = true;
                    thread::sleep(Duration::from_millis(8));
                    send_legacy_indigo_key(fw, client, keycode, INDIGO_OP_UP, true)?;
                    if let Some(ref mut g) = shift_guard {
                        thread::sleep(Duration::from_millis(6));
                        send_legacy_indigo_key(fw, client, HID_LEFT_SHIFT, INDIGO_OP_UP, true)?;
                        g.disarm();
                    }
                    thread::sleep(Duration::from_millis(8));
                }
            }
            Ok(())
        }
    }
}
