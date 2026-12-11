#![no_std]
#![no_main]

const TYPING: u8 = 0;
const WAITING: u8 = 1;
const LOCKED_OUT: u8 = 2;
const UNLOCKED: u8 = 3;

const MSG_NONE: u8 = 0;
const MSG_UNLOCKING: u8 = 1;
const MSG_ENTER: u8 = 2;
const MSG_WRONG: u8 = 3;
const MSG_LOCKED_OUT: u8 = 4;
const MSG_UNAVAILABLE: u8 = 5;
const MSG_FAILED: u8 = 6;

fn zeroize(bytes: &mut [u8]) {
    let mut i = 0;
    while i < bytes.len() {
        // SAFETY: `i` is checked against `bytes.len()`, so the pointer is
        // within the mutable slice and is valid for one volatile byte write.
        unsafe {
            core::ptr::write_volatile(bytes.as_mut_ptr().add(i), 0);
        }
        i += 1;
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

fn report_status(len: usize, state: u8, failures: u8, msg: u8) {
    let length = if len > 255 { 255 } else { len };
    let status = [b'S', length as u8, state, failures, msg];

    let mut attempts = 0;
    while attempts < 1000 {
        if user::send_bytes(3, &status).is_ok() {
            break;
        }
        user::yield_now();
        attempts += 1;
    }
}

fn starts_with(bytes: &[u8], len: usize, prefix: &[u8]) -> bool {
    if len < prefix.len() {
        return false;
    }

    let mut i = 0;
    while i < prefix.len() {
        if bytes[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    true
}

fn main() {
    let mut passphrase = [0u8; 32];
    let mut pass_len = 0usize;
    let mut state = TYPING;
    let mut failures = 0u8;
    let mut msg = MSG_ENTER;

    report_status(pass_len, state, failures, msg);

    loop {
        let mut event = [0u8; 64];
        let mut event_count = 0;

        while event_count < 16 {
            let received = match user::recv(0, &mut event) {
                Ok(value) => value,
                Err(-11) => break,
                Err(_) => break,
            };

            if let Some(cap) = received.cap {
                user::cap_drop(cap);
                zeroize(&mut event);
                event_count += 1;
                continue;
            }

            let event_len = if received.len > event.len() {
                event.len()
            } else {
                received.len
            };

            if state == TYPING && event_len > 0 {
                let mut changed = false;

                match event[0] {
                    b'c' if event_len >= 2 => {
                        if event[1] >= 32 && event[1] <= 126 && pass_len < 32 {
                            passphrase[pass_len] = event[1];
                            pass_len += 1;
                            changed = true;
                        }
                    }
                    b'b' => {
                        if pass_len > 0 {
                            pass_len -= 1;
                            passphrase[pass_len] = 0;
                            changed = true;
                        }
                    }
                    b'x' => {
                        if pass_len != 0 {
                            zeroize(&mut passphrase);
                            pass_len = 0;
                            changed = true;
                        }
                    }
                    b'e' => {
                        if pass_len == 0 {
                            msg = MSG_ENTER;
                            changed = true;
                        } else {
                            let mut request = [0u8; 34];
                            request[0] = b'U';
                            request[1] = 0;

                            let mut i = 0;
                            while i < pass_len {
                                request[i + 2] = passphrase[i];
                                i += 1;
                            }

                            // Send only the typed bytes: trailing zeros would change the passphrase.
                            let sent = user::send_bytes(1, &request[..2 + pass_len]).is_ok();

                            zeroize(&mut request);
                            zeroize(&mut passphrase);
                            pass_len = 0;

                            if sent {
                                state = WAITING;
                                msg = MSG_UNLOCKING;
                            } else {
                                state = TYPING;
                                msg = MSG_UNAVAILABLE;
                            }
                            changed = true;
                        }
                    }
                    _ => {}
                }

                if changed {
                    report_status(pass_len, state, failures, msg);
                }
            }

            zeroize(&mut event);
            event_count += 1;
        }

        let mut reply = [0u8; 128];
        let mut reply_count = 0;

        while reply_count < 4 {
            let received = match user::recv(2, &mut reply) {
                Ok(value) => value,
                Err(-11) => break,
                Err(_) => break,
            };

            if let Some(cap) = received.cap {
                user::cap_drop(cap);
                zeroize(&mut reply);
                reply_count += 1;
                continue;
            }

            let reply_len = if received.len > reply.len() {
                reply.len()
            } else {
                received.len
            };

            if state == WAITING && reply_len > 0 {
                let mut next_msg = MSG_FAILED;
                let mut next_state = TYPING;

                if reply[0] == b'O'
                    || starts_with(&reply, reply_len, b"already unlocked")
                    || (reply[0] == b'E'
                        && starts_with(&reply[1..], reply_len - 1, b"already unlocked"))
                {
                    next_state = UNLOCKED;
                    next_msg = MSG_NONE;
                } else if starts_with(&reply, reply_len, b"locked out")
                    || (reply[0] == b'E'
                        && starts_with(&reply[1..], reply_len - 1, b"locked out"))
                {
                    next_state = LOCKED_OUT;
                    next_msg = MSG_LOCKED_OUT;
                } else if starts_with(&reply, reply_len, b"wrong passphrase")
                    || (reply[0] == b'E'
                        && starts_with(&reply[1..], reply_len - 1, b"wrong passphrase"))
                {
                    failures = failures.saturating_add(1);
                    if failures >= 3 {
                        next_state = LOCKED_OUT;
                        next_msg = MSG_LOCKED_OUT;
                    } else {
                        next_state = TYPING;
                        next_msg = MSG_WRONG;
                    }
                }

                state = next_state;
                msg = next_msg;
                report_status(pass_len, state, failures, msg);
            }

            zeroize(&mut reply);
            reply_count += 1;

            if state == UNLOCKED {
                zeroize(&mut passphrase);
                zeroize(&mut event);
                zeroize(&mut reply);

                loop {
                    user::yield_now();
                }
            }
        }

        user::yield_now();
    }
}

user::entry!(main);
