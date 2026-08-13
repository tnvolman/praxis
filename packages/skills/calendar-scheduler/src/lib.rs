//! calendar-scheduler -- a Praxis skill compiled to `wasm32-unknown-unknown`.
//!
//! SECURITY PROPERTY: the `extern "C"` import block below declares exactly the
//! host functions this module can ever call. Those imports are statically
//! enumerable from the compiled binary via `WebAssembly.Module.imports()`, so
//! the host can PROVE at install time that this skill cannot open a socket --
//! there is no `http_fetch` import, therefore no such function exists in its
//! instance, therefore no code path can reach one.
//!
//! Adding `http_fetch` here without adding `net:https` to skill.toml fails the
//! install with UNDECLARED IMPORT. Adding it to skill.toml as well fails against
//! the `verified` trust ceiling. Both checks are structural, not advisory.
//!
//! ABI (host <-> guest):
//!   alloc(len: u32) -> ptr: u32
//!   dealloc(ptr: u32, len: u32)
//!   preview | execute | compensate (ptr: u32, len: u32) -> u64   // (ptr<<32)|len

#![no_std]
extern crate alloc;

use alloc::alloc::{alloc as raw_alloc, dealloc as raw_dealloc, Layout};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::slice;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Host imports. THIS BLOCK IS THE PERMISSION MANIFEST, ENFORCED BY LINKAGE.
// ---------------------------------------------------------------------------
#[link(wasm_import_module = "praxis_host")]
extern "C" {
    fn log(level: u32, ptr: u32, len: u32);
    fn now_ms() -> u64;
    fn mem_get(key_ptr: u32, key_len: u32) -> u64;
    fn mem_put(key_ptr: u32, key_len: u32, val_ptr: u32, val_len: u32);
    // NO fs_read. NO fs_write. NO http_fetch. NO proc_spawn. NO cred_get.
    // Their ABSENCE is the security guarantee, and it is machine-checkable.
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

// ---------------------------------------------------------------------------
// Memory ABI
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn alloc(len: u32) -> u32 {
    if len == 0 || len > 16 * 1024 * 1024 {
        return 0;
    }
    unsafe {
        let layout = Layout::from_size_align_unchecked(len as usize + 8, 8);
        let p = raw_alloc(layout);
        if p.is_null() {
            return 0;
        }
        (p as *mut u64).write(len as u64);
        (p as usize + 8) as u32
    }
}

#[no_mangle]
pub extern "C" fn dealloc(ptr: u32, len: u32) {
    if ptr == 0 {
        return;
    }
    unsafe {
        let base = (ptr as usize - 8) as *mut u8;
        let layout = Layout::from_size_align_unchecked(len as usize + 8, 8);
        raw_dealloc(base, layout);
    }
}

#[inline]
fn pack(ptr: u32, len: u32) -> u64 {
    ((ptr as u64) << 32) | (len as u64)
}

fn read_input(ptr: u32, len: u32) -> &'static [u8] {
    unsafe { slice::from_raw_parts(ptr as *const u8, len as usize) }
}

fn write_output<T: Serialize>(v: &T) -> u64 {
    let json = match serde_json::to_string(v) {
        Ok(s) => s,
        Err(_) => String::from("{\"error\":\"serialization failed\"}"),
    };
    let bytes = json.as_bytes();
    let p = alloc(bytes.len() as u32);
    if p == 0 {
        return 0;
    }
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), p as *mut u8, bytes.len()) };
    pack(p, bytes.len() as u32)
}

fn host_log(msg: &str) {
    unsafe { log(1, msg.as_ptr() as u32, msg.len() as u32) }
}

fn host_mem_get(key: &str) -> Option<String> {
    let packed = unsafe { mem_get(key.as_ptr() as u32, key.len() as u32) };
    let ptr = (packed >> 32) as u32;
    let len = (packed & 0xffff_ffff) as u32;
    if ptr == 0 || len == 0 {
        return None;
    }
    let bytes = unsafe { slice::from_raw_parts(ptr as *const u8, len as usize) };
    let out = core::str::from_utf8(bytes).ok().map(String::from);
    dealloc(ptr, len);
    match out {
        Some(ref s) if s == "null" => None,
        other => other,
    }
}

fn host_mem_put(key: &str, val: &str) {
    unsafe {
        mem_put(
            key.as_ptr() as u32,
            key.len() as u32,
            val.as_ptr() as u32,
            val.len() as u32,
        )
    }
}

// ---------------------------------------------------------------------------
// Domain
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ScheduleArgs {
    duration_minutes: u32,
    #[serde(default)]
    earliest_ms: u64,
    #[serde(default)]
    latest_ms: u64,
    #[serde(default)]
    busy: Vec<Window>,
    #[serde(default)]
    title: String,
}

#[derive(Deserialize, Serialize, Clone, Copy)]
struct Window {
    start_ms: u64,
    end_ms: u64,
}

#[derive(Serialize)]
struct EffectDiff {
    creates: Vec<String>,
    modifies: Vec<String>,
    deletes: Vec<String>,
    external_visible: bool,
    estimated_cost_usd: f64,
}

#[derive(Serialize)]
struct Receipt {
    id: String,
    slot: Option<Window>,
    compensator_state: Option<String>,
}

#[derive(Serialize)]
struct Failure {
    error: &'static str,
}

fn find_slot(a: &ScheduleArgs) -> Option<Window> {
    let dur = (a.duration_minutes as u64) * 60_000;
    let now = unsafe { now_ms() };
    let earliest = if a.earliest_ms == 0 { now } else { a.earliest_ms };
    let latest = if a.latest_ms == 0 {
        earliest + 7 * 86_400_000
    } else {
        a.latest_ms
    };

    let mut busy = a.busy.clone();
    busy.sort_by_key(|w| w.start_ms);

    let mut cursor = earliest;
    for w in busy.iter() {
        if w.start_ms >= cursor + dur {
            return Some(Window { start_ms: cursor, end_ms: cursor + dur });
        }
        if w.end_ms > cursor {
            cursor = w.end_ms;
        }
    }
    if cursor + dur <= latest {
        Some(Window { start_ms: cursor, end_ms: cursor + dur })
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Exports
// ---------------------------------------------------------------------------

/// Side-effect free. The host runs this with a WRITE-STRIPPED capability, so a
/// skill that lies about preview being pure is denied rather than trusted.
#[no_mangle]
pub extern "C" fn preview(ptr: u32, len: u32) -> u64 {
    let args: ScheduleArgs = match serde_json::from_slice(read_input(ptr, len)) {
        Ok(a) => a,
        Err(_) => return write_output(&Failure { error: "invalid args" }),
    };
    match find_slot(&args) {
        Some(_) => write_output(&EffectDiff {
            creates: alloc::vec![args.title.clone()],
            modifies: Vec::new(),
            deletes: Vec::new(),
            external_visible: false,
            estimated_cost_usd: 0.0,
        }),
        None => write_output(&Failure { error: "no slot available" }),
    }
}

#[no_mangle]
pub extern "C" fn execute(ptr: u32, len: u32) -> u64 {
    let args: ScheduleArgs = match serde_json::from_slice(read_input(ptr, len)) {
        Ok(a) => a,
        Err(_) => return write_output(&Failure { error: "invalid args" }),
    };

    host_log("calendar-scheduler: searching for a slot");

    let slot = match find_slot(&args) {
        Some(s) => s,
        None => return write_output(&Failure { error: "no slot available" }),
    };

    let seq = host_mem_get("seq")
        .and_then(|s| s.trim_matches('"').parse::<u64>().ok())
        .unwrap_or(0)
        + 1;

    let id = format!("evt_{}", seq);
    host_mem_put("seq", &format!("{}", seq));
    host_mem_put(
        &id,
        &format!("{{\"start\":{},\"end\":{}}}", slot.start_ms, slot.end_ms),
    );

    write_output(&Receipt {
        id: id.clone(),
        slot: Some(slot),
        compensator_state: Some(id),
    })
}

#[no_mangle]
pub extern "C" fn compensate(ptr: u32, len: u32) -> u64 {
    let state: String = match serde_json::from_slice(read_input(ptr, len)) {
        Ok(s) => s,
        Err(_) => return write_output(&Failure { error: "invalid compensator state" }),
    };
    host_log("calendar-scheduler: compensating");
    host_mem_put(&state, "null");
    write_output(&Receipt { id: state, slot: None, compensator_state: None })
}
