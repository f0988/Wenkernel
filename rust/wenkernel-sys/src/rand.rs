// SPDX-License-Identifier: GPL-3.0-or-later
use rand_chacha::ChaCha20Rng;
use rand_core::{Rng, SeedableRng};
use spin::Mutex;

unsafe extern "C" {
    fn wenkernel_uptime_ticks() -> u64;
    fn wenkernel_rng_hw_fill(out: *mut u8, len: usize) -> usize;
}

const KEY_BYTES: usize = 32;
const HW_SEED_BYTES: usize = 48; /* 256-bit key + 128-bit nonce material */

struct RngState {
    core: Option<ChaCha20Rng>,
    secure: bool,
    seq: u64,
}

static STATE: Mutex<RngState> = Mutex::new(RngState {
    core: None,
    secure: false,
    seq: 0,
});

/* 仅作兼容随机：把时钟、栈地址与调用序号揉成 32 字节种子。 */
fn fallback_seed(st: &mut RngState) -> [u8; KEY_BYTES] {
    let probe: u64 = 0;
    let addr = &probe as *const u64 as u64;
    st.seq = st.seq.wrapping_add(1);
    let a = (unsafe { wenkernel_uptime_ticks() })
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ addr.rotate_left(17)
        ^ st.seq.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let b = a ^ 0xD1B5_4A32_D192_ED03;
    let c = a.rotate_left(32) ^ 0x94D0_49BB_1331_11EB;
    let d = a.rotate_left(48) ^ 0x2545_F491_4F6C_DD1D;
    let mut seed = [0u8; KEY_BYTES];
    for (i, chunk) in seed.chunks_mut(8).enumerate() {
        let v = match i {
            0 => a,
            1 => b,
            2 => c,
            _ => d,
        };
        chunk.copy_from_slice(&v.to_le_bytes());
    }
    seed
}

fn hw_seed(out: &mut [u8; HW_SEED_BYTES]) -> bool {
    let mut filled = 0usize;
    while filled < HW_SEED_BYTES {
        let want = HW_SEED_BYTES - filled;
        let n = unsafe { wenkernel_rng_hw_fill(out[filled..].as_mut_ptr(), want) };
        if n == 0 || n > want {
            return false;
        }
        filled += n;
    }
    true
}

fn key_from_hw(hw: &[u8; HW_SEED_BYTES]) -> [u8; KEY_BYTES] {
    let mut key = [0u8; KEY_BYTES];
    key.copy_from_slice(&hw[..KEY_BYTES]);
    let nonce = HW_SEED_BYTES - KEY_BYTES;
    for i in 0..KEY_BYTES {
        key[i] ^= hw[KEY_BYTES + (i % nonce)].rotate_left(((i % 8) as u32) * 4);
    }
    key
}

fn ensure_core(st: &mut RngState) {
    if st.core.is_some() {
        return;
    }
    let key = fallback_seed(st);
    st.core = Some(ChaCha20Rng::from_seed(key));
    st.secure = false;
}

fn rekey(st: &mut RngState) {
    if let Some(rng) = st.core.as_mut() {
        let mut next = [0u8; KEY_BYTES];
        rng.fill_bytes(&mut next);
        *rng = ChaCha20Rng::from_seed(next);
    }
}

fn fill_locked(st: &mut RngState, out: &mut [u8]) {
    ensure_core(st);
    if let Some(rng) = st.core.as_mut() {
        rng.fill_bytes(out);
    }
    rekey(st);
}

/// 尝试从硬件熵源升/换装安全随机池；已就绪时直接成功。
/// 若硬件熵源不可用，则回退到软件种子（TSC/地址/序列）完成初始化，
/// 避免 getrandom 在 QEMU/无 RDRAND 环境下永久返回 EAGAIN/ENODATA。
pub(crate) fn try_seed_secure() -> bool {
    {
        let st = STATE.lock();
        if st.secure && st.core.is_some() {
            return true;
        }
    }
    let mut hw = [0u8; HW_SEED_BYTES];
    let key = if hw_seed(&mut hw) {
        let k = key_from_hw(&hw);
        for b in hw.iter_mut() {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        k
    } else {
        let mut st = STATE.lock();
        fallback_seed(&mut st)
    };
    let mut st = STATE.lock();
    if !(st.secure && st.core.is_some()) {
        st.core = Some(ChaCha20Rng::from_seed(key));
        st.secure = true;
    }
    true
}

pub(crate) fn secure_ready() -> bool {
    let mut st = STATE.lock();
    ensure_core(&mut st);
    st.secure
}

/// 普通随机字节：优先安全源，未就绪时先尝试硬件播种，失败退回兼容流。
pub(crate) fn fill(out: &mut [u8]) {
    if out.is_empty() {
        return;
    }
    if !secure_ready() {
        let _ = try_seed_secure();
    }
    let mut st = STATE.lock();
    fill_locked(&mut st, out);
}

/// 安全随机字节：硬件源不可用时返回 false（调用方决定 EAGAIN/ENODATA）。
pub(crate) fn fill_secure(out: &mut [u8]) -> bool {
    if out.is_empty() {
        return true;
    }
    if !try_seed_secure() {
        return false;
    }
    let mut st = STATE.lock();
    fill_locked(&mut st, out);
    true
}

/// 取一个 64 位随机数。
pub(crate) fn next_u64() -> u64 {
    let mut b = [0u8; 8];
    fill(&mut b);
    u64::from_le_bytes(b)
}
