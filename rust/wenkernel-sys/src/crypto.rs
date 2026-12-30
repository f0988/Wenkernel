// SPDX-License-Identifier: GPL-3.0-or-later
//! 内核密码学原语：摘要/HMAC/AES 复用 RustCrypto（`MIT OR Apache-2.0`、`no_std`、`default-features = false`），CRC 保留本地实现。
//!
//! 用途：NFS / CIFS(v1) / Ceph 等文件系统后端的认证与校验。
//!
//! | 原语 | crate | 说明 |
//! |---|---|---|
//! | MD4 | `md4` 0.11 | CIFS NTLM NT hash |
//! | MD5 | `md-5` 0.11 | NTLMv2 / SMB 签名 |
//! | SHA-256 | `sha2` 0.11 | SMB2 HMAC-SHA256 |
//! | HMAC | `hmac` 0.13 | RFC 2104，底层复用 `md-5` / `sha2` |
//! | AES-128-CBC | `aes` 0.9 + `cipher` 0.5 | NTLMv2 密文 |
//!
//! 约束：内核目标禁用 SSE/SSE2 且不保存 XMM 状态，因此 AES 固定使用 `aes_backend="soft"`，
//! SHA2 固定使用 `sha2_backend="soft"`（见 `.cargo/config.toml` / `Cargo.toml`）。
//!
//! 对外保持原有 `&[u8]` 单次调用接口；CBC 不做 padding，`iv` 只读。

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};

/// AES 块长（字节）。
pub const AES_BLOCK_LEN: usize = 16;
/// AES-128 密钥长度（字节）。
pub const AES128_KEY_LEN: usize = 16;

/// `-EINVAL`：CBC 输入长度不是 16 的倍数。
const EINVAL: i32 = -22;

/* ══════════════════════════════════════════════════════════════════════
 * 一次性消息摘要（上游 `md4` / `md-5` / `sha2`）
 * ══════════════════════════════════════════════════════════════════════ */

/// MD4（RFC 1320）：返回 16 字节小端摘要。
///
/// CIFS NTLM 用它把 UTF-16LE 口令压成 NT 哈希。
pub fn md4(data: &[u8]) -> [u8; 16] {
    use md4::Digest;
    let mut out = [0u8; 16];
    out.copy_from_slice(&md4::Md4::digest(data));
    out
}

/// MD5（RFC 1321）：返回 16 字节摘要。
pub fn md5(data: &[u8]) -> [u8; 16] {
    use md5::Digest;
    let mut out = [0u8; 16];
    out.copy_from_slice(&md5::Md5::digest(data));
    out
}

/// SHA-256（FIPS 180-4）：返回 32 字节摘要。
pub fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let mut out = [0u8; 32];
    out.copy_from_slice(&sha2::Sha256::digest(data));
    out
}

/* ══════════════════════════════════════════════════════════════════════
 * HMAC（RFC 2104，上游 `hmac`）
 * ══════════════════════════════════════════════════════════════════════ */

type HmacMd5 = Hmac<md5::Md5>;
type HmacSha256 = Hmac<sha2::Sha256>;

/// HMAC-MD5（块长 64，摘要 16）。CIFS NTLMv2 响应与 SMB 签名用这一支。
///
/// `hmac` 的 `KeyInit` 对任意长度 key 都返回 `Ok`（超块长时内部先摘要，
/// 正是 RFC 2104 §2 的规则），故下面的 `Err` 分支不可达；保留它只是为了
/// 让本模块维持「无 panic 路径」的承诺。
pub fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = match <HmacMd5 as HmacKeyInit>::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => return [0u8; 16],
    };
    mac.update(data);
    let mut out = [0u8; 16];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

/// HMAC-SHA256（块长 64，摘要 32）。Ceph / NFS 预留。
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = match <HmacSha256 as HmacKeyInit>::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => return [0u8; 32],
    };
    mac.update(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&mac.finalize().into_bytes());
    out
}

/* ══════════════════════════════════════════════════════════════════════
 * AES-128（FIPS-197，上游 `aes`）+ CBC（NIST SP 800-38A）
 * ══════════════════════════════════════════════════════════════════════ */

/// AES-128 分组密码（FIPS-197）句柄。
///
/// 只是一把密钥的可重入句柄，没有内部可变状态 —— 多处并发用它加密不同 IV
/// 的块是安全的。后端按连接各持一份时用 `Clone`（上游 `aes::Aes128` 未实现
/// `Copy`，故本结构体也不实现）。
///
/// 后端选择：本 target 编译时带 `-C target-feature=-sse,-sse2`，`aes` crate
/// 的 `cfg_if` 因此走 fixslice 便携实现（纯整数位切片，无 SIMD 指令），与内核
/// 约束一致。
///
/// **必须**保持 `.cargo/config.toml` 里的 `--cfg aes_backend="soft"`：不设它时
/// `aes` 会在运行时用 `cpufeatures` 探测 AES-NI，命中就跳进 `_mm_aesenc_si128`；
/// 内核没开 `CR4.OSFXSR` 也不保存 XMM，那条路径在真实 CPU 上直接 #UD
/// （QEMU 默认 CPU 没有 AES-NI，启动自测发现不了）。同理 `sha2` 用
/// `force-soft` feature 关掉 SHA-NI 分派。
///
/// 版本注意：`aes` 0.8 的 fixslice 实现会触发 LLVM
/// `Do not know how to split the result of this operator`（关掉 SSE 后无法
/// lower 128 位中间值），**0.8 在本 target 上编不过**；0.9 重写后可以。
#[derive(Clone)]
pub struct Aes128 {
    cipher: aes::Aes128,
}

impl Aes128 {
    /// 密钥展开（由上游 crate 完成，轮密钥常驻本结构体内）。
    pub fn new(key: &[u8; 16]) -> Self {
        Self { cipher: aes::Aes128::new(&aes::Block::from(*key)) }
    }

    /// 加密一个 16 字节块（原地）。
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut b = aes::Block::from(*block);
        self.cipher.encrypt_block(&mut b);
        block.copy_from_slice(b.as_slice());
    }

    /// 解密一个 16 字节块（原地）。
    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        let mut b = aes::Block::from(*block);
        self.cipher.decrypt_block(&mut b);
        block.copy_from_slice(b.as_slice());
    }

    /// CBC 加密（原地，`iv` 只读不回写）。`data.len()` 必须是 16 的倍数，
    /// 否则返回 `Err(-22)` 且不改动 `data`；不做填充。
    ///
    /// 链式 XOR 由本层完成（不用 `cbc` crate）：CIFS/Ceph 需要自己控 IV 且
    /// 明确不要填充，直接按块串更贴近调用方语义。
    pub fn cbc_encrypt(&self, iv: &[u8; 16], data: &mut [u8]) -> Result<(), i32> {
        if data.len() % AES_BLOCK_LEN != 0 {
            return Err(EINVAL);
        }
        let mut prev = *iv;
        for chunk in data.chunks_mut(AES_BLOCK_LEN) {
            let mut blk = [0u8; 16];
            blk.copy_from_slice(chunk);
            let mut i = 0;
            while i < 16 {
                blk[i] ^= prev[i];
                i += 1;
            }
            self.encrypt_block(&mut blk);
            chunk.copy_from_slice(&blk);
            prev = blk;
        }
        Ok(())
    }

    /// CBC 解密（原地，`iv` 只读不回写）。长度约束同 `cbc_encrypt`。
    pub fn cbc_decrypt(&self, iv: &[u8; 16], data: &mut [u8]) -> Result<(), i32> {
        if data.len() % AES_BLOCK_LEN != 0 {
            return Err(EINVAL);
        }
        let mut prev = *iv;
        for chunk in data.chunks_mut(AES_BLOCK_LEN) {
            let mut ct = [0u8; 16];
            ct.copy_from_slice(chunk);
            let mut blk = ct;
            self.decrypt_block(&mut blk);
            let mut i = 0;
            while i < 16 {
                blk[i] ^= prev[i];
                i += 1;
            }
            chunk.copy_from_slice(&blk);
            prev = ct;
        }
        Ok(())
    }
}

/* ══════════════════════════════════════════════════════════════════════
 * CRC32C（Castagnoli）与 CRC32（IEEE 802.3）—— 仍为自研
 * ══════════════════════════════════════════════════════════════════════ */

/// 反射式 CRC 查表，`poly` 用反射形式（CRC32C 0x82F63B78 / CRC32 0xEDB88320）。
const fn build_crc_table(poly: u32) -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ poly } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

const CRC32C_POLY: u32 = 0x82F6_3B78;
const CRC32_POLY: u32 = 0xEDB8_8320;

/// CRC32C（Castagnoli）查表，编译期生成。
const CRC32C_TABLE: [u32; 256] = build_crc_table(CRC32C_POLY);
/// CRC32（IEEE 802.3）查表，编译期生成。
const CRC32_TABLE: [u32; 256] = build_crc_table(CRC32_POLY);

/// CRC32C（Castagnoli，反射多项式 0x82F63B78）。
///
/// `seed` 是**前一段数据的 CRC**（与 Linux `crc32c(seed, buf, len)` 一致），
/// 所以 `crc32c(b, crc32c(a, 0)) == crc32c(a ++ b, 0)`，可分段串。
pub fn crc32c(data: &[u8], seed: u32) -> u32 {
    let mut crc = !seed;
    for &b in data {
        crc = (crc >> 8) ^ CRC32C_TABLE[((crc ^ b as u32) & 0xff) as usize];
    }
    !crc
}

/// CRC32（IEEE 802.3 / 以太网 / SMB 校验和，反射多项式 0xEDB88320）。
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc = (crc >> 8) ^ CRC32_TABLE[((crc ^ b as u32) & 0xff) as usize];
    }
    !crc
}

/* ══════════════════════════════════════════════════════════════════════
 * 自测
 * ══════════════════════════════════════════════════════════════════════ */

/// 十六进制字面量 → 定长字节数组（仅自测用，写测试向量时可读性优先）。
fn hex<const N: usize>(s: &str) -> [u8; N] {
    let b = s.as_bytes();
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N && 2 * i + 1 < b.len() {
        out[i] = (hexval(b[2 * i]) << 4) | hexval(b[2 * i + 1]);
        i += 1;
    }
    out
}

fn hexval(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => 0,
    }
}

/// 自测：覆盖任务要求的全部向量 + 边界/错误路径。1 PASS / 0 FAIL。
///
/// 每个失败项打印一行 `[crypto] <case> FAIL`；全部通过打印
/// `[crypto] selftest PASS`。正常启动只有后一行。
///
/// 这批向量是上游实现替换的回归网：向量不变、实现换掉，全绿即逐字节等价。
pub fn selftest() -> i32 {
    let mut fails: u32 = 0;
    macro_rules! chk {
        ($name:literal, $ok:expr) => {
            if !$ok {
                fails += 1;
                crate::klog!("[crypto] {} FAIL", $name);
            }
        };
    }

    /* ── MD4（RFC 1320 附录 A.5）──────────────────────────────── */
    chk!("md4_empty", md4(b"") == hex::<16>("31d6cfe0d16ae931b73c59d7e0c089c0"));
    chk!("md4_abc", md4(b"abc") == hex::<16>("a448017aaf21d8525fc10ae87aa6729d"));
    /* 55 / 56 字节是 `0x80` 后是否还要多吃一块的分界，专打填充路径。 */
    chk!("md4_len55", md4(&[b'a'; 55]) == hex::<16>("c889c81dd86c4d2e025778944ea02881"));
    chk!("md4_len56", md4(&[b'a'; 56]) == hex::<16>("d5f9a9e9257077a5f08b0b92f348b0ad"));

    /* ── MD5（RFC 1321 附录 A.5）──────────────────────────────── */
    chk!("md5_empty", md5(b"") == hex::<16>("d41d8cd98f00b204e9800998ecf8427e"));
    chk!("md5_abc", md5(b"abc") == hex::<16>("900150983cd24fb0d6963f7d28e17f72"));
    chk!("md5_len55", md5(&[b'a'; 55]) == hex::<16>("ef1772b6dff9a122358552954ad0df65"));
    chk!("md5_len56", md5(&[b'a'; 56]) == hex::<16>("3b0c8ac703f828b04c6c197006d17218"));
    chk!("md5_len64", md5(&[b'a'; 64]) == hex::<16>("014842d480b571495a4a0363793f7367"));

    /* ── SHA-256（FIPS 180-4）────────────────────────────────── */
    chk!(
        "sha256_empty",
        sha256(b"") == hex::<32>("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    chk!(
        "sha256_abc",
        sha256(b"abc") == hex::<32>("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );

    /* ── HMAC（RFC 2202 case 1 / RFC 4231 case 1）────────────── */
    let k16 = [0x0bu8; 16];
    chk!(
        "hmac_md5_rfc2202_1",
        hmac_md5(&k16, b"Hi There") == hex::<16>("9294727a3638bb1c13f48ef8158bfc9d")
    );
    let k20 = [0x0bu8; 20];
    chk!(
        "hmac_sha256_rfc4231_1",
        hmac_sha256(&k20, b"Hi There")
            == hex::<32>("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    );
    /* 长密钥路径：> 64 字节先摘要内垫。等价性检查——与「先摘要成 16 字节
     * 再当短 key」必须逐字节相同。 */
    let long_key = [0xaau8; 100];
    let dk = md5(&long_key);
    let mut dk64 = [0u8; 64];
    dk64[..16].copy_from_slice(&dk);
    chk!("hmac_md5_long_key", hmac_md5(&long_key, b"data") == hmac_md5(&dk64, b"data"));

    /* ── AES-128 FIPS-197 附录 C.1 ───────────────────────────── */
    let key = hex::<16>("000102030405060708090a0b0c0d0e0f");
    let aes = Aes128::new(&key);
    let mut blk = hex::<16>("00112233445566778899aabbccddeeff");
    let blk_pt = blk;
    aes.encrypt_block(&mut blk);
    chk!("aes128_encrypt_fips197_c1", blk == hex::<16>("69c4e0d86a7b0430d8cdb78070b4c55a"));
    aes.decrypt_block(&mut blk);
    chk!("aes128_decrypt_fips197_c1", blk == blk_pt);

    /* ── AES-128 FIPS-197 附录 B（另一把 key，独立验密钥展开）── */
    let key_b = hex::<16>("2b7e151628aed2a6abf7158809cf4f3c");
    let aes_b = Aes128::new(&key_b);
    let mut blk_b = hex::<16>("3243f6a8885a308d313198a2e0370734");
    let blk_b_pt = blk_b;
    aes_b.encrypt_block(&mut blk_b);
    chk!("aes128_encrypt_fips197_b", blk_b == hex::<16>("3925841d02dc09fbdc118597196a0b32"));
    aes_b.decrypt_block(&mut blk_b);
    chk!("aes128_decrypt_fips197_b", blk_b == blk_b_pt);

    /* ── CBC（NIST SP 800-38A F.2.1，两段）+ 往返 ────────────── */
    let iv = hex::<16>("000102030405060708090a0b0c0d0e0f");
    let mut cbc = hex::<32>("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
    let cbc_pt = cbc;
    if aes_b.cbc_encrypt(&iv, &mut cbc).is_ok() {
        chk!(
            "aes128_cbc_sp800_38a",
            cbc == hex::<32>("7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2")
        );
        let dec_ok = aes_b.cbc_decrypt(&iv, &mut cbc).is_ok();
        chk!("aes128_cbc_roundtrip", dec_ok && cbc == cbc_pt);
    } else {
        chk!("aes128_cbc_sp800_38a", false);
        chk!("aes128_cbc_roundtrip", false);
    }

    /* 往返一致性（任务指定的那把 key、全零 IV、32 字节数据）。 */
    let zero_iv = [0u8; 16];
    let mut rt = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        rt[i] = i as u8;
        i += 1;
    }
    let rt_orig = rt;
    let enc_ok = aes.cbc_encrypt(&zero_iv, &mut rt).is_ok();
    let ct_differs = rt != rt_orig;
    let dec_ok = enc_ok && ct_differs && aes.cbc_decrypt(&zero_iv, &mut rt).is_ok();
    chk!("cbc_zero_iv_roundtrip", dec_ok && rt == rt_orig);

    /* 非整块长度必须报 -EINVAL，且不能改动数据。 */
    let mut bad = [0u8; 20];
    let bad_orig = bad;
    chk!(
        "cbc_reject_partial_block",
        aes.cbc_encrypt(&zero_iv, &mut bad) == Err(-22) && bad == bad_orig
    );

    /* ── CRC ─────────────────────────────────────────────────── */
    chk!("crc32c_check", crc32c(b"123456789", 0) == 0xE306_9283);
    chk!("crc32_check", crc32(b"123456789") == 0xCBF4_3926);
    /* 分段串（seed 语义）应与一次性计算结果一致。 */
    chk!(
        "crc32c_chained_matches_once",
        crc32c(b"6789", crc32c(b"12345", 0)) == crc32c(b"123456789", 0)
    );

    if fails == 0 {
        crate::klog!("[crypto] selftest PASS");
        1
    } else {
        crate::klog!("[crypto] selftest FAIL: {} case(s)", fails);
        0
    }
}
