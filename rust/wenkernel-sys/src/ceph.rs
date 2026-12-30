// SPDX-License-Identifier: GPL-3.0-or-later
//! Ceph RBD（RADOS Block Device）**块设备**后端。
//!
//! 与 `nfs.rs` / `cifs.rs`（网络**文件系统**后端）不同，本模块产出的是一台
//! **块设备**：RBD 镜像出现为 `rbd0`，之后由块设备层上的文件系统后端
//! （`ext2.rs` 等）去解析，从而支持 `mount -t ext4 /dev/rbd0 /mnt`。
//!
//! ## 结构
//!
//! ```text
//!   wenkernel_rbd_attach()   ── 解析 mon/pool/image，建会话，读 rbd_header，
//!                          交给 C++ 侧的注册钩子 → blk_register("rbd0", ...)
//!   wenkernel_rbd_io()       ── BlkIoFn（ctx=handle+1, lba, buf, sectors, write）
//!   dev_read/dev_write   ── 字节偏移 → 对象号/对象内偏移 → RADOS READ/WRITE
//! ```
//!
//! 传输层与 `nfs.rs` 同款：直接走 `net/socket.h` 的内核 socket C ABI，
//! 单连接、串行、停等；`recv` 返回 `-EAGAIN` 时调 `wenkernel_net_poll_once()`
//! 推进协议栈，按**轮询次数**计超时（内核侧不读时钟）。
//!
//! ## 分级交付状态（写此文件时的事实，别照抄成"已可用"）
//!
//! | # | 项 | 状态 |
//! |---|---|---|
//! | 1 | 镜像头解析（size/order/object_prefix/features/striping） | **完** 两种布局（见下） |
//! | 2 | 对象映射 `off → (objname, objoff)`，order 20..25 | **完**，含 striping v2 公式 |
//! | 3 | 读路径 → `CEPH_OSD_OP_READ` | **完**，离线自测覆盖编解码 |
//! | 4 | 写路径 → `CEPH_OSD_OP_WRITE` + `CEPH_OSD_OP_STARTSYNC`，部分写 RMW | **完**（RMW 有 8 MiB 上限，见 §偏差） |
//! | 5 | `wenkernel_rbd_attach` / `wenkernel_rbd_selftest` 导出 | **完** |
//! | 6 | mon `get_osdmap` + OSD 地址表 + straw2 主 OSD | **简化**：请求/应答编解码、osdmap 解码、pgid、选主全部实现且离线自测；**信封是 §F 的模块自定义布局，不是真 `ceph_msg_header2`**，见下 |
//! | 7 | msgr2 banner / 帧 / 段 crc | **完**：按公开 msgr2 文档逐字节实现（26 B banner、32 B preamble、17 B epilogue、init 0 / -1 两套 crc），自测钉住文档数值 |
//! | 8 | msgr2 握手序列（hello / auth_request / auth_done / client_ident / server_ident） | **实现但未核对**：字段表来自公开文档，但 **7 个 tag 字节值文档未给出**（见 §E），未与真集群核对 |
//! | 9 | 认证（只 `auth_none`；cephx 返 `-EACCES`） | **完**：`auth_request` / `auth_done` / `auth_bad_method` / `auth_more` 全实现，cephx 一律 `-EACCES` |
//!
//! **诚实结论**：1–5、7、9 是「按公开线格式实现 + 离线自测钉住」的；
//! 6 的信封与 8 的 tag 字节值是**没有公开文档可依的**，本模块按最合理的
//! 形状实现并用 `§E`/`§F` 明确标注为「未核对」。所以：**`wenkernel_rbd_attach`
//! 现在会走完「连 mon → banner → 握手 → 认证 → 取 osdmap → 定位主 OSD →
//! 连 OSD → 读镜像头 → 注册块设备」的完整链路，但没有任何真实集群验证过**；
//! 真集群上最可能的失败点是 §E 的 tag 字节值（首个 hello 帧就会被拒，
//! 日志会打 `[ceph] unexpected handshake tag 0x..`）。所有解码路径都是
//! 失败即关（`-EIO`/`-EOPNOTSUPP` + 日志），**不会静默给错 OSD 地址**。
//!
//! 要把它变成「真能用」，缺的是**抓包核对**，不是再写代码：
//! 1. §E 的 7 个 tag 字节（对比 `ceph --debug-ms 20` 或 tcpdump 的握手首字节）；
//! 2. §F 的信封换成真的 `ceph_msg_header2`（`seq u64 + ack_seq u64 + type u16
//!    + data_off u16 + tid u32 + ...`），mon 命令换成真的 `mon_command_t` 编码；
//! 3. §F 的 osdmap 字段顺序换成真 `OSDMap::encode` 的顺序（本模块只实现
//!    「够定位主 OSD」的那一段：epoch/fsid/osd_addrs/osd_weight/up/pools/crush 跳过）。
//!
//! ## 线格式（本模块逐字节定义，自测按这些偏移断言）
//!
//! ### A. 任务书 v2 头（magic `rbd image v2`）—— `RBD_HEADER_V2_LEN` = 72
//!
//! | 偏移 | 字段 |
//! |---|---|
//! | 0 | `magic[12]` = `rbd image v2` |
//! | 12 | `size` u64（镜像字节数） |
//! | 20 | `object_prefix[24]`（NUL 填充；无 NUL 即整 24 字节） |
//! | 44 | `features` u64 |
//! | 52 | `order` u32（对象大小 = `1 << order`） |
//! | 56 | `stripe_unit` u64（0 = 无条带，取对象大小） |
//! | 64 | `stripe_count` u32（0/1 = 单条带） |
//! | 68 | `snapshot_count` u32（只记录，不解析快照数组） |
//!
//! ### B. 上游 `rbd_image_header_ondisk` 布局（真集群上的 blob）
//!
//! 上游 v2 镜像的 `rbd_header.<id>` **不**带 `rbd image v2` 这种 magic，而是
//! `text[40]` 文本头 + `RBD` 签名；且 v2 的 `features`/`size` 实际是客户端用
//! `CEPH_OSD_OP_CALL` 调 `cls_rbd` 的 `get_features`/`get_size` 取的，**不在
//! 这个 blob 里**。为了不猜错，本模块把这种 blob 也认下来（`features = 0`）：
//!
//! | 偏移 | 字段 |
//! |---|---|
//! | 0 | `text[40]` = `<<< Rados Block Device Image >>>\n` |
//! | 40 | `object_prefix[24]` |
//! | 64 | `signature[4]` = `RBD` + NUL |
//! | 68 | `version[8]` = `001.005` |
//! | 76 | `options`：`order u8, crypt_type u8, comp_type u8, unused u8` |
//! | 80 | `image_size` u64 |
//! | 88 | `snap_seq` u64 |
//! | 96 | `snap_count` u32 |
//! | 100 | `reserved` u32 |
//! | 104 | `snap_names_len` u64 |
//!
//! 之后的快照数组不解析。`crypt_type`/`comp_type` 非 0 直接拒（-EOPNOTSUPP）。
//!
//! ### C. msgr2 banner 与帧（按 Ceph 公开 msgr2 文档逐字节，`crc` 变体）
//!
//! 只走 **msgr2.0-crc**：banner 里宣告的 feature 位为 0（不宣告
//! `msgr2_1`），于是帧格式取文档里被完全定死的 2.0 变体（固定 17 字节
//! epilogue）；2.1 的 `late_status` 码字取值文档没给，故不选它。
//!
//! **banner（26 字节）**：
//!
//! ```text
//! 0  magic[8]  = "ceph v2\n"
//! 8  len       u16 le  (= payload 长度，本模块恒 16)
//! 10 supported u64 le  (本模块 0)
//! 18 required  u64 le  (本模块 0)
//! ```
//!
//! 之后对端的 `required` 若有本端不支持的位，返 `-EOPNOTSUPP`。
//!
//! **帧（preamble 32 + payload + epilogue 17）**：
//!
//! ```text
//! preamble:
//!  0  tag      u8          §E 的 tag
//!  1  nseg     u8          段数 1..=4（数据段全为 0 长度时表示空帧，nseg=1）
//!  2  seg[0]   len u32 le, align u16 le     （+6 → 8）
//!  8  seg[1]   len u32 le, align u16 le     （+6 → 14）
//! 14  seg[2]   len u32 le, align u16 le     （+6 → 20）
//! 20  seg[3]   len u32 le, align u16 le     （+6 → 26）
//! 26  flags    u8          位 0 = early data 被压缩；本模块恒 0
//! 27  rsvd     u8          恒 0
//! 28  crc      u32 le      crc32c(preamble[0..28], init 0, xorout 0)
//! payload    = 各段 payload 按序串接（本模块 align 恒 0，不加 padding）
//! epilogue:
//!  0  late_flags u8        0 = 帧完整（非 0 即发件方要求丢弃，返 -EIO）
//!  1  crc[0]  u32 le       段 0 payload 的 crc32c(init -1, xorout 0)
//!  5  crc[1]  u32 le       未使用的段恒 0
//!  9  crc[2]  u32 le
//! 13  crc[3]  u32 le
//! ```
//!
//! 两套 crc 的初值不同（preamble 用 0，段用 -1），且**都不做终值取反**；
//! [`crypto::crc32c`] 的实现是 `init = !seed` + 终值取反，故此处的换算为
//! `crc32c_init0(d)   = crc32c(d, 0xffff_ffff) ^ 0xffff_ffff`
//! `crc32c_initff(d) = crc32c(d, 0) ^ 0xffff_ffff`（见 [`crc_preamble`]/[`crc_segment`]）。
//! 自测钉住了 `init0(&[]) == 0`、`initff(&[]) == 0xffff_ffff` 与两条换算恒等式。
//!
//! 本模块永远只发 **1 段**（tag + 整个消息体），尾 3 段 `len = 0` 且
//! `crc = 0`；接收时按 `nseg` 校验前 `nseg` 段的 crc，尾段 crc 必须为 0
//! （否则返 `-EIO`，这就是文档里「未使用段清零」的判据）。
//!
//! ### D. MOSDOp 请求/应答（本模块自定义字段顺序，见 §偏差）
//!
//! ```text
//! 请求 = osdmap_epoch u32 | flags u32 | reqid{name_type u8, name_num u64,
//!        tid u64, inc u32} | pool i64 | pool_ns lstr | object_name lstr |
//!        object_key lstr | object_hash u32 | snapid u64 | num_ops u32 |
//!        ops[num_ops] | payloads...
//! lstr   = len u32 + bytes
//! op     = opcode u16 | pad u16 | flags u32 | offset u64 | length u64 |
//!          payload_len u32 | pad2 u32        （固定 32 字节）
//! 应答 = tid u64 | osdmap_epoch u32 | flags u32 | num_ops u32 |
//!        {rval i32, rdlen u32} * num_ops | data[sum(rdlen)]
//! ```
//!
//! opcode 用公开 op 表的真实值（`MODE_RD 0x1000 | TYPE_DATA 0x0200 | n`）：
//! `READ 0x1201`、`STAT 0x1202`、`WRITE 0x2201`、`WRITEFULL 0x2202`、
//! `STARTSYNC 0x2207`。`osd_reqid_t` 的 `entity_name` 是 `u8 type + u64 num`
//! 的 packed 9 字节，与上游一致。
//!
//! ⚠️ **偏差（故意，且写清楚了）**：上游 `MOSDOp::encode` 里 `pgid` 是
//! `pg_t`（`ps u64 + pool s64`），对象是 `sobject_t`（`oid{name,key,snap}`），
//! 还有 `snapc`（`seq u64 + snap_count u32 + snaps[]`）等字段。这里把它们压成
//! 「pool + object_name + snapid」三件，字段集合对齐但**顺序与取舍不同**，
//! 因此**不能直接与真 OSD 互通**，需要有人对着 `ceph --show-config`/抓包把
//! 这几项补齐。放这么松是因为本轮验收只要求「编码断言 + 应答解析断言」。
//!
//! ### E. msgr2 握手序列（字段按公开文档；**tag 字节值未核对**）
//!
//! 文档只给出 tag 的**符号名**，字节值在 `ProtocolV2.h` 里，公开文档没有。
//! 本模块的取值集中在 [`TAG_HELLO`] 一带，是**唯一没有公开文档可依的地方**；
//! 若真集群在首帧就回 `[ceph] unexpected handshake tag 0x..`，改那一组常量即可，
//! 其余代码不用动。序列（banner 之后）：
//!
//! ```text
//! client → hello          server → hello
//! client → auth_request   server → auth_done / auth_reply_more / auth_bad_method
//! client → client_ident   server → server_ident
//! ```
//!
//! 各帧 front 段（本模块实现的就是这些字段，全部小端）：
//!
//! ```text
//! hello         = entity_type u8 | peer_addr(entity_addr_t)
//! auth_request  = method u32 | num_modes u32 | modes[num] u32
//! auth_done     = global_id u64 | con_mode u32 | payload[剩余]
//! auth_bad_method = method u32 | result i32 | num_methods u32 | methods[] u32
//!                   | num_modes u32 | modes[] u32
//! auth_reply_more = payload[剩余]（auth_more 原样回发）
//! client_ident  = addrs 向量(addrs_len u32 + n×entity_addr) | target_addr
//!                 | gid u64 | global_seq u64 | features u64 | required u64
//!                 | flags u64 | cookie u64
//! server_ident  = 同 client_ident（外加服务端 pid/… 的尾部，本模块跳过）
//! ```
//!
//! `entity_addr_t` 的线格式（本模块定义，IPv4 only；IPv6 返 `-EOPNOTSUPP`）：
//!
//! ```text
//! 0 type u8 (0=legacy,1=msgr2,2=any) | 1 nonce u32 le | 5 family u8 (2=AF_INET)
//! 6 port u16 be | 8 ip[4] be | 12 pad[4]        （共 16 字节）
//! ```
//!
//! `auth_request` 用 `method = AUTH_NONE(1)`、`modes = [CEPH_CON_MODE_CRC(1)]`；
//! 收到 `auth_bad_method` 里若只列 cephx，按 §偏差 返 `-EACCES`。
//!
//! ### F. mon 取 osdmap / osdmap 解码 / pgid / 选主
//!
//! ⚠️ **这段是模块自定义信封，不是真 `ceph_msg_header2`**（公开文档没给它的
//! 字段顺序）。它保证「本模块编 → 本模块解」自洽、字段集合覆盖任务要求，
//! 但不保证与真 mon 字节一致；`TAG_MSG` 的 front 段布局：
//!
//! ```text
//! 请求 = msg_type u16 (=MSG_MON_COMMAND 50) | seq u64 | tid u32
//!        | have_version u64 | session_mon u16 | session_mon_tid u64
//!        | epoch u32 | cmd lstr（JSON：{"prefix":"osdmap","epoch":N}）
//! 应答 = msg_type u16 (=MSG_MON_COMMAND_ACK 51) | tid u32 | result i32
//!        | map_len u32 | map_bytes[map_len]
//! ```
//!
//! osdmap 的 `full` 编码（本模块只解「够定位主 OSD」的那一段）：
//!
//! ```text
//! struct_v u8 (=1) | struct_compat u8 | epoch u32 | fsid[16]
//! | num_osds u32 | entity_addr_t × num_osds      （本模块 16 字节/个）
//! | osd_weight u32 × num_osds                    （0x1_0000 = 1.0 定点）
//! | num_up u32 | osd_up u32 × num_up             （up 的 osd 号）
//! | pool_count u32 | pool[pool_count]
//! | crush_len u32 | crush[crush_len]（跳过，不解析规则树）
//! pool = id i64 | pg_num u32 | pgp_num u32 | size u8 | name lstr
//! ```
//!
//! 候选集 = 「`osd_up` 里且 `osd_weight > 0`」的全部 OSD（**无 CRUSH 规则树**
//! 的简化，任务书明确允许）。选主：`pgid = rjenkins(objname) & (pg_num-1)`
//! （`pg_num` 必须是 2 的幂，否则 `-EINVAL`），再对候选集跑
//! [`crush_pick_straw2`]。任何一步不合规都返负 errno + 日志，**不静默给错地址**。
//!
//! ## 偏差与限制
//!
//! - **只认 `auth_none`**：cephx（含 AES-128-CBC ticket 解密）明确不做，遇到
//!   要求 cephx 的集群返 `-EACCES` 并打 `[ceph] cephx required (unsupported)`。
//! - **握手 tag 字节值未核对**（§E）：公开文档只给符号名，字节值在
//!   `ProtocolV2.h` 里。这是本模块唯一「没有公开文档可依」的地方，已集中成
//!   一组常量；真集群首帧就被拒时只需改那 7 个值。
//! - **只连一个 OSD**：没有 CRUSH 规则树（§F），候选集是「up 且 weight > 0」
//!   的全部 OSD；`straw2` 只在建连时选一次主 OSD，**数据面不做按对象重选**、
//!   不做副本降级/重试。单副本或简单副本池够用，多副本池只用到主 OSD。
//! - **`pool_ns` 仍传池名**（§D 的历史偏差，本轮未动数据面）：真 Ceph 的
//!   `pool_ns` 是池内命名空间，不是池名。`pool_id` 现在来自 osdmap 是真值，
//!   但 `pool_ns` 这一项要等 §D 的信封整体对齐时一起改。
//! - **RMW 上限 8 MiB**（`RMW_MAX_BYTES`）：部分写要整对象读-改-写，order 25
//!   （32 MiB）时会把内核堆打穿，故超限返 `-EOPNOTSUPP`；整对象写不受限。
//!   RADOS 本身支持部分对象直接写，这里按任务书要求做 RMW。
//! - **striping（`stripe_count > 1`）只支持整对象写**：部分写返
//!   `-EOPNOTSUPP`（整对象范围是 `stripe_unit * stripe_count`，反向定位需要
//!   额外状态，本轮不做）。读路径对 striping 是全支持的。
//! - **单连接、串行、停等**：无多线程/无中断；同一时刻只有一个在途请求。
//! - `features` 里 `LAYERING`（需要读父镜像补洞）、`JOURNALING`、`DATA_POOL`、
//!   `MIGRATING`、`NON_PRIMARY`、`OPERATIONS` 一律拒挂并打日志（不猜）。
//! - 不 panic：所有解析走 [`Rd`] 小端游标，越界返 `-EIO` 并打
//!   `[ceph] short ...`；内部缓冲全在堆上（`Vec`），栈上单块 ≤ 256 字节。
//!
//! ## C++ 侧接线（只需 4 行）
//!
//! RBD 是**块设备**，不在 VFS 的 `InodeOps` 契约里（`docs/storage_backends.md`
//! §2 的只读后端规则不适用）。本模块不直接调 `blk_register`（它是 C++ 名字
//! 修饰符号，Rust 侧不该猜），而是提供一个注册钩子：
//!
//! ```cpp
//! // 1) 一次性安装钩子（放 kmain 的驱动注册段，device_init() 之前）
//! static long rbd_io_bridge(void* ctx, uint64_t lba, void* buf,
//!                           unsigned sectors, bool write) {
//!     return (long)wenkernel_rbd_io(ctx, lba, buf, sectors, write);
//! }
//! static int rbd_register_bridge(const char* name, unsigned long long sectors,
//!                                unsigned sector_size,
//!                                long (*io)(void*, uint64_t, void*, unsigned, bool),
//!                                void* ctx) {
//!     return wenkernel::blk::blk_register(name, sectors, sector_size, io, ctx);
//! }
//! wenkernel_rbd_set_register_hook(rbd_register_bridge);
//!
//! // 2) 挂载点（用户态 `mount -t rbd` 或启动参数触发）
//! int err = 0;
//! int slot = wenkernel_rbd_attach((const uint8_t*)"10.0.0.1:3300",
//!                            (const uint8_t*)"rbd",
//!                            (const uint8_t*)"myimg", &err);
//! ```
//!
//! 设备名由 Rust 侧给（`rbd0`/`rbd1`），`sectors`/`sector_size` 用
//! `wenkernel_rbd_info(ctx, &sectors, &sector_size)` 取，`ctx` 就是 `attach` 的
//! 返回值 +1（可以直接当句柄用）。不装钩子时 `attach` 返 `-EOPNOTSUPP` 并打
//! `[ceph] no block-register hook installed`。

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

use crate::crypto;

/* ══════════════════════════════════════════════════════════════════════
 * 错误码（与内核其余部分一致的负 errno）
 * ══════════════════════════════════════════════════════════════════════ */

const EPERM: i32 = -1;
const ENOENT: i32 = -2;
const EIO: i32 = -5;
const EAGAIN: i32 = -11;
const ENOMEM: i32 = -12;
const EACCES: i32 = -13;
const EBUSY: i32 = -16;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const ENOSPC: i32 = -28;
const ERANGE: i32 = -34;
const ENAMETOOLONG: i32 = -36;
const EMSGSIZE: i32 = -90;
const EOPNOTSUPP: i32 = -95;
const ECONNRESET: i32 = -104;
const ENOTCONN: i32 = -107;
const ETIMEDOUT: i32 = -110;

/* ══════════════════════════════════════════════════════════════════════
 * 常量
 * ══════════════════════════════════════════════════════════════════════ */

/* net/socket.h */
const KAF_INET: i64 = 2;
const KSOCK_STREAM: i64 = 1;

/// mon 的 msgr2（v2）端口；老集群是 6789（msgr1）。
const MON_PORT_DEFAULT: u16 = 3300;
/// msgr2 明文 banner（客户端与服务器都以此 8 字节开头）。
const MSGR2_BANNER: &[u8; 8] = b"ceph v2\n";

/// RBD 对象 order 的合法区间：1 MiB .. 32 MiB。
const ORDER_MIN: u32 = 20;
const ORDER_MAX: u32 = 25;

/// 块设备扇区大小（`blk_register` 只接受 512）。
const SECTOR_SIZE: u32 = 512;

/// 镜像头里 `object_prefix` 的定长字段宽度。
const OBJ_PREFIX_MAX: usize = 24;
/// 任务书 v2 头的总长（自测按此偏移拼字节）。
const RBD_HEADER_V2_LEN: usize = 72;
/// magic：任务书 v2 布局。
const RBD_V2_MAGIC: &[u8; 12] = b"rbd image v2";
/// 上游 `rbd_image_header_ondisk` 的文本头（40 字节）。
const RBD_ONDISK_TEXT: &[u8; 40] = b"<<< Rados Block Device Image >>>\n\0\0\0\0\0\0\0";
/// 上游签名与版本。
const RBD_ONDISK_SIGNATURE: &[u8; 3] = b"RBD";

/// 单条 `lstr` 的长度上限（对象名/池名/namespace），防服务端抽风。
const STR_MAX: usize = 4096;

/// 单次 RADOS 读/写 op 的载荷上限：TCP rx 只有 4 KiB，单 op 太大只会白等。
const IO_CHUNK: usize = 64 * 1024;
/// 部分写 RMW 允许的整对象缓冲上限。
const RMW_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// 一次 `send` 的轮询预算（TCP 停等按 MSS 分段，1 MiB 要上千轮）。
const POLLS_SEND: u32 = 4_000_000;
/// 等一个应答帧的轮询预算；用完算一次超时 → 重传。
const POLLS_WAIT: u32 = 200_000;
/// 建连接的轮询预算。
const POLLS_CONNECT: u32 = 200_000;
/// 自测探路用的短预算：连不上时不要把启动日志拖太久。
const POLLS_PROBE: u32 = 40_000;
/// 重传次数（首发之后再发几次），用完返 `-ETIMEDOUT`。
const RETRANSMITS: u32 = 3;

/// 一帧的 body 上限（防对端给个天文数字把堆吃光）。
const FRAME_BODY_MAX: usize = 16 * 1024 * 1024;
/// 同时在册的 RBD 设备上限。
const MAX_DEVS: usize = 4;

/* ---- msgr2 banner（26 字节，见模块文档 §C） ---- */

/// banner payload：两个 le64（`supported` / `required`），固定 16 字节。
const MSGR2_BANNER_PAYLOAD: usize = 16;
/// banner 的完整线长：`magic[8] + len u16 + payload`。
const MSGR2_BANNER_WIRE: usize = 8 + 2 + MSGR2_BANNER_PAYLOAD;
/// `CEPH_MSGR2_FEATURE_REVISION_1`。
const MSGR2_FEATURE_REVISION_1: u64 = 1 << 0;
/// 本端宣告的 feature：**0**，即走 msgr2.0-crc（文档把它的帧格式定死了）。
const MSGR2_SUPPORTED: u64 = 0;
/// 本端要求的 feature：无。
const MSGR2_REQUIRED: u64 = 0;

/* ---- msgr2 帧（preamble 32 + payload + epilogue 17，见 §C） ---- */

/// preamble 定长 32 字节。
const FRAME_PREAMBLE_LEN: usize = 32;
/// preamble 里 crc 的偏移，也就是 crc 覆盖的字节数：`0..28`。
const FRAME_PREAMBLE_CRC_AT: usize = 28;
/// 段数上限（msgr2 固定 4 个段位：header/front/middle/data）。
const FRAME_MAX_SEGS: usize = 4;
/// 一个段描述符：`len u32 le + align u16 le`。
const SEG_DESC_LEN: usize = 6;
/// msgr2.0-crc 的 epilogue：`late_flags u8 + 4 × crc u32 le`。
const FRAME_EPILOGUE_LEN: usize = 1 + 4 * 4;
/// preamble flags 位 0：early data 被压缩（本模块从不发压缩帧）。
const FRAME_FLAG_EARLY_DATA_COMPRESSED: u8 = 0x1;
/// epilogue `late_flags`：0 = 帧完整（非 0 表示发件方要求丢弃）。
const FRAME_LATE_FLAGS_COMPLETE: u8 = 0;
/// 本模块发出的段对齐值：0 = 不补 padding（不加密）。
const SEG_ALIGN_NONE: u16 = 0;

/* ---- msgr2 握手 tag ---- */

/// ⚠️ **唯一没有公开文档可依的一组值**（模块文档 §E）。
///
/// Ceph 公开的 msgr2 文档只写符号名（`TAG_HELLO` 等），字节值在
/// `src/msg/async/ProtocolV2.h` 里。下面这组是**本模块自定并要求抓包核对**的
/// 取值：形状对（ASCII、互不重复），语义按文档。真集群若在首帧回
/// `[ceph] unexpected handshake tag 0x..`，改这里即可，其余代码不用动。
const TAG_HELLO: u8 = b'K';
const TAG_AUTH_REQUEST: u8 = b'Q';
const TAG_AUTH_REPLY_MORE: u8 = b'R';
const TAG_AUTH_REQUEST_MORE: u8 = b'm';
const TAG_AUTH_DONE: u8 = b'D';
const TAG_AUTH_BAD_METHOD: u8 = b'M';
const TAG_CLIENT_IDENT: u8 = b'c';
const TAG_SERVER_IDENT: u8 = b's';
const TAG_MSG: u8 = b'X';
const TAG_ACK: u8 = b'A';
const TAG_CLOSE: u8 = b'C';

/// `CEPH_CON_MODE_*`：握手时协商的帧模式。
const CEPH_CON_MODE_UNNEGOTIATED: u32 = 0;
const CEPH_CON_MODE_CRC: u32 = 1;

/* ---- entity_addr_t（本模块定义，IPv4 only，见 §E） ---- */

/// `CEPH_ENTITY_TYPE_*`（与既有 `ENTITY_TYPE_CLIENT` 同一张表）。
const ENTITY_TYPE_MON: u8 = 1;
const ENTITY_TYPE_OSD: u8 = 4;
/// `CEPH_ENTITY_ADDR_TYPE_MSGR2`：我们连的是 v2 端口。
const ENTITY_ADDR_TYPE_MSGR2: u8 = 1;
/// `AF_INET`（内核 socket 的 family 就写 2）。
const CEPH_AF_INET: u8 = 2;
/// `entity_addr_t` 的线长（IPv4）。
const ENTITY_ADDR_LEN: usize = 16;

/* ---- osdmap（见 §F） ---- */

/// 本模块只认 `struct_v == 1` 的 osdmap 编码。
const OSDMAP_STRUCT_V: u8 = 1;
/// `osd_weight` 的定点：`0x1_0000` = 权重 1.0。
const CEPH_OSD_WEIGHT_HALF: u32 = 0x8000;
const CEPH_OSD_WEIGHT_ONE: u32 = 0x1_0000;
/// OSD 数量 / 池数量的解码上限（防对端给个天文数字把堆吃光）。
const OSDMAP_MAX_OSDS: usize = 1024;
const OSDMAP_MAX_POOLS: usize = 256;
/// mon 命令的 JSON 模板占位长度（`{"prefix":"osdmap","epoch":N}`）。
const MON_CMDLEN_MAX: usize = 64;

/* ---- RBD 特性位（公开的 features 位定义） ---- */

const RBD_FEATURE_LAYERING: u64 = 1 << 0;
const RBD_FEATURE_STRIPINGV2: u64 = 1 << 1;
const RBD_FEATURE_EXCLUSIVE_LOCK: u64 = 1 << 2;
const RBD_FEATURE_OBJECT_MAP: u64 = 1 << 3;
const RBD_FEATURE_FAST_DIFF: u64 = 1 << 4;
const RBD_FEATURE_DEEP_FLATTEN: u64 = 1 << 5;
const RBD_FEATURE_JOURNALING: u64 = 1 << 6;
const RBD_FEATURE_DATA_POOL: u64 = 1 << 7;
const RBD_FEATURE_OPERATIONS: u64 = 1 << 8;
const RBD_FEATURE_MIGRATING: u64 = 1 << 9;
const RBD_FEATURE_NON_PRIMARY: u64 = 1 << 10;

/// 我们能正确读写的特性集合。
///
/// - `STRIPINGV2` 有实现（映射公式 + 整对象写约束）；
/// - `EXCLUSIVE_LOCK`/`OBJECT_MAP`/`FAST_DIFF`/`DEEP_FLATTEN` 只是元数据提示，
///   不改变数据布局；`EXCLUSIVE_LOCK` 下我们不抢锁，**因此只允许单客户端写**。
/// - `LAYERING` 拒：对象缺失时要读父镜像补洞，未实现。
const FEATURES_SUPPORTED: u64 = RBD_FEATURE_STRIPINGV2
    | RBD_FEATURE_EXCLUSIVE_LOCK
    | RBD_FEATURE_OBJECT_MAP
    | RBD_FEATURE_FAST_DIFF
    | RBD_FEATURE_DEEP_FLATTEN;

/* ---- OSD op 码（公开 op 表：MODE | TYPE | 序号） ---- */

/// `MODE_RD 0x1000`
const OSD_MODE_RD: u16 = 0x1000;
/// `MODE_WR 0x2000`
const OSD_MODE_WR: u16 = 0x2000;
/// `TYPE_DATA 0x0200`
const OSD_TYPE_DATA: u16 = 0x0200;

/// `CEPH_OSD_OP_READ` = 0x1201
const OSD_OP_READ: u16 = OSD_MODE_RD | OSD_TYPE_DATA | 1;
/// `CEPH_OSD_OP_STAT` = 0x1202
const OSD_OP_STAT: u16 = OSD_MODE_RD | OSD_TYPE_DATA | 2;
/// `CEPH_OSD_OP_WRITE` = 0x2201
const OSD_OP_WRITE: u16 = OSD_MODE_WR | OSD_TYPE_DATA | 1;
/// `CEPH_OSD_OP_WRITEFULL` = 0x2202
const OSD_OP_WRITEFULL: u16 = OSD_MODE_WR | OSD_TYPE_DATA | 2;
/// `CEPH_OSD_OP_STARTSYNC` = 0x2207
const OSD_OP_STARTSYNC: u16 = OSD_MODE_WR | OSD_TYPE_DATA | 7;

/* ---- OSD op flags ---- */
const OSD_OP_FLAG_NONE: u32 = 0;
/// `CEPH_OSD_OP_FLAG_FADVISE_NOCACHE`（读不污染 OSD 缓存：块设备顺序读不需要）。
const OSD_OP_FLAG_FADVISE_NOCACHE: u32 = 0x100;

/* ---- 请求 flags（`CEPH_OSD_FLAG_*`） ---- */
const OSD_FLAG_ACK: u32 = 0x1;
const OSD_FLAG_ONDISK: u32 = 0x4;
const OSD_FLAG_READ: u32 = 0x10;
const OSD_FLAG_WRITE: u32 = 0x20;

/* ---- 消息类型（`CEPH_MSG_*`） ---- */
/// `CEPH_MSG_OSD_OP`
const MSG_OSD_OP: u16 = 42;
/// `CEPH_MSG_OSD_OPREPLY`
const MSG_OSD_OPREPLY: u16 = 43;
/// `CEPH_MSG_MON_COMMAND`
const MSG_MON_COMMAND: u16 = 50;
/// `CEPH_MSG_MON_COMMAND_ACK`
const MSG_MON_COMMAND_ACK: u16 = 51;
/// `CEPH_MSG_OSD_MAP`
const MSG_OSD_MAP: u16 = 41;

/// 认证模式（`CEPH_AUTH_*`）。
const AUTH_NONE: u32 = 0x1;
const AUTH_CEPHX: u32 = 0x2;

/* ══════════════════════════════════════════════════════════════════════
 * 小端游标
 * ══════════════════════════════════════════════════════════════════════ */

/// 小端只读游标。**所有**读取都过边界检查，越界返 `-EIO` 并打
/// `[ceph] short <what> at <pos>: want N have M`，绝不 panic。
struct Rd<'a> {
    b: &'a [u8],
    pos: usize,
    what: &'static str,
}

impl<'a> Rd<'a> {
    fn new(b: &'a [u8], what: &'static str) -> Rd<'a> {
        Rd { b, pos: 0, what }
    }

    fn left(&self) -> usize {
        self.b.len() - self.pos
    }

    fn pos(&self) -> usize {
        self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], i32> {
        if n > self.left() {
            crate::klog!(
                "[ceph] short {} at {}: want {} have {}",
                self.what,
                self.pos,
                n,
                self.left()
            );
            return Err(EIO);
        }
        let s = &self.b[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, i32> {
        let s = self.take(1)?;
        Ok(s[0])
    }

    fn u16(&mut self) -> Result<u16, i32> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn u32(&mut self) -> Result<u32, i32> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn u64(&mut self) -> Result<u64, i32> {
        let s = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Ok(u64::from_le_bytes(a))
    }

    fn i32(&mut self) -> Result<i32, i32> {
        Ok(self.u32()? as i32)
    }

    fn i64(&mut self) -> Result<i64, i32> {
        Ok(self.u64()? as i64)
    }

    /// `lstr`：`len u32` + `bytes`。长度先过 [`STR_MAX`] 再按实际剩余字节
    /// 检查，避免「声明 4 GiB、实际 10 字节」这种把 pos 推爆的报文。
    fn lstr(&mut self) -> Result<&'a [u8], i32> {
        let n = self.u32()? as usize;
        if n > STR_MAX {
            crate::klog!("[ceph] {} str len {} > {}", self.what, n, STR_MAX);
            return Err(EMSGSIZE);
        }
        self.take(n)
    }

    fn skip(&mut self, n: usize) -> Result<(), i32> {
        self.take(n).map(|_| ())
    }
}

/// 小端只写游标（就是 `Vec<u8>` 的语法糖）。
struct Wr {
    b: Vec<u8>,
}

impl Wr {
    fn new() -> Wr {
        Wr { b: Vec::new() }
    }

    /// 预留 `n` 字节。失败返 `-ENOMEM`（不 panic、不 abort）。
    fn reserve(&mut self, n: usize) -> Result<(), i32> {
        match self.b.try_reserve(n) {
            Ok(()) => Ok(()),
            Err(_) => {
                crate::klog!("[ceph] out of memory reserving {} bytes", n);
                Err(ENOMEM)
            }
        }
    }

    fn u8(&mut self, v: u8) {
        self.b.push(v);
    }

    fn u16(&mut self, v: u16) {
        self.b.extend_from_slice(&v.to_le_bytes());
    }

    fn u32(&mut self, v: u32) {
        self.b.extend_from_slice(&v.to_le_bytes());
    }

    fn i32(&mut self, v: i32) {
        self.b.extend_from_slice(&v.to_le_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.b.extend_from_slice(&v.to_le_bytes());
    }

    fn i64(&mut self, v: i64) {
        self.b.extend_from_slice(&v.to_le_bytes());
    }

    fn bytes(&mut self, v: &[u8]) {
        self.b.extend_from_slice(v);
    }

    fn lstr(&mut self, v: &[u8]) {
        self.u32(v.len() as u32);
        self.bytes(v);
    }

    fn len(&self) -> usize {
        self.b.len()
    }

    fn into_vec(self) -> Vec<u8> {
        self.b
    }
}

fn min_u64(a: u64, b: u64) -> u64 {
    if a < b { a } else { b }
}

/// `value` 的十进制 ASCII 追加到 `out`（mon 命令的 JSON 里要用）。
fn push_u32_dec(mut v: u32, out: &mut Vec<u8>) {
    if v == 0 {
        out.push(b'0');
        return;
    }
    let mut buf = [0u8; 10];
    let mut i = buf.len();
    while i > 0 && v > 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    let mut j = i;
    while j < buf.len() {
        out.push(buf[j]);
        j += 1;
    }
}


/// `value` 写成 16 位小写十六进制（对象名的 `%016llx` 部分）。
fn push_hex16(mut v: u64, out: &mut Vec<u8>) {
    let mut buf = [0u8; 16];
    let mut i = 16;
    while i > 0 {
        i -= 1;
        let d = (v & 0xf) as u8;
        buf[i] = if d < 10 { b'0' + d } else { b'a' + d - 10 };
        v >>= 4;
    }
    out.extend_from_slice(&buf);
}

/* ══════════════════════════════════════════════════════════════════════
 * 镜像头
 * ══════════════════════════════════════════════════════════════════════ */

/// 解析后的镜像几何。
pub struct RbdHeader {
    /// 镜像可见字节数。
    pub size: u64,
    /// 对象大小 = 1 << order（order 已校验在 20..=25）。
    pub order: u32,
    /// 特性位（已校验没有我们不支持的位）。
    pub features: u64,
    /// 对象名前缀（定长 24 字段，有效长度见 `object_prefix_len`）。
    pub object_prefix: [u8; OBJ_PREFIX_MAX],
    pub object_prefix_len: usize,
    /// 条带单元；单条带镜像等于对象大小。
    pub stripe_unit: u64,
    /// 条带数；单条带镜像为 1。
    pub stripe_count: u32,
    /// 快照数（只记录，快照数据面不支持）。
    pub snapshot_count: u32,
}

impl RbdHeader {
    /// 对象大小（字节）。order 已在 [`finish_header`] 里限死 ≤ 25，不会溢出。
    pub fn object_size(&self) -> u64 {
        1u64 << self.order
    }

    /// 有效前缀字节。
    pub fn prefix(&self) -> &[u8] {
        &self.object_prefix[..self.object_prefix_len]
    }

    /// 对象总数（向上取整）。
    pub fn object_count(&self) -> u64 {
        let osz = self.object_size();
        (self.size + osz - 1) / osz
    }

    /// 逻辑扇区数（向上取整到 512）。
    pub fn sector_count(&self) -> u64 {
        (self.size + SECTOR_SIZE as u64 - 1) / SECTOR_SIZE as u64
    }
}

/// 按 magic 分派到两种布局。
fn parse_header(blob: &[u8]) -> Result<RbdHeader, i32> {
    if blob.len() >= RBD_V2_MAGIC.len() && &blob[..RBD_V2_MAGIC.len()] == RBD_V2_MAGIC {
        return parse_header_v2(blob);
    }
    if blob.len() >= RBD_ONDISK_TEXT.len() && &blob[..RBD_ONDISK_TEXT.len()] == RBD_ONDISK_TEXT {
        return parse_header_ondisk(blob);
    }
    // 合法 magic 的**前缀**说明是截断镜像（EIO），不是格式错（EINVAL）。
    if RBD_V2_MAGIC.starts_with(blob) {
        crate::klog!(
            "[ceph] rbd header truncated: {} < {}",
            blob.len(),
            RBD_V2_MAGIC.len()
        );
        return Err(EIO);
    }
    if RBD_ONDISK_TEXT.starts_with(blob) {
        crate::klog!(
            "[ceph] rbd header truncated: {} < {}",
            blob.len(),
            RBD_ONDISK_TEXT.len()
        );
        return Err(EIO);
    }
    crate::klog!(
        "[ceph] rbd header magic mismatch (len {}, first {:#x})",
        blob.len(),
        if blob.is_empty() { 0u8 } else { blob[0] }
    );
    Err(EINVAL)
}

/// 任务书 v2 布局（偏移表见模块文档 §A）。
fn parse_header_v2(blob: &[u8]) -> Result<RbdHeader, i32> {
    let mut rd = Rd::new(blob, "rbd_header_v2");
    let magic = rd.take(RBD_V2_MAGIC.len())?;
    if magic != &RBD_V2_MAGIC[..] {
        return Err(EINVAL);
    }
    let size = rd.u64()?;
    let pref = rd.take(OBJ_PREFIX_MAX)?;
    let features = rd.u64()?;
    let order = rd.u32()?;
    let stripe_unit = rd.u64()?;
    let stripe_count = rd.u32()?;
    let snapshot_count = rd.u32()?;

    let mut hdr = RbdHeader {
        size,
        order,
        features,
        object_prefix: [0u8; OBJ_PREFIX_MAX],
        object_prefix_len: 0,
        stripe_unit,
        stripe_count,
        snapshot_count,
    };
    hdr.object_prefix.copy_from_slice(pref);
    hdr.object_prefix_len = prefix_len(pref);
    finish_header(hdr)
}

/// 上游 `rbd_image_header_ondisk` 布局（偏移表见模块文档 §B）。
fn parse_header_ondisk(blob: &[u8]) -> Result<RbdHeader, i32> {
    let mut rd = Rd::new(blob, "rbd_header_ondisk");
    /* text[40] 已在 parse_header 里比对过，这里只是推进游标。 */
    let _text = rd.take(RBD_ONDISK_TEXT.len())?;
    let pref = rd.take(OBJ_PREFIX_MAX)?;
    let sig = rd.take(4)?;
    if &sig[..3] != &RBD_ONDISK_SIGNATURE[..] {
        crate::klog!(
            "[ceph] bad rbd signature {:02x}{:02x}{:02x}",
            sig[0],
            sig[1],
            sig[2]
        );
        return Err(EINVAL);
    }
    let ver = rd.take(8)?;
    let order = rd.u8()? as u32;
    let crypt = rd.u8()?;
    let comp = rd.u8()?;
    let _unused = rd.u8()?;
    if crypt != 0 || comp != 0 {
        crate::klog!("[ceph] legacy image crypt={} comp={} unsupported", crypt, comp);
        return Err(EOPNOTSUPP);
    }
    let size = rd.u64()?;
    let _snap_seq = rd.u64()?;
    let snapshot_count = rd.u32()?;
    let _reserved = rd.u32()?;
    let _snap_names_len = rd.u64()?;

    /* 版本串只用于日志（"001.005"）：不认识的版本不拒，但要说出来。 */
    if &ver[..3] != b"001" {
        crate::klog!(
            "[ceph] legacy rbd header version {:?} (expect 001.xxx)",
            core::str::from_utf8(&ver[..7]).unwrap_or("?")
        );
    }

    let mut hdr = RbdHeader {
        size,
        order,
        /* 上游把 features 放在 omap / cls_rbd 的 get_features 里，不在这个
         * blob 中；0 表示「没有任何特性位」→ 一定能读。 */
        features: 0,
        object_prefix: [0u8; OBJ_PREFIX_MAX],
        object_prefix_len: 0,
        stripe_unit: 0,
        stripe_count: 1,
        snapshot_count,
    };
    hdr.object_prefix.copy_from_slice(pref);
    hdr.object_prefix_len = prefix_len(pref);
    finish_header(hdr)
}

/// 定长字段里第一个 NUL 之前算有效长度（没有 NUL 就是整段）。
fn prefix_len(field: &[u8]) -> usize {
    let mut i = 0;
    while i < field.len() && field[i] != 0 {
        i += 1;
    }
    i
}

/// 两种布局共用的收尾校验：几何合法性 + 特性位。
fn finish_header(mut hdr: RbdHeader) -> Result<RbdHeader, i32> {
    if hdr.size == 0 {
        crate::klog!("[ceph] rbd image size 0");
        return Err(EINVAL);
    }
    if hdr.order < ORDER_MIN || hdr.order > ORDER_MAX {
        crate::klog!(
            "[ceph] rbd object order {} out of range {}..{}",
            hdr.order,
            ORDER_MIN,
            ORDER_MAX
        );
        return Err(EINVAL);
    }
    if hdr.object_prefix_len == 0 {
        crate::klog!("[ceph] rbd object_prefix empty");
        return Err(EINVAL);
    }
    let mut i = 0;
    while i < hdr.object_prefix_len {
        let c = hdr.object_prefix[i];
        if c < 0x21 || c > 0x7e {
            crate::klog!("[ceph] rbd object_prefix has byte {:#x} at {}", c, i);
            return Err(EINVAL);
        }
        i += 1;
    }

    let osz = hdr.object_size();
    if hdr.stripe_count == 0 {
        hdr.stripe_count = 1;
    }
    if hdr.stripe_count <= 1 {
        /* 单条带（RBD v1 与默认 v2）的不变量：条带单元就是对象大小。
         * 头里若填了别的值（某些工具留 0 或留旧值），以 order 为准，
         * 否则 `obj_avail` 会按错的单位算「对象内还剩多少」。 */
        hdr.stripe_unit = osz;
    } else {
        if hdr.stripe_unit == 0 {
            hdr.stripe_unit = osz;
        }
    }
    if hdr.stripe_count > 1 {
        let su = hdr.stripe_unit;
        /* 条带单元必须是 2 的幂，且 stripe_unit*stripe_count == 对象大小
         * （RBD 的 stripev2 不变量；不满足就是头坏了，别猜）。 */
        if su == 0 || (su & (su - 1)) != 0 {
            crate::klog!("[ceph] stripe_unit {} not a power of two", su);
            return Err(EINVAL);
        }
        if su.saturating_mul(hdr.stripe_count as u64) != osz {
            crate::klog!(
                "[ceph] striping {}x{} != object size {}",
                su,
                hdr.stripe_count,
                osz
            );
            return Err(EINVAL);
        }
    }

    let bad = hdr.features & !FEATURES_SUPPORTED;
    if bad != 0 {
        crate::klog!(
            "[ceph] rbd features {:#x} unsupported (mask {:#x})",
            hdr.features,
            bad
        );
        return Err(EOPNOTSUPP);
    }
    Ok(hdr)
}

/* ══════════════════════════════════════════════════════════════════════
 * 对象映射
 * ══════════════════════════════════════════════════════════════════════ */

/// 一个字节偏移落到哪个对象的哪个位置。
pub struct ObjLoc {
    /// 对象号（就是名字里那 16 位十六进制）。
    pub objno: u64,
    /// 对象内偏移。
    pub objoff: u64,
}

/// `off → (objno, objoff)`。
///
/// 单条带（`stripe_count <= 1`，RBD v1 与默认 v2）：对象内连续，
/// `objno = off / object_size`。
///
/// 条带（`stripe_count > 1`）：RBD 的 stripev2 公式，一个「对象集」有
/// `stripe_count` 个对象、共 `stripe_unit * stripe_count` 字节空间，
/// `off` 先定位到对象集，再按 `stripe_unit` 落到具体对象。
fn map_offset(hdr: &RbdHeader, off: u64) -> Result<ObjLoc, i32> {
    if off >= hdr.size {
        crate::klog!("[ceph] offset {} beyond image size {}", off, hdr.size);
        return Err(EINVAL);
    }
    let osz = hdr.object_size();
    if hdr.stripe_count <= 1 {
        return Ok(ObjLoc { objno: off / osz, objoff: off % osz });
    }
    let su = hdr.stripe_unit;
    let sc = hdr.stripe_count as u64;
    let set_index = off / osz;
    let within = off % osz;
    Ok(ObjLoc { objno: set_index * sc + within / su, objoff: within % su })
}

/// 从 `off` 起、在当前对象里还剩多少字节（含镜像尾截断）。
fn obj_avail(hdr: &RbdHeader, off: u64, loc: &ObjLoc) -> u64 {
    let in_obj = hdr.stripe_unit - loc.objoff;
    min_u64(in_obj, hdr.size - off)
}

/// 对象名：`<prefix><16 位十六进制对象号>`。
///
/// 前缀已带尾点（真集群是 `rbd_data.<id>.`）就不再补点；不带就补一个。
fn object_name(hdr: &RbdHeader, objno: u64, out: &mut Vec<u8>) -> Result<(), i32> {
    let pref = hdr.prefix();
    if pref.is_empty() {
        return Err(EINVAL);
    }
    out.clear();
    match out.try_reserve(pref.len() + 1 + 16) {
        Ok(()) => {}
        Err(_) => {
            crate::klog!("[ceph] oom building object name");
            return Err(ENOMEM);
        }
    }
    out.extend_from_slice(pref);
    if pref[pref.len() - 1] != b'.' {
        out.push(b'.');
    }
    push_hex16(objno, out);
    Ok(())
}

/// 反向：单条带镜像下对象号 → 对象起始字节偏移（RMW 用）。
fn object_start(hdr: &RbdHeader, objno: u64) -> Option<u64> {
    if hdr.stripe_count > 1 {
        /* 条带镜像的对象不连续，反向定位要额外的集合运算；本轮只做
         * 单条带的 RMW，调用点会先把这条路拦掉。 */
        return None;
    }
    let start = objno.checked_mul(hdr.object_size())?;
    if start >= hdr.size { None } else { Some(start) }
}

/// `straw2` 主 OSD 选择的**纯函数骨架**（本轮不接 osdmap，见模块文档 §6）。
///
/// 选法（公开算法）：对每个候选 OSD 算
/// `hash = crc32c(object_name ++ replica_index ++ osd_id ++ weight)`，
/// 取 `hash` 最大的那个。`straw2` 与老 `straw` 的差别就在这里——`straw2`
/// 用 CRC32C 而不是 Jenkins，且比较的是 hash 本身而不是按权重缩放后的值，
/// 因此加/减一个 OSD 只影响它自己那一份权重。
///
/// **未接入**：没有 osdmap 就没有候选集，所以这个函数只有自测在用。
#[allow(dead_code)]
fn crush_pick_straw2(objname: &[u8], replica: u32, osds: &[(i32, u32)]) -> Option<i32> {
    if osds.is_empty() {
        return None;
    }
    let mut best: Option<(u32, i32)> = None;
    let mut i = 0;
    while i < osds.len() {
        let (id, weight) = osds[i];
        let mut key: Vec<u8> = Vec::new();
        if key.try_reserve(objname.len() + 16).is_err() {
            return None;
        }
        key.extend_from_slice(objname);
        key.extend_from_slice(&replica.to_le_bytes());
        key.extend_from_slice(&(id as u32).to_le_bytes());
        key.extend_from_slice(&weight.to_le_bytes());
        let h = crypto::crc32c(&key, 0);
        match best {
            None => best = Some((h, id)),
            Some((bh, _)) => {
                if h > bh {
                    best = Some((h, id));
                }
            }
        }
        i += 1;
    }
    match best {
        Some((_, id)) => Some(id),
        None => None,
    }
}

/* ══════════════════════════════════════════════════════════════════════
 * msgr2 banner / 帧（§C）
 * ══════════════════════════════════════════════════════════════════════ */

/// msgr2 的 crc 有**两套初值**，且都**不做终值取反**；而 [`crypto::crc32c`]
/// 的实现是 `init = !seed` + 终值取反（与 Linux 内核 crc32c 的链式语义一致），
/// 所以这里显式换算一次，不把魔法 seed 散到调用点：
///
/// `crc32c(init=0)    (d) = crc32c(d, 0xffff_ffff) ^ 0xffff_ffff`  → preamble
/// `crc32c(init=−1)   (d) = crc32c(d, 0) ^ 0xffff_ffff`           → 段载荷
///
/// 自测用一份独立的逐位校验实现钉住这两条恒等式（含空输入）。
fn crc_preamble(data: &[u8]) -> u32 {
    crypto::crc32c(data, 0xffff_ffff) ^ 0xffff_ffff
}

fn crc_segment(data: &[u8]) -> u32 {
    crypto::crc32c(data, 0) ^ 0xffff_ffff
}

/// 解码后的 banner（`supported` / `required` 两个 feature 位图）。
#[derive(Clone, Copy)]
struct Banner {
    supported: u64,
    required: u64,
}

/// 拼 banner：`"ceph v2\n" + payload_len u16 le + supported u64 le + required u64 le`。
fn banner_encode(supported: u64, required: u64, out: &mut Vec<u8>) -> Result<(), i32> {
    out.clear();
    if out.try_reserve(MSGR2_BANNER_WIRE).is_err() {
        return Err(ENOMEM);
    }
    out.extend_from_slice(MSGR2_BANNER);
    out.extend_from_slice(&(MSGR2_BANNER_PAYLOAD as u16).to_le_bytes());
    out.extend_from_slice(&supported.to_le_bytes());
    out.extend_from_slice(&required.to_le_bytes());
    Ok(())
}

/// 解 banner。`buf` 至少要有 `8 + 2 + 16` 字节；`len` 大于 16 时多出来的
/// 部分是未来的扩展，跳过 + 记日志（不猜语义）。
fn banner_decode(buf: &[u8]) -> Result<Banner, i32> {
    if buf.len() < 8 {
        crate::klog!("[ceph] banner short {} < 8", buf.len());
        return Err(EIO);
    }
    if &buf[0..8] != MSGR2_BANNER {
        // 不是 v2：可能是 msgr1 的 `ceph 0xx` 握手串，本实现不接。
        crate::klog!("[ceph] peer banner is not msgr2: {:?}", &buf[0..8]);
        return Err(EOPNOTSUPP);
    }
    let mut rd = Rd::new(&buf[8..], "msgr2_banner");
    let len = rd.u16()? as usize;
    if len < MSGR2_BANNER_PAYLOAD {
        crate::klog!("[ceph] banner payload {} < {}", len, MSGR2_BANNER_PAYLOAD);
        return Err(EIO);
    }
    let supported = rd.u64()?;
    let required = rd.u64()?;
    if len > MSGR2_BANNER_PAYLOAD {
        crate::klog!(
            "[ceph] banner payload {} > {} (extra ignored)",
            len,
            MSGR2_BANNER_PAYLOAD
        );
    }
    Ok(Banner { supported, required })
}

/// 对端 `required` 里若有本端不支持的位，直接拒（不降级猜测）。
fn banner_check(b: &Banner) -> Result<(), i32> {
    let missing = b.required & !MSGR2_SUPPORTED;
    if missing != 0 {
        crate::klog!(
            "[ceph] peer requires msgr2 features {:#x} we lack (ours {:#x})",
            missing,
            MSGR2_SUPPORTED
        );
        return Err(EOPNOTSUPP);
    }
    Ok(())
}

/// 解出来的帧 preamble（`align` 只在解码时校验，不留存）。
struct Preamble {
    tag: u8,
    /// 实际使用的段数（1..=4）。
    nsegs: usize,
    len: [u32; FRAME_MAX_SEGS],
    flags: u8,
    /// 各段 payload 总长（不含 preamble / epilogue）。
    total: usize,
}

/// 拼 32 字节 preamble（并写好末尾的 crc）。
fn preamble_encode(tag: u8, nsegs: usize, lens: &[u32; FRAME_MAX_SEGS]) -> [u8; FRAME_PREAMBLE_LEN] {
    let mut p = [0u8; FRAME_PREAMBLE_LEN];
    p[0] = tag;
    p[1] = nsegs as u8;
    let mut i = 0;
    while i < FRAME_MAX_SEGS {
        let off = 2 + i * SEG_DESC_LEN;
        p[off..off + 4].copy_from_slice(&lens[i].to_le_bytes());
        p[off + 4..off + 6].copy_from_slice(&SEG_ALIGN_NONE.to_le_bytes());
        i += 1;
    }
    // 偏移 26 = flags、27 = reserved，本模块恒 0。
    let crc = crc_preamble(&p[0..FRAME_PREAMBLE_CRC_AT]);
    p[FRAME_PREAMBLE_CRC_AT..FRAME_PREAMBLE_LEN].copy_from_slice(&crc.to_le_bytes());
    p
}

/// 解 preamble 并**先校验 crc 再用长度**（顺序很重要：长度是 crc 保护的）。
fn preamble_decode(buf: &[u8]) -> Result<Preamble, i32> {
    if buf.len() < FRAME_PREAMBLE_LEN {
        crate::klog!("[ceph] preamble short {} < {}", buf.len(), FRAME_PREAMBLE_LEN);
        return Err(EIO);
    }
    // 必须覆盖整段 preamble（含偏移 28 的 crc 字段），否则读 crc 必然越界。
    let mut rd = Rd::new(buf, "msgr2_preamble");
    let tag = rd.u8()?;
    let nsegs = rd.u8()? as usize;
    let mut len = [0u32; FRAME_MAX_SEGS];
    let mut align = [0u16; FRAME_MAX_SEGS];
    let mut i = 0;
    while i < FRAME_MAX_SEGS {
        len[i] = rd.u32()?;
        align[i] = rd.u16()?;
        i += 1;
    }
    let flags = rd.u8()?;
    let _rsvd = rd.u8()?;
    let got = rd.u32()?;
    let want = crc_preamble(&buf[0..FRAME_PREAMBLE_CRC_AT]);
    if got != want {
        crate::klog!("[ceph] preamble crc {:#010x} != {:#010x}", got, want);
        return Err(EIO);
    }
    if nsegs == 0 || nsegs > FRAME_MAX_SEGS {
        crate::klog!("[ceph] preamble nsegs {}", nsegs);
        return Err(EMSGSIZE);
    }
    // crc 过了才信长度。
    let mut total = 0u64;
    i = 0;
    while i < nsegs {
        // 本模块只做「对齐 0/1」（= 不加密、不补 padding）；其余明确拒。
        if align[i] > 1 {
            crate::klog!("[ceph] seg {} align {} unsupported", i, align[i]);
            return Err(EOPNOTSUPP);
        }
        total += len[i] as u64;
        i += 1;
    }
    if total > FRAME_BODY_MAX as u64 {
        crate::klog!("[ceph] frame body {} > {}", total, FRAME_BODY_MAX);
        return Err(EMSGSIZE);
    }
    Ok(Preamble {
        tag,
        nsegs,
        len,
        flags,
        total: total as usize,
    })
}

/// 解码后的一帧（msgr2.0-crc）。
struct Frame {
    tag: u8,
    /// 各段的 payload（按序；空段保留空 `Vec`）。
    segs: Vec<Vec<u8>>,
}

impl Frame {
    /// 第 0 段。握手帧的全部字段都在这一段里。
    fn front(&self) -> &[u8] {
        match self.segs.first() {
            Some(s) => &s[..],
            None => &[],
        }
    }

    /// 第 0 段是否就是空帧（`nseg == 1` 且长度 0）。
    fn is_empty(&self) -> bool {
        self.segs.iter().all(|s| s.is_empty())
    }

    /// 取走第 0 段（`exchange` 要把整条消息带出帧）。
    fn into_front(mut self) -> Vec<u8> {
        if self.segs.is_empty() {
            Vec::new()
        } else {
            self.segs.remove(0)
        }
    }
}

/// 拼一整帧：`preamble(32) + 各段 payload + epilogue(17)`。
///
/// 本模块永远把整条消息放进**第 0 段**，其余段不出现（`len = 0`、`crc = 0`）；
/// 段的 `align` 恒 0（不加密 ⇒ 不补 padding）。
fn frame_encode(tag: u8, segs: &[&[u8]], out: &mut Vec<u8>) -> Result<(), i32> {
    if segs.is_empty() || segs.len() > FRAME_MAX_SEGS {
        crate::klog!("[ceph] frame nsegs {}", segs.len());
        return Err(EMSGSIZE);
    }
    let mut lens = [0u32; FRAME_MAX_SEGS];
    let mut total = 0usize;
    let mut i = 0;
    while i < segs.len() {
        if segs[i].len() > u32::MAX as usize {
            return Err(EMSGSIZE);
        }
        lens[i] = segs[i].len() as u32;
        total += segs[i].len();
        i += 1;
    }
    if total > FRAME_BODY_MAX {
        crate::klog!("[ceph] frame body {} > {}", total, FRAME_BODY_MAX);
        return Err(EMSGSIZE);
    }
    let pre = preamble_encode(tag, segs.len(), &lens);
    out.clear();
    if out
        .try_reserve(FRAME_PREAMBLE_LEN + total + FRAME_EPILOGUE_LEN)
        .is_err()
    {
        return Err(ENOMEM);
    }
    out.extend_from_slice(&pre);
    i = 0;
    while i < segs.len() {
        out.extend_from_slice(segs[i]);
        i += 1;
    }
    out.push(FRAME_LATE_FLAGS_COMPLETE);
    i = 0;
    while i < FRAME_MAX_SEGS {
        // 未使用的段 crc 恒 0（文档要求「trailing segments 清零」）。
        let c = if i < segs.len() { crc_segment(segs[i]) } else { 0 };
        out.extend_from_slice(&c.to_le_bytes());
        i += 1;
    }
    Ok(())
}

/// 解一整帧并校验：preamble crc、`late_flags`、每个**已使用**段的 crc，
/// 以及「未使用段 crc 必须为 0」。`buf` 必须是**恰好一帧**。
fn frame_decode(buf: &[u8]) -> Result<Frame, i32> {
    let pre = preamble_decode(buf)?;
    let need = FRAME_PREAMBLE_LEN + pre.total + FRAME_EPILOGUE_LEN;
    if buf.len() < need {
        crate::klog!("[ceph] frame short {} < {}", buf.len(), need);
        return Err(EIO);
    }
    if buf.len() > need {
        crate::klog!("[ceph] frame trailing {} bytes", buf.len() - need);
        return Err(EIO);
    }
    let body_end = FRAME_PREAMBLE_LEN + pre.total;
    if pre.flags & FRAME_FLAG_EARLY_DATA_COMPRESSED != 0 {
        // 本模块不解压缩：说清楚而不是把压缩字节当明文喂上去。
        crate::klog!("[ceph] frame has compressed early data (unsupported)");
        return Err(EOPNOTSUPP);
    }
    let body = match buf.get(FRAME_PREAMBLE_LEN..body_end) {
        Some(b) => b,
        None => return Err(EIO),
    };
    let mut segs: Vec<Vec<u8>> = Vec::new();
    if segs.try_reserve(pre.nsegs).is_err() {
        return Err(ENOMEM);
    }
    let mut off = 0usize;
    let mut i = 0;
    while i < pre.nsegs {
        let n = pre.len[i] as usize;
        let payload = match body.get(off..off + n) {
            Some(p) => p,
            None => {
                crate::klog!("[ceph] seg {} out of body ({} + {} > {})", i, off, n, body.len());
                return Err(EIO);
            }
        };
        let mut v: Vec<u8> = Vec::new();
        if v.try_reserve(n).is_err() {
            return Err(ENOMEM);
        }
        v.extend_from_slice(payload);
        segs.push(v);
        off += n;
        i += 1;
    }
    let ep = match buf.get(body_end..) {
        Some(e) => e,
        None => return Err(EIO),
    };
    let (late_flags, crc_bytes) = match ep.split_first() {
        Some((&f, rest)) => (f, rest),
        None => {
            crate::klog!("[ceph] frame epilogue missing");
            return Err(EIO);
        }
    };
    if late_flags != FRAME_LATE_FLAGS_COMPLETE {
        crate::klog!("[ceph] frame aborted by peer (late_flags {:#x})", late_flags);
        return Err(EIO);
    }
    let mut crds = Rd::new(crc_bytes, "msgr2_epilogue");
    i = 0;
    while i < FRAME_MAX_SEGS {
        let got = crds.u32()?;
        let want = match segs.get(i) {
            Some(s) => crc_segment(s),
            None => 0,
        };
        if got != want {
            crate::klog!("[ceph] seg {} crc {:#010x} != {:#010x}", i, got, want);
            return Err(EIO);
        }
        i += 1;
    }
    Ok(Frame {
        tag: pre.tag,
        segs,
    })
}

/* ══════════════════════════════════════════════════════════════════════
 * entity_addr_t 与握手帧体（§E）
 * ══════════════════════════════════════════════════════════════════════ */

/// 一个 peer 地址（IPv4）。线格式见模块文档 §E，共 [`ENTITY_ADDR_LEN`] 字节。
#[derive(Clone, Copy, PartialEq, Eq)]
struct EntityAddr {
    /// `CEPH_ENTITY_ADDR_TYPE_*`（地址本体的类型：legacy / msgr2 / any）。
    typ: u8,
    nonce: u32,
    family: u8,
    port: u16,
    /// `u32` 形式的 IPv4，数值上等价于「点分十进制」的 0xAABBCCDD。
    ip: u32,
}

impl EntityAddr {
    fn ipv4(typ: u8, ip: u32, port: u16) -> EntityAddr {
        EntityAddr {
            typ,
            nonce: 0,
            family: CEPH_AF_INET,
            port,
            ip,
        }
    }

    /// `[a, b, c, d]` → `EntityAddr`。
    fn from_octets(typ: u8, o: [u8; 4], port: u16) -> EntityAddr {
        let ip = ((o[0] as u32) << 24)
            | ((o[1] as u32) << 16)
            | ((o[2] as u32) << 8)
            | (o[3] as u32);
        EntityAddr::ipv4(typ, ip, port)
    }

    /// `[a, b, c, d]`（日志用）。
    fn octets(&self) -> [u8; 4] {
        [
            (self.ip >> 24) as u8,
            (self.ip >> 16) as u8,
            (self.ip >> 8) as u8,
            self.ip as u8,
        ]
    }

    /// `type u8 | nonce u32 le | family u8 | port u16 be | ip[4] be | pad[4]`。
    fn encode(&self, w: &mut Wr) {
        w.u8(self.typ);
        w.u32(self.nonce);
        w.u8(self.family);
        w.bytes(&self.port.to_be_bytes());
        w.bytes(&self.octets());
        w.u32(0);
    }

    /// 解一个地址。只认 `AF_INET`（IPv6 返 `-EOPNOTSUPP`，不猜长度）。
    fn decode(rd: &mut Rd<'_>) -> Result<EntityAddr, i32> {
        let typ = rd.u8()?;
        let nonce = rd.u32()?;
        let family = rd.u8()?;
        let p = rd.take(2)?;
        let port = u16::from_be_bytes([p[0], p[1]]);
        if family != CEPH_AF_INET {
            crate::klog!("[ceph] entity_addr family {} (only AF_INET=2)", family);
            return Err(EOPNOTSUPP);
        }
        let o = rd.take(4)?;
        let ip = ((o[0] as u32) << 24)
            | ((o[1] as u32) << 16)
            | ((o[2] as u32) << 8)
            | (o[3] as u32);
        let _pad = rd.u32()?;
        Ok(EntityAddr {
            typ,
            nonce,
            family,
            port,
            ip,
        })
    }
}

/// 打一行带地址的日志（拆成 4 个十进制段，避免为日志分配字符串）。
fn log_addr(what: &str, a: &EntityAddr) {
    let o = a.octets();
    crate::klog!(
        "[ceph] {} {}.{}.{}.{}:{} (type {})",
        what,
        o[0],
        o[1],
        o[2],
        o[3],
        a.port,
        a.typ
    );
}

/// `hello`：`entity_type u8 | peer_addr(entity_addr_t)`。
fn hello_encode(entity_type: u8, peer: &EntityAddr, w: &mut Wr) {
    w.u8(entity_type);
    peer.encode(w);
}

/// 解 `hello`：`(对端身份, 对端看到的地址)`。
fn hello_decode(b: &[u8]) -> Result<(u8, EntityAddr), i32> {
    let mut rd = Rd::new(b, "msgr2_hello");
    let typ = rd.u8()?;
    let addr = EntityAddr::decode(&mut rd)?;
    Ok((typ, addr))
}

/// `auth_request`：`method u32 | num_modes u32 | modes[num_modes] u32`。
fn auth_request_encode(method: u32, modes: &[u32], w: &mut Wr) {
    w.u32(method);
    w.u32(modes.len() as u32);
    let mut i = 0;
    while i < modes.len() {
        w.u32(modes[i]);
        i += 1;
    }
}

/// 解出来的 `auth_done`。
struct AuthDone {
    /// 集群给的全局 id（`entity_name.num`）。
    global_id: u64,
    /// 协商出的帧模式（`CEPH_CON_MODE_*`）。
    mode: u32,
}

/// `auth_done`：`global_id u64 | con_mode u32 | payload[剩余]`。
fn auth_done_decode(b: &[u8]) -> Result<AuthDone, i32> {
    let mut rd = Rd::new(b, "msgr2_auth_done");
    let global_id = rd.u64()?;
    let mode = rd.u32()?;
    Ok(AuthDone { global_id, mode })
}

/// 解出来的 `auth_bad_method`。
struct AuthBadMethod {
    method: u32,
    result: i32,
    /// 对端支持的方法（`CEPH_AUTH_*`）。
    methods: Vec<u32>,
}

/// `auth_bad_method`：`method u32 | result i32 | n u32 | methods[] u32
/// | n_modes u32 | modes[] u32`（modes 只跳过，不保留）。
fn auth_bad_method_decode(b: &[u8]) -> Result<AuthBadMethod, i32> {
    let mut rd = Rd::new(b, "msgr2_auth_bad_method");
    let method = rd.u32()?;
    let result = rd.i32()?;
    let n = rd.u32()? as usize;
    if n > 16 {
        crate::klog!("[ceph] auth_bad_method n_methods {}", n);
        return Err(EMSGSIZE);
    }
    let mut methods: Vec<u32> = Vec::new();
    if methods.try_reserve(n).is_err() {
        return Err(ENOMEM);
    }
    let mut i = 0;
    while i < n {
        methods.push(rd.u32()?);
        i += 1;
    }
    let nm = rd.u32()? as usize;
    if nm > 16 {
        crate::klog!("[ceph] auth_bad_method n_modes {}", nm);
        return Err(EMSGSIZE);
    }
    i = 0;
    while i < nm {
        let _ = rd.u32()?;
        i += 1;
    }
    Ok(AuthBadMethod {
        method,
        result,
        methods,
    })
}

/// `auth_reply_more` / `auth_request_more`：`auth_none` 不该出现 challenge。
///
/// 收到说明对端在要别的机制（cephx 的 `auth_more` 就是 ticket 挑战），
/// 本实现不支持，如实返 `-EOPNOTSUPP`。
fn auth_more_check(b: &[u8]) -> Result<(), i32> {
    crate::klog!(
        "[ceph] auth challenge ({} bytes) under auth_none (need cephx)",
        b.len()
    );
    Err(EOPNOTSUPP)
}

/// `client_ident`：`n u32 | addrs[n](entity_addr) | target | gid u64
/// | global_seq u64 | features u64 | required u64 | flags u64 | cookie u64`。
#[allow(clippy::too_many_arguments)]
fn client_ident_encode(
    addrs: &[EntityAddr],
    target: &EntityAddr,
    gid: u64,
    global_seq: u64,
    features: u64,
    required: u64,
    flags: u64,
    cookie: u64,
    w: &mut Wr,
) {
    w.u32(addrs.len() as u32);
    let mut i = 0;
    while i < addrs.len() {
        addrs[i].encode(w);
        i += 1;
    }
    target.encode(w);
    w.u64(gid);
    w.u64(global_seq);
    w.u64(features);
    w.u64(required);
    w.u64(flags);
    w.u64(cookie);
}

/// 解出来的 `server_ident`（只取本模块用得上的几项）。
struct ServerIdent {
    gid: u64,
    global_seq: u64,
    features: u64,
}

/// `server_ident`：与 `client_ident` 同形，尾部还有服务端自己的字段
/// （pid / 等），本模块不解析——`Rd` 不读就没有越界问题。
fn server_ident_decode(b: &[u8]) -> Result<ServerIdent, i32> {
    let mut rd = Rd::new(b, "msgr2_server_ident");
    let n = rd.u32()? as usize;
    if n > 16 {
        crate::klog!("[ceph] server_ident n_addrs {}", n);
        return Err(EMSGSIZE);
    }
    let mut i = 0;
    while i < n {
        let _ = EntityAddr::decode(&mut rd)?;
        i += 1;
    }
    let target = EntityAddr::decode(&mut rd)?;
    let gid = rd.u64()?;
    let global_seq = rd.u64()?;
    let features = rd.u64()?;
    let required = rd.u64()?;
    let _flags = rd.u64()?;
    let _cookie = rd.u64()?;
    log_addr("server_ident target", &target);
    if required & !MSGR2_SUPPORTED != 0 {
        crate::klog!("[ceph] server requires msgr2 features {:#x}", required);
        return Err(EOPNOTSUPP);
    }
    Ok(ServerIdent {
        gid,
        global_seq,
        features,
    })
}

/* ══════════════════════════════════════════════════════════════════════
 * osdmap / pgid / 选主（§F）
 * ══════════════════════════════════════════════════════════════════════ */

/// osdmap 里的一个池（只留定位对象所需的那几项）。
struct PoolInfo {
    id: i64,
    /// 池的 pg 数量（2 的幂）。
    pg_num: u32,
    /// 用于归置的 pg 数量（Ceph 里通常等于 `pg_num`）。
    pgp_num: u32,
    /// 副本数（`pg_pool_t.size`）。
    size: u8,
    name: Vec<u8>,
}

/// 解出来的 osdmap（只留「够定位主 OSD」那一段，见模块文档 §F）。
struct OsdMap {
    epoch: u32,
    fsid: [u8; 16],
    /// 下标 = osd 号。
    addrs: Vec<EntityAddr>,
    /// 下标 = osd 号；`CEPH_OSD_WEIGHT_ONE` = 1.0。
    weights: Vec<u32>,
    /// up 的 osd 号（不保证升序，按 osdmap 原序）。
    up: Vec<u32>,
    pools: Vec<PoolInfo>,
}

impl OsdMap {
    fn pool_by_name(&self, name: &[u8]) -> Option<&PoolInfo> {
        let mut i = 0;
        while i < self.pools.len() {
            if let Some(p) = self.pools.get(i) {
                if p.name == name {
                    return Some(p);
                }
            }
            i += 1;
        }
        None
    }

    fn pool_by_id(&self, id: i64) -> Option<&PoolInfo> {
        let mut i = 0;
        while i < self.pools.len() {
            if let Some(p) = self.pools.get(i) {
                if p.id == id {
                    return Some(p);
                }
            }
            i += 1;
        }
        None
    }

    /// osd 号 → 地址（**只对 up 的 osd 有意义**，但这里不判 up）。
    fn addr_of(&self, id: u32) -> Option<EntityAddr> {
        match self.addrs.get(id as usize) {
            Some(a) => Some(*a),
            None => None,
        }
    }

    /// 选主候选集：`up` 且 `weight > 0` 的 `(osd 号, weight)`。
    ///
    /// 这是「**无 CRUSH 规则树**」的简化（任务书明确允许）：不看故障域、
    /// 不看 `crush` 段，只用 osdmap 的 up 位图 + 权重。
    fn candidates(&self) -> Vec<(i32, u32)> {
        let mut out: Vec<(i32, u32)> = Vec::new();
        if out.try_reserve(self.up.len()).is_err() {
            // OOM：返回空集，调用方看到「无候选」会返 -ENODEV，不会给错地址。
            return out;
        }
        let mut i = 0;
        while i < self.up.len() {
            let id = self.up[i];
            i += 1;
            let w = match self.weights.get(id as usize) {
                Some(&w) => w,
                None => continue,
            };
            if w == 0 {
                continue;
            }
            out.push((id as i32, w));
        }
        out
    }
}

/// 解 osdmap 的 `full` 编码（字段顺序见模块文档 §F）。
fn osdmap_decode(buf: &[u8]) -> Result<OsdMap, i32> {
    let mut rd = Rd::new(buf, "osdmap");
    let struct_v = rd.u8()?;
    let _struct_compat = rd.u8()?;
    if struct_v != OSDMAP_STRUCT_V {
        crate::klog!(
            "[ceph] osdmap struct_v {} (only {} known)",
            struct_v,
            OSDMAP_STRUCT_V
        );
        return Err(EOPNOTSUPP);
    }
    let epoch = rd.u32()?;
    let fs = rd.take(16)?;
    let mut fsid = [0u8; 16];
    fsid.copy_from_slice(fs);

    let n = rd.u32()? as usize;
    if n > OSDMAP_MAX_OSDS {
        crate::klog!("[ceph] osdmap num_osds {} > {}", n, OSDMAP_MAX_OSDS);
        return Err(EMSGSIZE);
    }
    let mut addrs: Vec<EntityAddr> = Vec::new();
    if addrs.try_reserve(n).is_err() {
        return Err(ENOMEM);
    }
    let mut i = 0;
    while i < n {
        addrs.push(EntityAddr::decode(&mut rd)?);
        i += 1;
    }
    let mut weights: Vec<u32> = Vec::new();
    if weights.try_reserve(n).is_err() {
        return Err(ENOMEM);
    }
    i = 0;
    while i < n {
        weights.push(rd.u32()?);
        i += 1;
    }

    let nu = rd.u32()? as usize;
    if nu > n {
        crate::klog!("[ceph] osdmap num_up {} > num_osds {}", nu, n);
        return Err(EIO);
    }
    let mut up: Vec<u32> = Vec::new();
    if up.try_reserve(nu).is_err() {
        return Err(ENOMEM);
    }
    i = 0;
    while i < nu {
        let id = rd.u32()?;
        if id as usize >= n {
            crate::klog!("[ceph] osdmap up id {} >= num_osds {}", id, n);
            return Err(EIO);
        }
        up.push(id);
        i += 1;
    }

    let np = rd.u32()? as usize;
    if np > OSDMAP_MAX_POOLS {
        crate::klog!("[ceph] osdmap pool_count {} > {}", np, OSDMAP_MAX_POOLS);
        return Err(EMSGSIZE);
    }
    let mut pools: Vec<PoolInfo> = Vec::new();
    if pools.try_reserve(np).is_err() {
        return Err(ENOMEM);
    }
    i = 0;
    while i < np {
        let id = rd.i64()?;
        let pg_num = rd.u32()?;
        let pgp_num = rd.u32()?;
        let size = rd.u8()?;
        let name = rd.lstr()?;
        let mut nm: Vec<u8> = Vec::new();
        if nm.try_reserve(name.len()).is_err() {
            return Err(ENOMEM);
        }
        nm.extend_from_slice(name);
        pools.push(PoolInfo {
            id,
            pg_num,
            pgp_num,
            size,
            name: nm,
        });
        i += 1;
    }

    /* CRUSH 规则树：**不解析**（简化），但要按自述长度跳过并校验剩余。 */
    let crush_len = rd.u32()? as usize;
    if crush_len > rd.left() {
        crate::klog!("[ceph] osdmap crush_len {} > left {}", crush_len, rd.left());
        return Err(EIO);
    }
    rd.skip(crush_len)?;
    if rd.left() != 0 {
        crate::klog!("[ceph] osdmap trailing {} bytes", rd.left());
        return Err(EIO);
    }
    Ok(OsdMap {
        epoch,
        fsid,
        addrs,
        weights,
        up,
        pools,
    })
}

/// `ceph_str_hash_rjenkins`：Ceph 的默认对象哈希（`CEPH_STR_HASH_RJENKINS`）。
fn str_hash_rjenkins(data: &[u8]) -> u32 {
    let mut h: u32 = 0;
    let mut i = 0;
    while i < data.len() {
        h = h.wrapping_add(data[i] as u32);
        h = h.wrapping_add(h << 10);
        h ^= h >> 6;
        i += 1;
    }
    h = h.wrapping_add(h << 3);
    h ^= h >> 11;
    h = h.wrapping_add(h << 15);
    h
}

/// 对象落在池里的哪个 pg：`rjenkins(objname) & (pg_num - 1)`。
///
/// Ceph 的 `pg_pool_t.pg_num` 恒为 2 的幂；不是就返 `-EINVAL`（不猜）。
fn pg_index_for(objname: &[u8], pg_num: u32) -> Result<u32, i32> {
    if pg_num == 0 || (pg_num & (pg_num - 1)) != 0 {
        crate::klog!("[ceph] pg_num {} is not a power of two", pg_num);
        return Err(EINVAL);
    }
    Ok(str_hash_rjenkins(objname) & (pg_num - 1))
}

/// 定位一个对象的主 OSD：`(pg 序号, osd 号, osd 地址)`。
///
/// 简化（见 §F）：候选集是「up 且 weight > 0」的全部 OSD，主 = straw2 胜者；
/// **同一 pg 的对象用同一个 pgid 参与选择**（与 CRUSH「同 pg 同主」一致）。
fn pick_primary(
    map: &OsdMap,
    pool_id: i64,
    objname: &[u8],
) -> Result<(u32, u32, EntityAddr), i32> {
    let pool = match map.pool_by_id(pool_id) {
        Some(p) => p,
        None => {
            crate::klog!("[ceph] pool {} not in osdmap", pool_id);
            return Err(ENOENT);
        }
    };
    let cands = map.candidates();
    if cands.is_empty() {
        crate::klog!("[ceph] osdmap has no up osd with weight > 0");
        return Err(ENODEV);
    }
    let pg = pg_index_for(objname, pool.pg_num)?;
    let mut key: Vec<u8> = Vec::new();
    if key.try_reserve(8).is_err() {
        return Err(ENOMEM);
    }
    key.extend_from_slice(&pool_id.to_le_bytes());
    key.extend_from_slice(&pg.to_le_bytes());
    let id = match crush_pick_straw2(&key, 0, &cands) {
        Some(id) => id,
        None => {
            crate::klog!("[ceph] straw2 picked nothing from {} candidates", cands.len());
            return Err(ENODEV);
        }
    };
    let addr = match map.addr_of(id as u32) {
        Some(a) => a,
        None => {
            crate::klog!("[ceph] osd {} has no address in osdmap", id);
            return Err(EIO);
        }
    };
    if addr.ip == 0 || addr.port == 0 {
        crate::klog!("[ceph] osd {} addr is 0.0.0.0:0 (or port 0)", id);
        return Err(EIO);
    }
    crate::klog!(
        "[ceph] pool {} pg {} (pg_num {} pgp_num {} size {}) -> osd {} ({} candidates)",
        pool_id,
        pg,
        pool.pg_num,
        pool.pgp_num,
        pool.size,
        id,
        cands.len()
    );
    log_addr("primary osd addr", &addr);
    Ok((pg, id as u32, addr))
}

/// `{"prefix":"osdmap","epoch":N}`（mon 命令体的 JSON）。
fn mon_osdmap_cmd(epoch: u32) -> Result<Vec<u8>, i32> {
    let mut v: Vec<u8> = Vec::new();
    if v.try_reserve(MON_CMDLEN_MAX).is_err() {
        return Err(ENOMEM);
    }
    v.extend_from_slice(b"{\"prefix\":\"osdmap\",\"epoch\":");
    push_u32_dec(epoch, &mut v);
    v.extend_from_slice(b"}");
    Ok(v)
}

/// `TAG_MSG` 的 front（模块自定义信封，见 §F）：mon `osdmap` 查询。
fn mon_osdmap_request(seq: u64, tid: u32, epoch: u32, cmd: &[u8], w: &mut Wr) {
    w.u16(MSG_MON_COMMAND);
    w.u64(seq);
    w.u32(tid);
    w.u64(0); /* have_version：0 = 没有缓存的 osdmap */
    w.u16(0); /* session_mon */
    w.u64(0); /* session_mon_tid */
    w.u32(epoch);
    w.lstr(cmd);
}

/// 解 mon 应答：`msg_type u16 | tid u32 | result i32 | len u32 | map[len]`。
fn mon_osdmap_reply(b: &[u8]) -> Result<&[u8], i32> {
    let mut rd = Rd::new(b, "mon_osdmap_reply");
    let typ = rd.u16()?;
    if typ != MSG_MON_COMMAND_ACK {
        crate::klog!("[ceph] mon reply msg_type {} (want {})", typ, MSG_MON_COMMAND_ACK);
        return Err(EIO);
    }
    let _tid = rd.u32()?;
    let result = rd.i32()?;
    if result != 0 {
        crate::klog!("[ceph] mon osdmap command failed: {}", result);
        return Err(if result < 0 { result } else { EIO });
    }
    let n = rd.u32()? as usize;
    if n > FRAME_BODY_MAX {
        crate::klog!("[ceph] mon osdmap len {} > {}", n, FRAME_BODY_MAX);
        return Err(EMSGSIZE);
    }
    rd.take(n)
}

/// 走一条**已握手**的 mon 会话取 osdmap，并解成 [`OsdMap`]。
fn mon_get_osdmap(sess: &mut Session, epoch: u32) -> Result<OsdMap, i32> {
    if !sess.handshaked {
        return Err(ENOTCONN);
    }
    let cmd = mon_osdmap_cmd(epoch)?;
    let tid = next_tid() as u32;
    let mut w = Wr::new();
    w.reserve(2 + 8 + 4 + 8 + 2 + 8 + 4 + 4 + cmd.len())?;
    mon_osdmap_request(sess.msg_seq, tid, epoch, &cmd, &mut w);
    let reply = sess.exchange(&w.into_vec())?;
    let map = osdmap_decode(mon_osdmap_reply(&reply)?)?;
    crate::klog!(
        "[ceph] osdmap epoch {} fsid {:02x}{:02x}{:02x}{:02x}.. osds {} pools {}",
        map.epoch,
        map.fsid[0],
        map.fsid[1],
        map.fsid[2],
        map.fsid[3],
        map.addrs.len(),
        map.pools.len()
    );
    Ok(map)
}

/* ══════════════════════════════════════════════════════════════════════
 * MOSDOp 编解码
 * ══════════════════════════════════════════════════════════════════════ */

/// `CEPH_NOSNAP`：读「head」（最新）版本。
const CEPH_NOSNAP: u64 = !1u64;
/// `CEPH_ENTITY_TYPE_CLIENT`
const ENTITY_TYPE_CLIENT: u8 = 8;
/// 我们自称的 client 号（`ceph.57454E4F`），集群里不会与真 client 撞号。
const CLIENT_ENTITY_NUM: u64 = 0x0000_0000_5745_4E4F;

/// 请求里的一项 op。`payload` 只在写路径非空。
struct ReqOp<'a> {
    opcode: u16,
    flags: u32,
    offset: u64,
    length: u64,
    payload: &'a [u8],
}

/// 拼一条完整的 MOSDOp（字段顺序见模块文档 §D）。
fn encode_request(
    osdmap_epoch: u32,
    flags: u32,
    tid: u64,
    pool: i64,
    pool_ns: &[u8],
    object: &[u8],
    object_key: &[u8],
    object_hash: u32,
    snapid: u64,
    ops: &[ReqOp<'_>],
) -> Result<Vec<u8>, i32> {
    let mut payloads = 0usize;
    let mut i = 0;
    while i < ops.len() {
        payloads += ops[i].payload.len();
        i += 1;
    }
    let fixed = 4 + 4 + 1 + 8 + 8 + 4 + 8
        + (4 + pool_ns.len())
        + (4 + object.len())
        + (4 + object_key.len())
        + 4
        + 8
        + 4
        + ops.len() * 32
        + payloads;
    let mut w = Wr::new();
    w.reserve(fixed)?;

    w.u32(osdmap_epoch);
    w.u32(flags);
    /* osd_reqid_t：entity_name{type u8, num u64} + tid u64 + inc u32 */
    w.u8(ENTITY_TYPE_CLIENT);
    w.u64(CLIENT_ENTITY_NUM);
    w.u64(tid);
    w.u32(0);
    w.i64(pool);
    w.lstr(pool_ns);
    w.lstr(object);
    w.lstr(object_key);
    w.u32(object_hash);
    w.u64(snapid);
    w.u32(ops.len() as u32);
    i = 0;
    while i < ops.len() {
        let op = &ops[i];
        w.u16(op.opcode);
        w.u16(0);
        w.u32(op.flags);
        w.u64(op.offset);
        w.u64(op.length);
        w.u32(op.payload.len() as u32);
        w.u32(0);
        i += 1;
    }
    /* 载荷统一跟在所有 op 描述之后（与 RADOS 的 "ops 数组 + payload 区" 同构）。 */
    i = 0;
    while i < ops.len() {
        w.bytes(ops[i].payload);
        i += 1;
    }
    Ok(w.into_vec())
}

/// 一条应答里某个 op 的结果。
pub struct OpResult {
    pub rval: i32,
    /// 该 op 的读数据（`rdlen` 字节；写/同步 op 为空）。
    pub data: Vec<u8>,
}

/// 解码后的 MOSDOpReply。
pub struct RadosReply {
    pub tid: u64,
    pub osdmap_epoch: u32,
    pub flags: u32,
    pub results: Vec<OpResult>,
}

/// 拆应答：头 + 每 op 的 `{rval, rdlen}` + 尾部数据段。
fn decode_reply(buf: &[u8]) -> Result<RadosReply, i32> {
    let mut rd = Rd::new(buf, "osd_opreply");
    let tid = rd.u64()?;
    let osdmap_epoch = rd.u32()?;
    let flags = rd.u32()?;
    let num_ops = rd.u32()? as usize;
    if num_ops > 64 {
        crate::klog!("[ceph] reply num_ops {}", num_ops);
        return Err(EMSGSIZE);
    }
    let mut rvals: Vec<i32> = Vec::new();
    let mut rdlen: Vec<usize> = Vec::new();
    if rvals.try_reserve(num_ops).is_err() || rdlen.try_reserve(num_ops).is_err() {
        return Err(ENOMEM);
    }
    let mut i = 0;
    while i < num_ops {
        rvals.push(rd.i32()?);
        rdlen.push(rd.u32()? as usize);
        i += 1;
    }
    let mut results: Vec<OpResult> = Vec::new();
    if results.try_reserve(num_ops).is_err() {
        return Err(ENOMEM);
    }
    i = 0;
    while i < num_ops {
        let n = rdlen[i];
        if n > FRAME_BODY_MAX {
            crate::klog!("[ceph] reply rdlen {}", n);
            return Err(EMSGSIZE);
        }
        let mut data: Vec<u8> = Vec::new();
        if data.try_reserve(n).is_err() {
            return Err(ENOMEM);
        }
        let payload = rd.take(n)?;
        data.extend_from_slice(payload);
        results.push(OpResult { rval: rvals[i], data });
        i += 1;
    }
    Ok(RadosReply { tid, osdmap_epoch, flags, results })
}

/* ══════════════════════════════════════════════════════════════════════
 * 认证
 * ══════════════════════════════════════════════════════════════════════ */

/// 认证模式判定：只放 `auth_none`，cephx 明确拒绝。
///
/// cephx 要 `CEPH_MSG_AUTH` 的 `CephXAuthenticate` / ticket 往返，外加
/// AES-128-CBC 解 ticket（`crypto.rs` 里有 `Aes128`，但 ticket 里的
/// `ticket_blob` 结构、`rotating_secrets` 与 `service_ticket` 的签名链
/// 本轮都不做）。所以遇到要求 cephx 的集群直接 `-EACCES`。
fn check_auth(mode: u32) -> Result<(), i32> {
    match mode {
        AUTH_NONE => Ok(()),
        AUTH_CEPHX => {
            crate::klog!("[ceph] cephx required (unsupported)");
            Err(EACCES)
        }
        _ => {
            crate::klog!("[ceph] unknown auth mode {}", mode);
            Err(EACCES)
        }
    }
}

/* ══════════════════════════════════════════════════════════════════════
 * 传输：内核 socket + 停等 + 重传
 * ══════════════════════════════════════════════════════════════════════ */

unsafe extern "C" {
    /* net/socket.h：IPv4 一律 host 字节序（127.0.0.1 == 0x7F000001）。 */
    fn wenkernel_net_socket(domain: i64, kind: i64, protocol: i64) -> i64;
    fn wenkernel_net_close(id: i64) -> i64;
    fn wenkernel_net_connect(id: i64, address: u32, port: u16, timeout_polls: u32) -> i64;
    fn wenkernel_net_send(id: i64, data: *const u8, length: u32, timeout_polls: u32) -> i64;
    fn wenkernel_net_recv(
        id: i64,
        buffer: *mut u8,
        capacity: u32,
        out_len: *mut u32,
        timeout_polls: u32,
    ) -> i64;
    fn wenkernel_net_poll_once();
}

static NEXT_TID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0x1000);

fn next_tid() -> u64 {
    NEXT_TID.fetch_add(1, Ordering::Relaxed)
}

/// 一条到 mon/OSD 的 TCP 连接（msgr2 承载在上面）。
struct Session {
    sock: i64,
    /// 出向 `TAG_MSG` 的信封序号（重传沿用同一序号）。
    msg_seq: u64,
    /// 集群要求的认证模式（见 [`check_auth`]）。
    auth_mode: u32,
    /// banner 是否已经交换完。
    banner_done: bool,
    /// 握手（`server_ident`）是否已经完成。
    handshaked: bool,
    /// 对端给的 gid（日志用）。
    peer_gid: u64,
    /// 对端宣告的 features（日志用；`revision_1` 位表示它支持 msgr2.1）。
    peer_features: u64,
}

impl Session {
    /// 建 TCP 连接。`ip` 是 host 字节序。
    fn connect(ip: u32, port: u16, polls: u32) -> Result<Session, i32> {
        let id = unsafe { wenkernel_net_socket(KAF_INET, KSOCK_STREAM, 0) };
        if id < 0 {
            crate::klog!("[ceph] socket() failed {}", id);
            return Err(id as i32);
        }
        let mut rc = unsafe { wenkernel_net_connect(id, ip, port, 0) };
        let mut spent: u32 = 0;
        while rc != 0 {
            if rc != EAGAIN as i64 {
                crate::klog!(
                    "[ceph] connect {}.{}.{}.{}:{} failed {}",
                    (ip >> 24) & 0xff,
                    (ip >> 16) & 0xff,
                    (ip >> 8) & 0xff,
                    ip & 0xff,
                    port,
                    rc
                );
                unsafe { wenkernel_net_close(id) };
                return Err(rc as i32);
            }
            if spent >= polls {
                crate::klog!("[ceph] connect timeout after {} polls", spent);
                unsafe { wenkernel_net_close(id) };
                return Err(ETIMEDOUT);
            }
            unsafe { wenkernel_net_poll_once() };
            spent += 1;
            /* 单次试探重入（M10.29）：SYN 已在途，不重发。 */
            rc = unsafe { wenkernel_net_connect(id, ip, port, 1) };
        }
        Ok(Session {
            sock: id,
            msg_seq: 0,
            auth_mode: AUTH_NONE,
            banner_done: false,
            handshaked: false,
            peer_gid: 0,
            peer_features: 0,
        })
    }

    fn close(&mut self) {
        if self.sock >= 0 {
            unsafe { wenkernel_net_close(self.sock) };
            self.sock = -1;
        }
    }

    /// 把 `data` 整段发出去（TCP 停等由 C 侧按 MSS 分段，这里只补短写）。
    fn send_bytes(&mut self, data: &[u8]) -> Result<(), i32> {
        let mut sent = 0usize;
        while sent < data.len() {
            let rc = unsafe {
                wenkernel_net_send(
                    self.sock,
                    data[sent..].as_ptr(),
                    (data.len() - sent) as u32,
                    POLLS_SEND,
                )
            };
            if rc < 0 {
                crate::klog!("[ceph] send failed {} at {}/{}", rc, sent, data.len());
                return Err(rc as i32);
            }
            if rc == 0 {
                crate::klog!("[ceph] send stalled at {}/{}", sent, data.len());
                return Err(EIO);
            }
            sent += rc as usize;
        }
        Ok(())
    }

    /// 读满 `want` 字节。**短读循环**：`recv` 返回 `-EAGAIN` 时 `poll_once`
    /// 推进协议栈，轮询次数用完返 `-ETIMEDOUT`（时间基在 C 侧，内核不读时钟）。
    fn recv_bytes(&mut self, want: usize, polls: u32) -> Result<Vec<u8>, i32> {
        let mut out: Vec<u8> = Vec::new();
        if out.try_reserve(want).is_err() {
            return Err(ENOMEM);
        }
        let mut spent: u32 = 0;
        while out.len() < want {
            let mut buf = [0u8; 1024];
            let mut got: u32 = 0;
            let rc = unsafe {
                wenkernel_net_recv(
                    self.sock,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &mut got,
                    0,
                )
            };
            if rc == 0 {
                let n = if (got as usize) < buf.len() { got as usize } else { buf.len() };
                if n == 0 {
                    crate::klog!(
                        "[ceph] peer closed at {}/{} bytes",
                        out.len(),
                        want
                    );
                    return Err(ECONNRESET);
                }
                out.extend_from_slice(&buf[..n]);
                continue;
            }
            if rc != EAGAIN as i64 {
                crate::klog!("[ceph] recv failed {}", rc);
                return Err(rc as i32);
            }
            if spent >= polls {
                return Err(ETIMEDOUT);
            }
            spent += 1;
            unsafe { wenkernel_net_poll_once() };
        }
        Ok(out)
    }

    /// 发一帧（把 `body` 整条放第 0 段）。
    fn send_frame(&mut self, tag: u8, body: &[u8]) -> Result<(), i32> {
        let mut wire: Vec<u8> = Vec::new();
        let segs: [&[u8]; 1] = [body];
        frame_encode(tag, &segs, &mut wire)?;
        self.send_bytes(&wire)
    }

    /// 收一帧：先读**定长 32 字节 preamble** 并校验，再按里面的长度读
    /// 「payload + epilogue」。preamble 定长让这里不需要「先猜长度」。
    fn recv_frame(&mut self, polls: u32) -> Result<Frame, i32> {
        let head = self.recv_bytes(FRAME_PREAMBLE_LEN, polls)?;
        let pre = preamble_decode(&head)?;
        let rest = self.recv_bytes(pre.total + FRAME_EPILOGUE_LEN, polls)?;
        let mut all: Vec<u8> = Vec::new();
        if all.try_reserve(head.len() + rest.len()).is_err() {
            return Err(ENOMEM);
        }
        all.extend_from_slice(&head);
        all.extend_from_slice(&rest);
        frame_decode(&all)
    }

    /// 发一条 `TAG_MSG` 消息。
    fn send_message(&mut self, body: &[u8]) -> Result<(), i32> {
        self.msg_seq = self.msg_seq.wrapping_add(1);
        self.send_frame(TAG_MSG, body)
    }

    /// 收一条 `TAG_MSG`：途中允许 `TAG_ACK`（跳过），其余 tag 一律当协议错。
    fn recv_message(&mut self, polls: u32) -> Result<Frame, i32> {
        let mut acks: u32 = 0;
        loop {
            let f = self.recv_frame(polls)?;
            if f.tag == TAG_MSG {
                return Ok(f);
            }
            if f.tag == TAG_ACK {
                acks += 1;
                if acks > 8 {
                    crate::klog!("[ceph] too many TAG_ACK in a row");
                    return Err(EIO);
                }
                continue;
            }
            if f.tag == TAG_CLOSE {
                crate::klog!("[ceph] peer sent TAG_CLOSE");
                return Err(ECONNRESET);
            }
            crate::klog!(
                "[ceph] unexpected frame tag {:#04x} while waiting for msg",
                f.tag
            );
            return Err(EIO);
        }
    }

    /// 停等请求-应答：发 → 等；超时重传 [`RETRANSMITS`] 次后 `-ETIMEDOUT`。
    fn exchange(&mut self, body: &[u8]) -> Result<Vec<u8>, i32> {
        let mut attempt: u32 = 0;
        loop {
            self.send_message(body)?;
            match self.recv_message(POLLS_WAIT) {
                Ok(f) => return Ok(f.into_front()),
                Err(e) => {
                    if e == ETIMEDOUT && attempt < RETRANSMITS {
                        attempt += 1;
                        crate::klog!(
                            "[ceph] timeout at {} polls, retransmit {}/{}",
                            POLLS_WAIT,
                            attempt,
                            RETRANSMITS
                        );
                        continue;
                    }
                    return Err(e);
                }
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.close();
    }
}

/// msgr2 banner 交换：双方各发**26 字节**（`"ceph v2\n"` + len + 2 × u64）。
fn msgr2_banner(sess: &mut Session) -> Result<(), i32> {
    let mut out: Vec<u8> = Vec::new();
    banner_encode(MSGR2_SUPPORTED, MSGR2_REQUIRED, &mut out)?;
    sess.send_bytes(&out)?;
    let got = sess.recv_bytes(MSGR2_BANNER_WIRE, POLLS_WAIT)?;
    let b = banner_decode(&got)?;
    banner_check(&b)?;
    crate::klog!(
        "[ceph] banner ok: peer supported {:#x} required {:#x}",
        b.supported,
        b.required
    );
    if b.supported & MSGR2_FEATURE_REVISION_1 == 0 {
        crate::klog!("[ceph] peer is msgr2.0-only; using crc framing");
    }
    sess.banner_done = true;
    Ok(())
}

/// 握手 + 认证（`auth_none`）+ 双方标识交换。序列与字段见模块文档 §E。
///
/// `peer` 是**我们看到的对端地址**（hello 里要带），`entity_type` 是本端身份。
fn msgr2_negotiate(
    sess: &mut Session,
    entity_type: u8,
    peer: &EntityAddr,
) -> Result<(), i32> {
    if !sess.banner_done {
        return Err(EINVAL);
    }
    /* ---- 1. hello ---- */
    let mut w = Wr::new();
    w.reserve(1 + ENTITY_ADDR_LEN)?;
    hello_encode(entity_type, peer, &mut w);
    sess.send_frame(TAG_HELLO, &w.into_vec())?;

    let f = sess.recv_frame(POLLS_WAIT)?;
    if f.tag != TAG_HELLO {
        crate::klog!(
            "[ceph] unexpected handshake tag {:#04x} (want hello {:#04x})",
            f.tag,
            TAG_HELLO
        );
        return Err(EOPNOTSUPP);
    }
    let (peer_type, peer_addr) = hello_decode(f.front())?;
    log_addr("hello from", &peer_addr);
    if peer_type != ENTITY_TYPE_MON && peer_type != ENTITY_TYPE_OSD {
        crate::klog!("[ceph] hello entity_type {} unsupported", peer_type);
        return Err(EOPNOTSUPP);
    }

    /* ---- 2. auth_request（method = none, mode = crc） ---- */
    check_auth(sess.auth_mode)?;
    let modes: [u32; 1] = [CEPH_CON_MODE_CRC];
    let mut w = Wr::new();
    w.reserve(4 + 4 + 4 * modes.len())?;
    auth_request_encode(AUTH_NONE, &modes, &mut w);
    sess.send_frame(TAG_AUTH_REQUEST, &w.into_vec())?;

    let f = sess.recv_frame(POLLS_WAIT)?;
    let done = match f.tag {
        TAG_AUTH_DONE => auth_done_decode(f.front())?,
        TAG_AUTH_BAD_METHOD => {
            let bad = auth_bad_method_decode(f.front())?;
            let mut has_none = false;
            let mut has_cephx = false;
            let mut i = 0;
            while i < bad.methods.len() {
                if bad.methods[i] == AUTH_NONE {
                    has_none = true;
                }
                if bad.methods[i] == AUTH_CEPHX {
                    has_cephx = true;
                }
                i += 1;
            }
            crate::klog!(
                "[ceph] auth_bad_method: method {} result {} (none {} cephx {})",
                bad.method,
                bad.result,
                has_none as u8,
                has_cephx as u8
            );
            if has_cephx && !has_none {
                crate::klog!("[ceph] cephx required (unsupported)");
                return Err(EACCES);
            }
            return Err(EACCES);
        }
        TAG_AUTH_REPLY_MORE | TAG_AUTH_REQUEST_MORE => {
            // `auth_none` 不该有 challenge；有就说明对端在要别的机制。
            return auth_more_check(f.front());
        }
        t => {
            crate::klog!("[ceph] unexpected handshake tag {:#04x} during auth", t);
            return Err(EOPNOTSUPP);
        }
    };
    if done.mode != CEPH_CON_MODE_UNNEGOTIATED && done.mode != CEPH_CON_MODE_CRC {
        crate::klog!("[ceph] con_mode {} unsupported (crc only)", done.mode);
        return Err(EOPNOTSUPP);
    }
    crate::klog!(
        "[ceph] auth_none ok: global_id {} con_mode {}",
        done.global_id,
        done.mode
    );
    sess.peer_gid = done.global_id;

    /* ---- 3. client_ident → server_ident ---- */
    let addrs: [EntityAddr; 1] = [*peer];
    let mut w = Wr::new();
    w.reserve(4 + ENTITY_ADDR_LEN * 2 + 8 * 6)?;
    client_ident_encode(
        &addrs,
        peer,
        CLIENT_ENTITY_NUM,
        0,
        MSGR2_SUPPORTED,
        MSGR2_REQUIRED,
        0,
        0,
        &mut w,
    );
    sess.send_frame(TAG_CLIENT_IDENT, &w.into_vec())?;

    let f = sess.recv_frame(POLLS_WAIT)?;
    if f.tag != TAG_SERVER_IDENT {
        crate::klog!(
            "[ceph] unexpected handshake tag {:#04x} (want server_ident {:#04x})",
            f.tag,
            TAG_SERVER_IDENT
        );
        return Err(EOPNOTSUPP);
    }
    let si = server_ident_decode(f.front())?;
    sess.peer_gid = si.gid;
    sess.peer_features = si.features;
    crate::klog!(
        "[ceph] msgr2 handshake done: gid {} seq {} features {:#x}",
        si.gid,
        si.global_seq,
        si.features
    );
    sess.handshaked = true;
    Ok(())
}

/* ══════════════════════════════════════════════════════════════════════
 * RADOS 对象读写
 * ══════════════════════════════════════════════════════════════════════ */

/// 读一个对象的 `[objoff, objoff+out.len())`。对象尾短读按 0 补齐（RADOS
/// 对越界读返回短 `rdlen`）。
fn read_object(
    sess: &mut Session,
    pool: i64,
    pool_ns: &[u8],
    hdr: &RbdHeader,
    objno: u64,
    objoff: u64,
    out: &mut [u8],
) -> Result<(), i32> {
    if out.is_empty() {
        return Ok(());
    }
    let mut name: Vec<u8> = Vec::new();
    object_name(hdr, objno, &mut name)?;
    let tid = next_tid();
    let ops: [ReqOp<'_>; 1] = [ReqOp {
        opcode: OSD_OP_READ,
        flags: OSD_OP_FLAG_FADVISE_NOCACHE,
        offset: objoff,
        length: out.len() as u64,
        payload: &[],
    }];
    let req = encode_request(
        0,
        OSD_FLAG_READ | OSD_FLAG_ACK,
        tid,
        pool,
        pool_ns,
        &name,
        &[],
        0,
        CEPH_NOSNAP,
        &ops,
    )?;
    let raw = sess.exchange(&req)?;
    let rep = decode_reply(&raw)?;
    if rep.tid != tid {
        crate::klog!("[ceph] reply tid {} != {}", rep.tid, tid);
        return Err(EIO);
    }
    let first = match rep.results.first() {
        Some(r) => r,
        None => {
            crate::klog!("[ceph] read reply without op result");
            return Err(EIO);
        }
    };
    if first.rval != 0 {
        crate::klog!("[ceph] read rval {}", first.rval);
        return Err(if first.rval == ENOENT { ENOENT } else { EIO });
    }
    let n = if first.data.len() < out.len() { first.data.len() } else { out.len() };
    out[..n].copy_from_slice(&first.data[..n]);
    let mut i = n;
    while i < out.len() {
        out[i] = 0;
        i += 1;
    }
    Ok(())
}

/// 读一个对象的 `[objoff, objoff+out.len())`，按 [`IO_CHUNK`] 分段。
fn read_object_chunked(
    sess: &mut Session,
    pool: i64,
    pool_ns: &[u8],
    hdr: &RbdHeader,
    objno: u64,
    objoff: u64,
    out: &mut [u8],
) -> Result<(), i32> {
    let mut pos = 0usize;
    while pos < out.len() {
        let left = out.len() - pos;
        let n = if left > IO_CHUNK { IO_CHUNK } else { left };
        read_object(
            sess,
            pool,
            pool_ns,
            hdr,
            objno,
            objoff + pos as u64,
            &mut out[pos..pos + n],
        )?;
        pos += n;
    }
    Ok(())
}

/// 往对象写一段：`objoff == 0` 且长度正好是整对象时用 `WRITEFULL`，
/// 否则用带偏移的 `WRITE`。
fn write_object(
    sess: &mut Session,
    pool: i64,
    pool_ns: &[u8],
    hdr: &RbdHeader,
    objno: u64,
    objoff: u64,
    data: &[u8],
) -> Result<(), i32> {
    if data.is_empty() {
        return Ok(());
    }
    let mut name: Vec<u8> = Vec::new();
    object_name(hdr, objno, &mut name)?;
    let full = objoff == 0 && data.len() as u64 == hdr.object_size();
    let tid = next_tid();
    let ops: [ReqOp<'_>; 1] = [ReqOp {
        opcode: if full { OSD_OP_WRITEFULL } else { OSD_OP_WRITE },
        flags: 0,
        offset: if full { 0 } else { objoff },
        length: data.len() as u64,
        payload: data,
    }];
    let req = encode_request(
        0,
        OSD_FLAG_WRITE | OSD_FLAG_ACK,
        tid,
        pool,
        pool_ns,
        &name,
        &[],
        0,
        CEPH_NOSNAP,
        &ops,
    )?;
    let raw = sess.exchange(&req)?;
    let rep = decode_reply(&raw)?;
    if rep.tid != tid {
        crate::klog!("[ceph] write reply tid {} != {}", rep.tid, tid);
        return Err(EIO);
    }
    match rep.results.first() {
        Some(r) if r.rval == 0 => Ok(()),
        Some(r) => {
            crate::klog!("[ceph] write rval {}", r.rval);
            Err(EIO)
        }
        None => {
            crate::klog!("[ceph] write reply without op result");
            Err(EIO)
        }
    }
}

/// 收尾：对刚写过的对象发 `CEPH_OSD_OP_STARTSYNC`（等 OSD 把回包落盘）。
fn start_sync(
    sess: &mut Session,
    pool: i64,
    pool_ns: &[u8],
    hdr: &RbdHeader,
    objno: u64,
) -> Result<(), i32> {
    let mut name: Vec<u8> = Vec::new();
    object_name(hdr, objno, &mut name)?;
    let tid = next_tid();
    let ops: [ReqOp<'_>; 1] = [ReqOp {
        opcode: OSD_OP_STARTSYNC,
        flags: 0,
        offset: 0,
        length: 0,
        payload: &[],
    }];
    let req = encode_request(
        0,
        OSD_FLAG_WRITE | OSD_FLAG_ONDISK,
        tid,
        pool,
        pool_ns,
        &name,
        &[],
        0,
        CEPH_NOSNAP,
        &ops,
    )?;
    let raw = sess.exchange(&req)?;
    let rep = decode_reply(&raw)?;
    match rep.results.first() {
        Some(r) if r.rval == 0 => Ok(()),
        Some(r) => {
            crate::klog!("[ceph] startsync rval {}", r.rval);
            Err(EIO)
        }
        None => Err(EIO),
    }
}

/* ══════════════════════════════════════════════════════════════════════
 * 设备表
 * ══════════════════════════════════════════════════════════════════════ */

/// 一台在册的 RBD 设备。
struct Dev {
    hdr: RbdHeader,
    /// 池名（作为 `pool_ns` 上线；池 **id** 需要 osdmap，本轮为 0）。
    pool: Vec<u8>,
    /// 镜像名（日志用；对象名前缀来自头里的 `object_prefix`）。
    image: Vec<u8>,
    pool_id: i64,
    sess: Session,
    slot: i32,
    reads: u64,
    writes: u64,
    errors: u64,
}

/// 设备表。`RefCell` 而不是 `&mut`：单线程串行，但要防重入（`try_borrow_mut`
/// 失败返 `-EBUSY` 而不是 panic）。
struct Table {
    devs: RefCell<Vec<Dev>>,
}

static TABLE: AtomicPtr<Table> = AtomicPtr::new(ptr::null_mut());

fn table() -> Option<&'static Table> {
    let cur = TABLE.load(Ordering::Acquire);
    if !cur.is_null() {
        return Some(unsafe { &*cur });
    }
    let fresh = Box::into_raw(Box::new(Table { devs: RefCell::new(Vec::new()) }));
    match TABLE.compare_exchange(
        ptr::null_mut(),
        fresh,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => Some(unsafe { &*fresh }),
        Err(winner) => {
            /* 极小概率的另一路先建好了：丢掉自己的。 */
            unsafe { drop(Box::from_raw(fresh)) };
            Some(unsafe { &*winner })
        }
    }
}

/// 块设备 io 回调类型（对应 `kernel/blk/blkdev.h` 的 `BlkIoFn`：
/// `long (*)(void* ctx, uint64_t lba, void* buf, unsigned sectors, bool write)`）。
pub type RbdIoFn =
    unsafe extern "C" fn(ctx: *mut c_void, lba: u64, buf: *mut u8, sectors: u32, write: bool) -> i64;

/// 注册钩子类型：C++ 侧把 `blk_register` 包一层传进来（见模块文档 §接线）。
pub type RbdRegisterFn = extern "C" fn(
    name: *const u8,
    sectors: u64,
    sector_size: u32,
    io: RbdIoFn,
    ctx: *mut c_void,
) -> i32;

static REGISTER_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/* ══════════════════════════════════════════════════════════════════════
 * 字节偏移读/写（RMW）
 * ══════════════════════════════════════════════════════════════════════ */

/// 从设备读 `[off, off+buf.len())`。越过镜像尾的部分补 0；完全越界返回
/// `Ok(())` 且不动 buf（块设备层的「夹取」语义在这里等价于全 0）。
fn dev_read(dev: &mut Dev, off: u64, buf: &mut [u8]) -> Result<(), i32> {
    if buf.is_empty() {
        return Ok(());
    }
    let mut i = 0;
    while i < buf.len() {
        buf[i] = 0;
        i += 1;
    }
    if off >= dev.hdr.size {
        return Ok(());
    }
    let end = min_u64(off + buf.len() as u64, dev.hdr.size);
    let total = (end - off) as usize;
    let mut pos = 0usize;
    let mut at = off;
    while pos < total {
        let loc = map_offset(&dev.hdr, at)?;
        let avail = obj_avail(&dev.hdr, at, &loc);
        let left = (total - pos) as u64;
        let want = min_u64(avail, left);
        let n = if want > IO_CHUNK as u64 { IO_CHUNK } else { want as usize };
        if n == 0 {
            /* obj_avail() 为 0（对象号/条带边界算出零长区间，或镜像头自相
             * 矛盾）时 pos 与 at 都不前进：原来的循环会永久空转，且一行
             * 日志都不打，外部表现就是「串口没有任何输出地卡死」。 */
            crate::klog!("[ceph] dev_read stalled: no progress at off={}", at);
            return Err(EIO);
        }
        read_object(
            &mut dev.sess,
            dev.pool_id,
            &dev.pool,
            &dev.hdr,
            loc.objno,
            loc.objoff,
            &mut buf[pos..pos + n],
        )?;
        pos += n;
        at += n as u64;
    }
    dev.reads += 1;
    Ok(())
}

/// 部分写：整对象读-改-写（任务书要求），写完 `STARTSYNC`。
fn rmw_object(dev: &mut Dev, objno: u64, objoff: u64, src: &[u8]) -> Result<(), i32> {
    let obj_start = match object_start(&dev.hdr, objno) {
        Some(s) => s,
        None => {
            crate::klog!(
                "[ceph] partial write to striped image unsupported (objno {})",
                objno
            );
            return Err(EOPNOTSUPP);
        }
    };
    let obj_size = dev.hdr.object_size();
    let obj_len = min_u64(obj_size, dev.hdr.size - obj_start) as usize;
    if obj_len as u64 > RMW_MAX_BYTES {
        crate::klog!(
            "[ceph] partial write RMW needs {} bytes > {} limit",
            obj_len,
            RMW_MAX_BYTES
        );
        return Err(EOPNOTSUPP);
    }
    if (objoff as usize) + src.len() > obj_len {
        crate::klog!(
            "[ceph] rmw splice {} + {} > {}",
            objoff,
            src.len(),
            obj_len
        );
        return Err(EIO);
    }
    let mut buf: Vec<u8> = Vec::new();
    if buf.try_reserve(obj_len).is_err() {
        crate::klog!("[ceph] oom rmw buffer {} bytes", obj_len);
        return Err(ENOMEM);
    }
    buf.resize(obj_len, 0);
    read_object_chunked(
        &mut dev.sess,
        dev.pool_id,
        &dev.pool,
        &dev.hdr,
        objno,
        0,
        &mut buf,
    )?;
    buf[objoff as usize..objoff as usize + src.len()].copy_from_slice(src);
    let mut pos = 0usize;
    while pos < buf.len() {
        let left = buf.len() - pos;
        let n = if left > IO_CHUNK { IO_CHUNK } else { left };
        write_object(
            &mut dev.sess,
            dev.pool_id,
            &dev.pool,
            &dev.hdr,
            objno,
            pos as u64,
            &buf[pos..pos + n],
        )?;
        pos += n;
    }
    start_sync(&mut dev.sess, dev.pool_id, &dev.pool, &dev.hdr, objno)
}

/// 从设备写 `[off, off+data.len())`。
fn dev_write(dev: &mut Dev, off: u64, data: &[u8]) -> Result<(), i32> {
    if data.is_empty() {
        return Ok(());
    }
    if off >= dev.hdr.size {
        crate::klog!("[ceph] write offset {} beyond size {}", off, dev.hdr.size);
        return Err(ENOSPC);
    }
    let end = min_u64(off + data.len() as u64, dev.hdr.size);
    let total = (end - off) as usize;
    let obj_size = dev.hdr.object_size();
    let mut pos = 0usize;
    let mut at = off;
    let mut last_objno: u64 = 0;
    while pos < total {
        let loc = map_offset(&dev.hdr, at)?;
        let avail = obj_avail(&dev.hdr, at, &loc);
        let left = (total - pos) as u64;
        let want = min_u64(avail, left);
        let n = want as usize;
        let whole = loc.objoff == 0 && want == obj_size;
        if whole {
            let mut p = 0usize;
            while p < n {
                let l = n - p;
                let step = if l > IO_CHUNK { IO_CHUNK } else { l };
                write_object(
                    &mut dev.sess,
                    dev.pool_id,
                    &dev.pool,
                    &dev.hdr,
                    loc.objno,
                    p as u64,
                    &data[pos + p..pos + p + step],
                )?;
                p += step;
            }
        } else {
            rmw_object(dev, loc.objno, loc.objoff, &data[pos..pos + n])?;
        }
        last_objno = loc.objno;
        pos += n;
        at += want;
    }
    /* 整对象写也要 STARTSYNC：ACL 只保证内存落地，ONDISK 才是真的落盘。 */
    if total > 0 {
        start_sync(&mut dev.sess, dev.pool_id, &dev.pool, &dev.hdr, last_objno)?;
    }
    dev.writes += 1;
    Ok(())
}

/// 占位（保持 `no-op` 分支形状，避免未使用变量告警）。
#[allow(dead_code)]
fn n_dummy() {}

/* ══════════════════════════════════════════════════════════════════════
 * attach / 导出
 * ══════════════════════════════════════════════════════════════════════ */

/// 解析 `a.b.c.d[:port]`（host 字节序）。不做 DNS：主机名一律拒，
/// 日志里明说要数字点分。
fn parse_mon(s: &[u8]) -> Result<(u32, u16), i32> {
    let mut i = 0usize;
    let mut ip: u32 = 0;
    let mut part = 0;
    while part < 4 {
        let start = i;
        let mut v: u32 = 0;
        while i < s.len() && s[i] >= b'0' && s[i] <= b'9' {
            v = v * 10 + (s[i] - b'0') as u32;
            if v > 255 {
                crate::klog!("[ceph] mon octet {} > 255", v);
                return Err(EINVAL);
            }
            i += 1;
        }
        if i == start {
            crate::klog!(
                "[ceph] mon must be dotted-quad IPv4[:port] (DNS not available)"
            );
            return Err(EINVAL);
        }
        ip = (ip << 8) | v;
        part += 1;
        if part < 4 {
            if i >= s.len() || s[i] != b'.' {
                crate::klog!(
                    "[ceph] mon must be dotted-quad IPv4[:port] (DNS not available)"
                );
                return Err(EINVAL);
            }
            i += 1;
        }
    }
    if i == s.len() {
        return Ok((ip, MON_PORT_DEFAULT));
    }
    if s[i] != b':' {
        crate::klog!("[ceph] bad mon spec at byte {}", i);
        return Err(EINVAL);
    }
    i += 1;
    let mut port: u32 = 0;
    let start = i;
    while i < s.len() && s[i] >= b'0' && s[i] <= b'9' {
        port = port * 10 + (s[i] - b'0') as u32;
        if port > 65535 {
            crate::klog!("[ceph] mon port {} > 65535", port);
            return Err(EINVAL);
        }
        i += 1;
    }
    if i == start || i != s.len() || port == 0 {
        crate::klog!("[ceph] bad mon port");
        return Err(EINVAL);
    }
    Ok((ip, port as u16))
}

/// 从一个 C 字符串指针取可能是 NULL / 无 NUL 结尾的字节串。
fn cstr_bytes(p: *const u8, max: usize) -> Result<&'static [u8], i32> {
    if p.is_null() {
        return Err(EINVAL);
    }
    let mut n = 0usize;
    while n < max {
        if unsafe { *p.add(n) } == 0 {
            break;
        }
        n += 1;
    }
    if n == 0 || n >= max {
        return Err(EINVAL);
    }
    Ok(unsafe { core::slice::from_raw_parts(p, n) })
}

/// 打开镜像：读 `rbd_header.<image>` 并解析。`sess` 必须是**已握手的主 OSD**
/// 会话（osdmap 里查到的主 OSD），`pool` 是 osdmap 里解析出的池号。
fn open_image(sess: &mut Session, pool: i64, image: &[u8]) -> Result<RbdHeader, i32> {
    let mut oid: Vec<u8> = Vec::new();
    if oid.try_reserve(11 + image.len()).is_err() {
        return Err(ENOMEM);
    }
    oid.extend_from_slice(b"rbd_header.");
    oid.extend_from_slice(image);

    /* 头对象很短（112 字节 + 快照名数组），一次 4 KiB 读够；`obj_read_raw`
     * 本身会按 `IO_CHUNK` 分段，越界部分由 OSD 返回短读、我们补 0。 */
    let mut buf: Vec<u8> = Vec::new();
    if buf.try_reserve(RBD_HEADER_MAX_READ).is_err() {
        return Err(ENOMEM);
    }
    buf.resize(RBD_HEADER_MAX_READ, 0);
    obj_read_raw(sess, pool, &oid, 0, &mut buf)?;
    let mut used = buf.len();
    /* 找末尾：头 blob 之后全是 0，取最后一个非 0 字节 +1 即可（头部没有
     * 值为 0 的字段结尾是常态，这里只影响"多长算够"，解析本身不依赖它）。 */
    while used > 0 && buf[used - 1] == 0 {
        used -= 1;
    }
    if used < RBD_HEADER_V2_LEN {
        used = if buf.len() < RBD_HEADER_V2_LEN { buf.len() } else { RBD_HEADER_V2_LEN };
    }
    parse_header(&buf[..used])
}

/// 头对象最多读这么多字节（远超 112 字节的真实头 + 快照数组）。
const RBD_HEADER_MAX_READ: usize = 4096;

/// 一个只用于借位的最小合法头（`read_object` 需要 `&RbdHeader` 才能拼对象名，
/// 而读头对象本身按名字直取，故这里给个占位）。
static DUMMY_HDR: RbdHeader = RbdHeader {
    size: 1u64 << 20,
    order: 20,
    features: 0,
    object_prefix: [0u8; OBJ_PREFIX_MAX],
    object_prefix_len: 0,
    stripe_unit: 1u64 << 20,
    stripe_count: 1,
    snapshot_count: 0,
};

/// 按**完整对象名**读一段（头对象/目录对象用，不走 `object_prefix`）。
fn obj_read_raw(
    sess: &mut Session,
    pool: i64,
    oid: &[u8],
    objoff: u64,
    out: &mut [u8],
) -> Result<(), i32> {
    let mut pos = 0usize;
    while pos < out.len() {
        let left = out.len() - pos;
        let n = if left > IO_CHUNK { IO_CHUNK } else { left };
        let tid = next_tid();
        let ops: [ReqOp<'_>; 1] = [ReqOp {
            opcode: OSD_OP_READ,
            flags: OSD_OP_FLAG_FADVISE_NOCACHE,
            offset: objoff + pos as u64,
            length: n as u64,
            payload: &[],
        }];
        let req = encode_request(
            0,
            OSD_FLAG_READ | OSD_FLAG_ACK,
            tid,
            pool,
            &[],
            oid,
            &[],
            0,
            CEPH_NOSNAP,
            &ops,
        )?;
        let raw = sess.exchange(&req)?;
        let rep = decode_reply(&raw)?;
        let first = match rep.results.first() {
            Some(r) => r,
            None => return Err(EIO),
        };
        if first.rval != 0 {
            return Err(if first.rval == ENOENT { ENOENT } else { EIO });
        }
        let got = if first.data.len() < n { first.data.len() } else { n };
        out[pos..pos + got].copy_from_slice(&first.data[..got]);
        let mut i = got;
        while i < n {
            out[pos + i] = 0;
            i += 1;
        }
        pos += n;
    }
    Ok(())
}

/// 把一台设备挂进设备表，再经钩子注册成块设备；返回块设备槽位。
fn register_dev(dev: Dev) -> Result<i32, i32> {
    let hook_addr = REGISTER_HOOK.load(Ordering::Acquire);
    if hook_addr == 0 {
        crate::klog!("[ceph] no block-register hook installed");
        return Err(EOPNOTSUPP);
    }
    let hook: RbdRegisterFn = unsafe { core::mem::transmute(hook_addr) };
    let t = match table() {
        Some(t) => t,
        None => return Err(ENOMEM),
    };
    let mut guard = match t.devs.try_borrow_mut() {
        Ok(g) => g,
        Err(_) => return Err(EBUSY),
    };
    if guard.len() >= MAX_DEVS {
        crate::klog!("[ceph] too many rbd devices ({})", MAX_DEVS);
        return Err(ENOSPC);
    }
    let handle = guard.len();
    let sectors = dev.hdr.sector_count();
    let mut name = [0u8; 24];
    if guard.try_reserve(1).is_err() {
        return Err(ENOMEM);
    }
    guard.push(dev);
    /* 名字：rbd<handle> */
    name[0] = b'r';
    name[1] = b'b';
    name[2] = b'd';
    if handle < 10 {
        name[3] = b'0' + handle as u8;
        name[4] = 0;
    } else {
        name[3] = b'0' + (handle / 10) as u8;
        name[4] = b'0' + (handle % 10) as u8;
        name[5] = 0;
    }
    let ctx = (handle + 1) as *mut c_void;
    let slot = hook(name.as_ptr(), sectors, SECTOR_SIZE, wenkernel_rbd_io, ctx);
    if slot < 0 {
        crate::klog!("[ceph] blk_register failed {}", slot);
        let _ = guard.pop();
        return Err(ENODEV);
    }
    guard[handle].slot = slot;
    crate::klog!(
        "[ceph] rbd device {} attached: {} sectors, order {}, features {:#x}",
        core::str::from_utf8(&name[..name_len_of(&name)]).unwrap_or("?"),
        sectors,
        guard[handle].hdr.order,
        guard[handle].hdr.features
    );
    Ok(slot)
}

fn name_len_of(name: &[u8; 24]) -> usize {
    let mut i = 0;
    while i < name.len() && name[i] != 0 {
        i += 1;
    }
    i
}

/* ══════════════════════════════════════════════════════════════════════
 * C ABI
 * ══════════════════════════════════════════════════════════════════════ */

/// 安装块设备注册钩子（C++ 侧把 `blk_register` 包一层传进来）。
/// 传 `None` 可卸载。**必须在 `wenkernel_rbd_attach` 之前调用**。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_rbd_set_register_hook(hook: Option<RbdRegisterFn>) {
    let addr = match hook {
        Some(f) => f as usize,
        None => 0,
    };
    REGISTER_HOOK.store(addr, Ordering::Release);
}

/// 挂载一台 RBD 镜像并注册成块设备。
///
/// 参数：
/// - `mon`：`"A.B.C.D"` 或 `"A.B.C.D:port"`（**只认数字点分 IPv4**，内核没 DNS；
///   省略端口时用 msgr2 的 3300）。
/// - `pool`：池名（NUL 结尾）。
/// - `image`：镜像名（NUL 结尾）。
/// - `out_err`：可为 NULL；失败时写入负 errno。
///
/// 返回块设备槽位（≥0）或负 errno。链路是「mon 握手/认证 → osdmap →
/// 主 OSD → 镜像头 → 注册」，**但 §E 的握手 tag 字节值与 §F 的信封是
/// 未核对过的**（本机没有真集群），真实集群上大概率在这里失败并打日志。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_rbd_attach(
    mon: *const u8,
    pool: *const u8,
    image: *const u8,
    out_err: *mut i32,
) -> i32 {
    let rc = attach_impl(mon, pool, image);
    match rc {
        Ok(slot) => slot,
        Err(e) => {
            if !out_err.is_null() {
                unsafe { *out_err = e };
            }
            e
        }
    }
}

/// 完整的真集群链路：mon 握手/认证 → 取 osdmap → 定位主 OSD → 连 OSD →
/// 读镜像头 → 注册块设备。每一步的失败点都带日志（见模块文档 §E/§F）。
fn attach_impl(mon: *const u8, pool: *const u8, image: *const u8) -> Result<i32, i32> {
    let mon_s = cstr_bytes(mon, 128)?;
    let pool_s = cstr_bytes(pool, 128)?;
    let image_s = cstr_bytes(image, 256)?;
    let (ip, port) = parse_mon(mon_s)?;

    let mut pool_v: Vec<u8> = Vec::new();
    let mut image_v: Vec<u8> = Vec::new();
    if pool_v.try_reserve(pool_s.len()).is_err() || image_v.try_reserve(image_s.len()).is_err() {
        return Err(ENOMEM);
    }
    pool_v.extend_from_slice(pool_s);
    image_v.extend_from_slice(image_s);

    /* ---- 1. mon 会话：banner → hello → auth_none → ident ---- */
    let mon_addr = EntityAddr::ipv4(ENTITY_ADDR_TYPE_MSGR2, ip, port);
    let mut mon_sess = Session::connect(ip, port, POLLS_CONNECT)?;
    msgr2_banner(&mut mon_sess)?;
    msgr2_negotiate(&mut mon_sess, ENTITY_TYPE_CLIENT, &mon_addr)?;

    /* ---- 2. 取 osdmap：得到 pool id / pg_num 与 osd 地址表 ---- */
    let map = mon_get_osdmap(&mut mon_sess, 0)?;
    let pool_id = match map.pool_by_name(&pool_v) {
        Some(p) => p.id,
        None => {
            crate::klog!(
                "[ceph] pool {:?} not in osdmap ({} pools)",
                &pool_v[..],
                map.pools.len()
            );
            return Err(ENOENT);
        }
    };

    /* ---- 3. 定位镜像头对象的主 OSD ---- */
    let mut hdr_oid: Vec<u8> = Vec::new();
    if hdr_oid.try_reserve(11 + image_v.len()).is_err() {
        return Err(ENOMEM);
    }
    hdr_oid.extend_from_slice(b"rbd_header.");
    hdr_oid.extend_from_slice(&image_v);
    let (_pg, osd_id, osd_addr) = pick_primary(&map, pool_id, &hdr_oid)?;
    crate::klog!("[ceph] pool {} header on osd {}", pool_id, osd_id);
    mon_sess.close();

    /* ---- 4. OSD 会话：同一套 banner/帧/握手代码 ---- */
    let mut osd_sess = Session::connect(osd_addr.ip, osd_addr.port, POLLS_CONNECT)?;
    msgr2_banner(&mut osd_sess)?;
    msgr2_negotiate(&mut osd_sess, ENTITY_TYPE_CLIENT, &osd_addr)?;

    /* ---- 5. 读镜像头并注册块设备 ---- */
    let hdr = open_image(&mut osd_sess, pool_id, &image_v)?;
    let dev = Dev {
        hdr,
        pool: pool_v,
        image: image_v,
        pool_id,
        sess: osd_sess,
        slot: -1,
        reads: 0,
        writes: 0,
        errors: 0,
    };
    register_dev(dev)
}

/// 块设备 io 回调。`ctx` = `attach` 返回值 + 1 的句柄。
///
/// 返回 0 成功，负 errno 失败。`sectors` 由块层夹到 ≤ 8（4 KiB）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_rbd_io(
    ctx: *mut c_void,
    lba: u64,
    buf: *mut u8,
    sectors: u32,
    write: bool,
) -> i64 {
    if buf.is_null() || sectors == 0 || sectors > 8 {
        return EINVAL as i64;
    }
    let raw = ctx as usize;
    if raw == 0 {
        return EINVAL as i64;
    }
    let handle = raw - 1;
    let t = match table() {
        Some(t) => t,
        None => return ENODEV as i64,
    };
    let mut guard = match t.devs.try_borrow_mut() {
        Ok(g) => g,
        Err(_) => return EBUSY as i64,
    };
    if handle >= guard.len() {
        return ENODEV as i64;
    }
    let off = lba.wrapping_mul(SECTOR_SIZE as u64);
    let len = sectors as usize * SECTOR_SIZE as usize;
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, len) };
    let dev = &mut guard[handle];
    let rc = if write { dev_write(dev, off, slice) } else { dev_read(dev, off, slice) };
    match rc {
        Ok(()) => 0,
        Err(e) => {
            dev.errors += 1;
            e as i64
        }
    }
}

/// 取设备的容量（扇区数）与扇区大小。供 C++ 侧在注册前填 `blk_register`。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_rbd_info(
    ctx: *mut c_void,
    out_sectors: *mut u64,
    out_sector_size: *mut u32,
) -> i32 {
    let raw = ctx as usize;
    if raw == 0 {
        return EINVAL;
    }
    let t = match table() {
        Some(t) => t,
        None => return ENODEV,
    };
    let guard = match t.devs.try_borrow() {
        Ok(g) => g,
        Err(_) => return EBUSY,
    };
    let handle = raw - 1;
    if handle >= guard.len() {
        return ENODEV;
    }
    if !out_sectors.is_null() {
        unsafe { *out_sectors = guard[handle].hdr.sector_count() };
    }
    if !out_sector_size.is_null() {
        unsafe { *out_sector_size = SECTOR_SIZE };
    }
    0
}

/// 取设备扇区数（`wenkernel_rbd_info` 的简化版，注册钩子的原型用得上）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_rbd_sectors(ctx: *mut c_void) -> u64 {
    let raw = ctx as usize;
    if raw == 0 {
        return 0;
    }
    let t = match table() {
        Some(t) => t,
        None => return 0,
    };
    let guard = match t.devs.try_borrow() {
        Ok(g) => g,
        Err(_) => return 0,
    };
    let handle = raw - 1;
    if handle >= guard.len() {
        return 0;
    }
    guard[handle].hdr.sector_count()
}

/// 注销一台设备（关连接、腾槽位）。返回 0 或负 errno。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_rbd_detach(ctx: *mut c_void) -> i32 {
    let raw = ctx as usize;
    if raw == 0 {
        return EINVAL;
    }
    let t = match table() {
        Some(t) => t,
        None => return ENODEV,
    };
    let mut guard = match t.devs.try_borrow_mut() {
        Ok(g) => g,
        Err(_) => return EBUSY,
    };
    let handle = raw - 1;
    if handle >= guard.len() {
        return ENODEV;
    }
    let mut dev = guard.remove(handle);
    dev.sess.close();
    0
}

/* ══════════════════════════════════════════════════════════════════════
 * 自测
 *
 * 离线断言必须**全过**（返回值 1），任何一条失败返 0；`-1` 只留给
 * 「模块未接线」这种不可能的场景（本模块的导出是自包含的）。
 * 网络段只连 127.0.0.1:3300 打一行日志，连不上不影响返回值。
 * ══════════════════════════════════════════════════════════════════════ */

/// 断言计数器。不用 `assert!`（内核禁 panic），失败只记数 + 打一行日志。
struct Tally {
    checks: u32,
    fails: u32,
}

impl Tally {
    fn ok(&mut self, cond: bool, what: &str) {
        self.checks += 1;
        if !cond {
            self.fails += 1;
            crate::klog!("[ceph] selftest FAIL: {}", what);
        }
    }

    fn eq_u64(&mut self, got: u64, want: u64, what: &str) {
        self.checks += 1;
        if got != want {
            self.fails += 1;
            crate::klog!("[ceph] selftest FAIL: {} got {} want {}", what, got, want);
        }
    }

    fn eq_i32(&mut self, got: i32, want: i32, what: &str) {
        self.checks += 1;
        if got != want {
            self.fails += 1;
            crate::klog!("[ceph] selftest FAIL: {} got {} want {}", what, got, want);
        }
    }

    fn eq_bytes(&mut self, got: &[u8], want: &[u8], what: &str) {
        self.checks += 1;
        if got != want {
            self.fails += 1;
            crate::klog!(
                "[ceph] selftest FAIL: {} got {:02x}{:02x}..({} bytes) want {:02x}{:02x}..({} bytes)",
                what,
                if got.is_empty() { 0u8 } else { got[0] },
                if got.len() > 1 { got[1] } else { 0 },
                got.len(),
                if want.is_empty() { 0u8 } else { want[0] },
                if want.len() > 1 { want[1] } else { 0 },
                want.len()
            );
        }
    }
}

fn err_eq<T>(r: Result<T, i32>, want: i32) -> bool {
    match r {
        Err(e) => e == want,
        Ok(_) => false,
    }
}

/// 按**任务书 v2 布局**拼一段真实的 `rbd_header` 字节串。
fn build_header_v2(
    size: u64,
    prefix: &[u8],
    features: u64,
    order: u32,
    stripe_unit: u64,
    stripe_count: u32,
    snapshots: u32,
) -> Vec<u8> {
    let mut p = [0u8; OBJ_PREFIX_MAX];
    let n = if prefix.len() < OBJ_PREFIX_MAX { prefix.len() } else { OBJ_PREFIX_MAX };
    p[..n].copy_from_slice(&prefix[..n]);
    let mut w = Wr::new();
    w.bytes(RBD_V2_MAGIC);
    w.u64(size);
    w.bytes(&p);
    w.u64(features);
    w.u32(order);
    w.u64(stripe_unit);
    w.u32(stripe_count);
    w.u32(snapshots);
    w.into_vec()
}

/// 按**上游 `rbd_image_header_ondisk` 布局**拼一段（v1 镜像）。
fn build_header_ondisk(size: u64, prefix: &[u8], order: u8, snapshots: u32) -> Vec<u8> {
    let mut p = [0u8; OBJ_PREFIX_MAX];
    let n = if prefix.len() < OBJ_PREFIX_MAX { prefix.len() } else { OBJ_PREFIX_MAX };
    p[..n].copy_from_slice(&prefix[..n]);
    let mut w = Wr::new();
    w.bytes(RBD_ONDISK_TEXT);
    w.bytes(&p);
    w.bytes(b"RBD\0");
    w.bytes(b"001.005\0");
    w.u8(order);
    w.u8(0); /* crypt */
    w.u8(0); /* comp */
    w.u8(0); /* unused */
    w.u64(size);
    w.u64(0); /* snap_seq */
    w.u32(snapshots);
    w.u32(0); /* reserved */
    w.u64(0); /* snap_names_len */
    w.into_vec()
}

fn objname_of(hdr: &RbdHeader, objno: u64) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();
    let rc = object_name(hdr, objno, &mut v);
    if rc.is_err() {
        crate::klog!("[ceph] selftest: object_name({}) failed", objno);
    }
    v
}

/// ① 镜像头解析（两种布局 + 截断/坏字段的拒绝路径）。
fn selftest_header(t: &mut Tally) {
    /* ---- v2：64 MiB，对象 4 MiB（order 22），前缀带尾点 ---- */
    let blob = build_header_v2(
        64 * 1024 * 1024,
        b"rbd_data.4e5f6a7b8c9d.",
        RBD_FEATURE_STRIPINGV2 | RBD_FEATURE_EXCLUSIVE_LOCK | RBD_FEATURE_OBJECT_MAP,
        22,
        4 * 1024 * 1024,
        1,
        3,
    );
    t.eq_u64(blob.len() as u64, RBD_HEADER_V2_LEN as u64, "v2 header length");
    match parse_header(&blob) {
        Ok(hdr) => {
            t.eq_u64(hdr.size, 64 * 1024 * 1024, "v2 size");
            t.eq_u64(hdr.order as u64, 22, "v2 order");
            t.eq_u64(hdr.object_size(), 4 * 1024 * 1024, "v2 object size");
            t.eq_u64(hdr.features, 0xe, "v2 features");
            t.eq_u64(hdr.object_prefix_len as u64, 22, "v2 prefix length");
            t.eq_bytes(hdr.prefix(), b"rbd_data.4e5f6a7b8c9d.", "v2 prefix bytes");
            t.eq_u64(hdr.object_count(), 16, "v2 object count");
            t.eq_u64(hdr.sector_count(), 131_072, "v2 sector count");
            t.eq_u64(hdr.stripe_unit, 4 * 1024 * 1024, "v2 stripe unit");
            t.eq_u64(hdr.stripe_count as u64, 1, "v2 stripe count");
            t.eq_u64(hdr.snapshot_count as u64, 3, "v2 snapshot count");
        }
        Err(e) => {
            t.ok(false, "v2 header parse failed");
            crate::klog!("[ceph] selftest: v2 header err {}", e);
        }
    }

    /* ---- 最小合法 order（20）与非 2 的幂 size（向上取整） ---- */
    let blob20 = build_header_v2(3 * 1024 * 1024 + 512, b"rbd_data.ab", 0, 20, 0, 1, 0);
    match parse_header(&blob20) {
        Ok(hdr) => {
            t.eq_u64(hdr.object_size(), 1024 * 1024, "order20 object size");
            t.eq_u64(hdr.object_count(), 4, "order20 object count");
            t.eq_u64(hdr.sector_count(), 6145, "order20 sector count");
            /* stripe_unit 头里填 0 + stripe_count 1 → 收尾按对象大小补齐。 */
            t.eq_u64(hdr.stripe_unit, 1024 * 1024, "order20 stripe unit defaulted");
        }
        Err(e) => {
            t.ok(false, "order20 header parse failed");
            crate::klog!("[ceph] selftest: order20 err {}", e);
        }
    }

    /* ---- 上游 ondisk 布局（v1） ---- */
    let old = build_header_ondisk(8 * 1024 * 1024, b"rbd_data.1f2e3d4c5b6a.", 21, 0);
    match parse_header(&old) {
        Ok(hdr) => {
            t.eq_u64(hdr.size, 8 * 1024 * 1024, "ondisk size");
            t.eq_u64(hdr.order as u64, 21, "ondisk order");
            t.eq_u64(hdr.features, 0, "ondisk features");
            t.eq_bytes(hdr.prefix(), b"rbd_data.1f2e3d4c5b6a.", "ondisk prefix");
            t.eq_u64(hdr.stripe_unit, 2 * 1024 * 1024, "ondisk stripe unit");
            t.eq_u64(hdr.stripe_count as u64, 1, "ondisk stripe count");
        }
        Err(e) => {
            t.ok(false, "ondisk header parse failed");
            crate::klog!("[ceph] selftest: ondisk err {}", e);
        }
    }

    /* ---- 拒绝路径 ---- */
    t.ok(err_eq(parse_header(&blob[..40]), EIO), "truncated v2 header -> -EIO");
    t.ok(err_eq(parse_header(&blob[..8]), EIO), "8-byte header -> -EIO");
    t.ok(err_eq(parse_header(b"not an rbd header at all......"), EINVAL), "bad magic -> -EINVAL");
    let mut bad_order = blob.clone();
    bad_order[52] = 26; /* order 字段在偏移 52（u32） */
    t.ok(err_eq(parse_header(&bad_order), EINVAL), "order 26 -> -EINVAL");
    let mut bad_order_lo = blob.clone();
    bad_order_lo[52] = 19;
    t.ok(err_eq(parse_header(&bad_order_lo), EINVAL), "order 19 -> -EINVAL");
    let zero_size = build_header_v2(0, b"rbd_data.ab", 0, 20, 0, 1, 0);
    t.ok(err_eq(parse_header(&zero_size), EINVAL), "size 0 -> -EINVAL");
    let no_prefix = build_header_v2(1024 * 1024, b"", 0, 20, 0, 1, 0);
    t.ok(err_eq(parse_header(&no_prefix), EINVAL), "empty prefix -> -EINVAL");
    let layering = build_header_v2(1024 * 1024, b"rbd_data.ab", RBD_FEATURE_LAYERING, 20, 0, 1, 0);
    t.ok(err_eq(parse_header(&layering), EOPNOTSUPP), "layering -> -EOPNOTSUPP");
    let bad_stripe = build_header_v2(
        16 * 1024 * 1024,
        b"rbd_data.ab",
        RBD_FEATURE_STRIPINGV2,
        22,
        1024 * 1024,
        3, /* 1 MiB * 3 != 4 MiB */
        0,
    );
    t.ok(err_eq(parse_header(&bad_stripe), EINVAL), "stripe 1M*3 vs obj 4M -> -EINVAL");
}

/// ② 对象映射：名字格式、边界（4 KiB / 1 MiB / 对象边界 / 镜像尾）、条带。
fn selftest_mapping(t: &mut Tally) {
    let blob = build_header_v2(3 * 1024 * 1024 + 512 * 1024, b"rbd_data.ab", 0, 20, 0, 1, 0);
    let hdr = match parse_header(&blob) {
        Ok(h) => h,
        Err(_) => {
            t.ok(false, "mapping: header parse failed");
            return;
        }
    };
    /* size = 3.5 MiB，对象 1 MiB → 4 个对象，最后一个只有 0.5 MiB。 */
    let cases: [(u64, u64, u64); 7] = [
        (0, 0, 0),
        (4096, 0, 4096),
        (0xfff, 0, 0xfff),
        (0x100000 - 1, 0, 0xfffff),
        (0x100000, 1, 0),
        (0x100000 + 4096, 1, 4096),
        (0x380000 - 1, 3, 0x7ffff),
    ];
    let mut i = 0;
    while i < cases.len() {
        let (off, want_obj, want_off) = cases[i];
        match map_offset(&hdr, off) {
            Ok(loc) => {
                t.eq_u64(loc.objno, want_obj, "map objno");
                t.eq_u64(loc.objoff, want_off, "map objoff");
            }
            Err(_) => t.ok(false, "map_offset returned err"),
        }
        i += 1;
    }
    /* 镜像尾：off 3.5 MiB 已越界。 */
    t.ok(err_eq(map_offset(&hdr, 0x380000), EINVAL), "off == size -> -EINVAL");
    t.ok(err_eq(map_offset(&hdr, u64::MAX), EINVAL), "off == u64::MAX -> -EINVAL");

    /* 每个对象里还剩多少字节（RMW 与分段读靠它算长度）。 */
    match map_offset(&hdr, 0x300000) {
        Ok(loc) => t.eq_u64(obj_avail(&hdr, 0x300000, &loc), 0x80000, "tail obj avail"),
        Err(_) => t.ok(false, "map 0x300000 failed"),
    }
    match map_offset(&hdr, 0x200000 + 0x1000) {
        Ok(loc) => t.eq_u64(obj_avail(&hdr, 0x200000 + 0x1000, &loc), 0xff000, "mid obj avail"),
        Err(_) => t.ok(false, "map 0x201000 failed"),
    }

    /* 对象名：前缀已带尾点 → 不再补点；16 位小写十六进制。 */
    t.eq_bytes(
        &objname_of(&hdr, 0),
        b"rbd_data.ab.0000000000000000",
        "objname 0",
    );
    t.eq_bytes(
        &objname_of(&hdr, 3),
        b"rbd_data.ab.0000000000000003",
        "objname 3",
    );
    let big = build_header_v2(
        4096 * 1024 * 1024,
        b"rbd_data.001122334455.",
        0,
        20,
        0,
        1,
        0,
    );
    match parse_header(&big) {
        Ok(h) => {
            t.eq_bytes(
                &objname_of(&h, 0x1a2b),
                b"rbd_data.001122334455.0000000000001a2b",
                "objname padded hex",
            );
            t.eq_bytes(
                &objname_of(&h, 0xdead_beef),
                b"rbd_data.001122334455.00000000deadbeef",
                "objname 32-bit",
            );
        }
        Err(_) => t.ok(false, "big header parse failed"),
    }

    /* 前缀**不带**尾点 → 补一个点。 */
    match parse_header(&blob) {
        Ok(h) => t.eq_bytes(
            &objname_of(&h, 2),
            b"rbd_data.ab.0000000000000002",
            "objname has dot",
        ),
        Err(_) => t.ok(false, "prefix header parse failed"),
    }

    /* 反向：对象号 → 起始偏移。 */
    match object_start(&hdr, 1) {
        Some(s) => t.eq_u64(s, 0x100000, "object_start(1)"),
        None => t.ok(false, "object_start(1) returned None"),
    }
    t.ok(object_start(&hdr, 4).is_none(), "object_start(4) beyond size -> None");

    /* 条带（stripev2）：4 个 1 MiB 条带组成 4 MiB 对象。 */
    let striped = build_header_v2(
        16 * 1024 * 1024,
        b"rbd_data.cd",
        RBD_FEATURE_STRIPINGV2,
        22,
        1024 * 1024,
        4,
        0,
    );
    let sh = match parse_header(&striped) {
        Ok(h) => h,
        Err(_) => {
            t.ok(false, "striped header parse failed");
            return;
        }
    };
    let scases: [(u64, u64, u64); 6] = [
        (0, 0, 0),
        (0x400, 0, 0x400),
        (0x100000 - 1, 0, 0xfffff),
        (0x100000, 1, 0),
        (0x3fffff, 3, 0xfffff),
        (0x500400, 5, 0x400),
    ];
    let mut j = 0;
    while j < scases.len() {
        let (off, want_obj, want_off) = scases[j];
        match map_offset(&sh, off) {
            Ok(loc) => {
                t.eq_u64(loc.objno, want_obj, "striped objno");
                t.eq_u64(loc.objoff, want_off, "striped objoff");
            }
            Err(_) => t.ok(false, "striped map_offset err"),
        }
        j += 1;
    }
    /* 条带镜像的对象不连续 → 反向定位明确拒绝（RMW 走不到这条路）。 */
    t.ok(object_start(&sh, 4).is_none(), "striped object_start -> None");
}

/// ③ MOSDOp 编码断言 + 应答解析断言（含 `rdlen` 之后的数据段）。
fn selftest_mosdop(t: &mut Tally) {
    let epoch = 7u32;
    let tid = 0x1000u64;
    let pool = 3i64;
    let pool_ns: &[u8] = b"pool";
    let obj: &[u8] = b"rbd_data.ab.0000000000000000"; /* 28 字节 */
    t.eq_u64(obj.len() as u64, 28, "test object name length");
    let ops: [ReqOp<'_>; 1] = [ReqOp {
        opcode: OSD_OP_READ,
        flags: OSD_OP_FLAG_FADVISE_NOCACHE,
        offset: 4096,
        length: 4096,
        payload: &[],
    }];
    let bytes = match encode_request(
        epoch,
        OSD_FLAG_READ | OSD_FLAG_ACK,
        tid,
        pool,
        pool_ns,
        obj,
        &[],
        0,
        CEPH_NOSNAP,
        &ops,
    ) {
        Ok(b) => b,
        Err(e) => {
            t.ok(false, "encode_request failed");
            crate::klog!("[ceph] selftest: encode_request err {}", e);
            return;
        }
    };
    /* 4+4+1+8+8+4 +8 +(4+4) +(4+28) +(4+0) +4 +8 +4 +32 +0 = 129 */
    t.eq_u64(bytes.len() as u64, 129, "mosdop read request length");

    let mut rd = Rd::new(&bytes, "selftest_mosdop");
    let mut ok = true;
    match rd.u32() {
        Ok(v) => t.eq_u64(v as u64, epoch as u64, "req osdmap_epoch"),
        Err(_) => ok = false,
    }
    match rd.u32() {
        Ok(v) => t.eq_u64(v as u64, (OSD_FLAG_READ | OSD_FLAG_ACK) as u64, "req flags"),
        Err(_) => ok = false,
    }
    match rd.u8() {
        Ok(v) => t.eq_u64(v as u64, ENTITY_TYPE_CLIENT as u64, "reqid entity type"),
        Err(_) => ok = false,
    }
    match rd.u64() {
        Ok(v) => t.eq_u64(v, CLIENT_ENTITY_NUM, "reqid entity num"),
        Err(_) => ok = false,
    }
    match rd.u64() {
        Ok(v) => t.eq_u64(v, tid, "reqid tid"),
        Err(_) => ok = false,
    }
    match rd.u32() {
        Ok(v) => t.eq_u64(v as u64, 0, "reqid inc"),
        Err(_) => ok = false,
    }
    match rd.i64() {
        Ok(v) => t.eq_u64(v as u64, pool as u64, "req pool"),
        Err(_) => ok = false,
    }
    match rd.lstr() {
        Ok(v) => t.eq_bytes(v, pool_ns, "req pool_ns"),
        Err(_) => ok = false,
    }
    match rd.lstr() {
        Ok(v) => t.eq_bytes(v, obj, "req object name"),
        Err(_) => ok = false,
    }
    match rd.lstr() {
        Ok(v) => t.eq_u64(v.len() as u64, 0, "req object key empty"),
        Err(_) => ok = false,
    }
    match rd.u32() {
        Ok(v) => t.eq_u64(v as u64, 0, "req object hash"),
        Err(_) => ok = false,
    }
    match rd.u64() {
        Ok(v) => t.eq_u64(v, CEPH_NOSNAP, "req snapid"),
        Err(_) => ok = false,
    }
    match rd.u32() {
        Ok(v) => t.eq_u64(v as u64, 1, "req num_ops"),
        Err(_) => ok = false,
    }
    match rd.u16() {
        Ok(v) => t.eq_u64(v as u64, OSD_OP_READ as u64, "op opcode READ"),
        Err(_) => ok = false,
    }
    if rd.skip(2).is_err() {
        ok = false;
    }
    match rd.u32() {
        Ok(v) => t.eq_u64(v as u64, OSD_OP_FLAG_FADVISE_NOCACHE as u64, "op flags"),
        Err(_) => ok = false,
    }
    match rd.u64() {
        Ok(v) => t.eq_u64(v, 4096, "op offset"),
        Err(_) => ok = false,
    }
    match rd.u64() {
        Ok(v) => t.eq_u64(v, 4096, "op length"),
        Err(_) => ok = false,
    }
    match rd.u32() {
        Ok(v) => t.eq_u64(v as u64, 0, "op payload_len"),
        Err(_) => ok = false,
    }
    if rd.skip(4).is_err() {
        ok = false;
    }
    t.eq_u64(rd.left() as u64, 0, "read request fully consumed");
    t.ok(ok, "read request field decode");

    /* 写请求：opcode 换成 WRITE，载荷 5 字节接在 op 描述之后。 */
    let wops: [ReqOp<'_>; 1] = [ReqOp {
        opcode: OSD_OP_WRITE,
        flags: 0,
        offset: 512,
        length: 5,
        payload: b"hello",
    }];
    let wbytes = match encode_request(
        0,
        OSD_FLAG_WRITE | OSD_FLAG_ACK,
        0x2000,
        3,
        pool_ns,
        obj,
        &[],
        0,
        CEPH_NOSNAP,
        &wops,
    ) {
        Ok(b) => b,
        Err(_) => {
            t.ok(false, "encode_request(write) failed");
            return;
        }
    };
    t.eq_u64(wbytes.len() as u64, 134, "mosdop write request length");
    t.eq_bytes(&wbytes[wbytes.len() - 5..], b"hello", "write payload at tail");
    let mut wrd = Rd::new(&wbytes, "selftest_mosdop_write");
    let _ = wrd.u32();
    let _ = wrd.u32();
    let _ = wrd.skip(1 + 8 + 8 + 4 + 8);
    let _ = wrd.lstr();
    let _ = wrd.lstr();
    let _ = wrd.lstr();
    let _ = wrd.u32();
    let _ = wrd.u64();
    let _ = wrd.u32();
    match wrd.u16() {
        Ok(v) => t.eq_u64(v as u64, OSD_OP_WRITE as u64, "write op opcode"),
        Err(_) => t.ok(false, "write op opcode read failed"),
    }

    /* ---- 应答：2 个 op，第一个 8 字节数据 ---- */
    let mut w = Wr::new();
    w.u64(tid);
    w.u32(epoch);
    w.u32(OSD_FLAG_ACK);
    w.u32(2);
    w.i32(0);
    w.u32(8);
    w.i32(0);
    w.u32(0);
    w.bytes(b"ABCDEFGH");
    let reply = w.into_vec();
    t.eq_u64(reply.len() as u64, 44, "reply length");
    match decode_reply(&reply) {
        Ok(rep) => {
            t.eq_u64(rep.tid, tid, "reply tid");
            t.eq_u64(rep.osdmap_epoch as u64, epoch as u64, "reply epoch");
            t.eq_u64(rep.results.len() as u64, 2, "reply num results");
            match rep.results.first() {
                Some(r) => {
                    t.eq_i32(r.rval, 0, "reply op0 rval");
                    t.eq_bytes(&r.data, b"ABCDEFGH", "reply op0 data segment");
                }
                None => t.ok(false, "reply op0 missing"),
            }
            match rep.results.get(1) {
                Some(r) => {
                    t.eq_i32(r.rval, 0, "reply op1 rval");
                    t.eq_u64(r.data.len() as u64, 0, "reply op1 no data");
                }
                None => t.ok(false, "reply op1 missing"),
            }
        }
        Err(e) => {
            t.ok(false, "decode_reply failed");
            crate::klog!("[ceph] selftest: decode_reply err {}", e);
        }
    }
    /* 错误应答：rval = -2（ENOENT）。 */
    let mut w2 = Wr::new();
    w2.u64(1);
    w2.u32(1);
    w2.u32(0);
    w2.u32(1);
    w2.i32(ENOENT);
    w2.u32(0);
    match decode_reply(&w2.into_vec()) {
        Ok(rep) => match rep.results.first() {
            Some(r) => t.eq_i32(r.rval, ENOENT, "reply error rval -ENOENT"),
            None => t.ok(false, "reply error missing result"),
        },
        Err(_) => t.ok(false, "decode_reply(error) failed"),
    }
    /* 截断的应答必须被拒。 */
    t.ok(err_eq(decode_reply(&reply[..12]), EIO), "short reply -> -EIO");
    t.ok(err_eq(decode_reply(&[]), EIO), "empty reply -> -EIO");
}

/// 读 `at` 处的 `u32` / `u16` / `u64`（小端；自测里断言字段偏移用）。
fn le_u16(b: &[u8], at: usize) -> u64 {
    match (b.get(at), b.get(at + 1)) {
        (Some(&a), Some(&c)) => u16::from_le_bytes([a, c]) as u64,
        _ => 0xdead,
    }
}

fn le_u32(b: &[u8], at: usize) -> u64 {
    match (b.get(at), b.get(at + 1), b.get(at + 2), b.get(at + 3)) {
        (Some(&a), Some(&c), Some(&d), Some(&e)) => u32::from_le_bytes([a, c, d, e]) as u64,
        _ => 0xdead,
    }
}

/// ④a msgr2 banner：26 字节线格式的逐字段断言 + 拒绝路径。
fn selftest_banner(t: &mut Tally) {
    let mut wire: Vec<u8> = Vec::new();
    if banner_encode(MSGR2_SUPPORTED, MSGR2_REQUIRED, &mut wire).is_err() {
        t.ok(false, "banner_encode failed");
        return;
    }
    t.eq_u64(wire.len() as u64, MSGR2_BANNER_WIRE as u64, "banner is 26 bytes");
    t.eq_bytes(&wire[..8], MSGR2_BANNER, "banner magic 'ceph v2\\n'");
    t.eq_u64(le_u16(&wire, 8), MSGR2_BANNER_PAYLOAD as u64, "banner payload_len at 8");
    t.eq_u64(le_u32(&wire, 10), MSGR2_SUPPORTED, "banner supported low word at 10");
    t.eq_u64(le_u32(&wire, 18), MSGR2_REQUIRED, "banner required low word at 18");
    match banner_decode(&wire) {
        Ok(b) => {
            t.eq_u64(b.supported, MSGR2_SUPPORTED, "decoded banner supported");
            t.eq_u64(b.required, MSGR2_REQUIRED, "decoded banner required");
            t.ok(banner_check(&b).is_ok(), "banner_check plain v2 -> ok");
        }
        Err(_) => t.ok(false, "banner_decode round-trip failed"),
    }
    /* 对端支持 REVISION_1（=msgr2.1）我们也接受，只是仍按 2.0 发帧。 */
    let mut w2: Vec<u8> = Vec::new();
    if banner_encode(MSGR2_FEATURE_REVISION_1, 0, &mut w2).is_ok() {
        match banner_decode(&w2) {
            Ok(b) => {
                t.eq_u64(b.supported & MSGR2_FEATURE_REVISION_1, MSGR2_FEATURE_REVISION_1, "banner revision_1 bit");
                t.ok(banner_check(&b).is_ok(), "peer with revision_1 still ok");
            }
            Err(_) => t.ok(false, "banner_decode(revision_1) failed"),
        }
    } else {
        t.ok(false, "banner_encode(revision_1) failed");
    }
    /* 对端**要求**我们没有的特性 → 必须拒绝，而不是硬上。 */
    let mut w3: Vec<u8> = Vec::new();
    if banner_encode(0, MSGR2_FEATURE_REVISION_1, &mut w3).is_ok() {
        match banner_decode(&w3) {
            Ok(b) => t.ok(
                err_eq(banner_check(&b), EOPNOTSUPP),
                "banner required-unknown -> -EOPNOTSUPP",
            ),
            Err(_) => t.ok(false, "banner_decode(required) failed"),
        }
    } else {
        t.ok(false, "banner_encode(required) failed");
    }
    /* 前 8 字节不是 `ceph v2\n` → 对面不是 msgr2。 */
    let mut not_v2 = wire.clone();
    if let Some(b) = not_v2.get_mut(5) {
        *b = b'1';
    }
    t.ok(err_eq(banner_decode(&not_v2), EOPNOTSUPP), "non-v2 banner -> -EOPNOTSUPP");
    /* payload_len 小于 16 → -EIO；截断 → -EIO。 */
    let mut short_pl = wire.clone();
    if short_pl.len() > 9 {
        short_pl[8] = 8;
        short_pl[9] = 0;
    }
    t.ok(err_eq(banner_decode(&short_pl), EIO), "banner payload_len 8 -> -EIO");
    t.ok(err_eq(banner_decode(&wire[..20]), EIO), "truncated banner -> -EIO");
    t.ok(err_eq(banner_decode(&[]), EIO), "empty banner -> -EIO");
}

/// ④b msgr2 帧：32 B preamble + 载荷 + 17 B epilogue 的逐字节布局、
/// 两套 crc（preamble / 段）、以及所有拒绝路径。
fn selftest_frame(t: &mut Tally) {
    let segs: [&[u8]; 2] = [b"hello", b"xyz"];
    let mut wire: Vec<u8> = Vec::new();
    if frame_encode(TAG_MSG, &segs, &mut wire).is_err() {
        t.ok(false, "frame_encode failed");
        return;
    }
    let payload = 5 + 3;
    let ep_at = FRAME_PREAMBLE_LEN + payload;
    t.eq_u64(
        wire.len() as u64,
        (FRAME_PREAMBLE_LEN + payload + FRAME_EPILOGUE_LEN) as u64,
        "frame len = 32 + payload + 17",
    );
    /* ---- preamble ---- */
    t.eq_u64(wire[0] as u64, TAG_MSG as u64, "preamble tag at 0");
    t.eq_u64(wire[1] as u64, 2, "preamble nseg at 1");
    t.eq_u64(le_u32(&wire, 2), 5, "seg0 len at 2");
    t.eq_u64(le_u16(&wire, 6), SEG_ALIGN_NONE as u64, "seg0 align at 6");
    t.eq_u64(le_u32(&wire, 8), 3, "seg1 len at 8");
    t.eq_u64(le_u16(&wire, 12), 0, "seg1 align at 12");
    t.eq_u64(le_u32(&wire, 14), 0, "unused seg2 len at 14");
    t.eq_u64(le_u32(&wire, 20), 0, "unused seg3 len at 20");
    t.eq_u64(wire[26] as u64, 0, "flags at 26 (no compression)");
    t.eq_u64(wire[27] as u64, 0, "rsvd at 27");
    t.eq_u64(le_u32(&wire, FRAME_PREAMBLE_CRC_AT), crc_preamble(&wire[..28]) as u64, "preamble crc at 28");
    /* ---- 载荷与 epilogue ---- */
    t.eq_bytes(&wire[32..37], b"hello", "seg0 payload at 32");
    t.eq_bytes(&wire[37..40], b"xyz", "seg1 payload at 37");
    t.eq_u64(
        wire[ep_at] as u64,
        FRAME_LATE_FLAGS_COMPLETE as u64,
        "late_flags right after payload",
    );
    t.eq_u64(le_u32(&wire, ep_at + 1), crc_segment(b"hello") as u64, "seg0 crc");
    t.eq_u64(le_u32(&wire, ep_at + 5), crc_segment(b"xyz") as u64, "seg1 crc");
    t.eq_u64(le_u32(&wire, ep_at + 9), 0, "unused seg2 crc is zero");
    t.eq_u64(le_u32(&wire, ep_at + 13), 0, "unused seg3 crc is zero");
    /* 两套 crc 不是同一个函数（换算写错就会被这两条抓到）。 */
    t.ok(
        crc_preamble(b"hello") != crc_segment(b"hello"),
        "preamble and segment crc differ",
    );

    match frame_decode(&wire) {
        Ok(f) => {
            t.eq_u64(f.tag as u64, TAG_MSG as u64, "decoded tag");
            t.eq_u64(f.segs.len() as u64, 2, "decoded nseg");
            t.eq_bytes(f.front(), b"hello", "decoded front segment");
            match f.segs.get(1) {
                Some(s) => t.eq_bytes(s, b"xyz", "decoded second segment"),
                None => t.ok(false, "decoded second segment missing"),
            }
        }
        Err(e) => {
            t.ok(false, "frame_decode round-trip failed");
            crate::klog!("[ceph] selftest: frame_decode err {}", e);
        }
    }

    /* 空帧：nseg=1、长度 0，2.0 仍有 17 B epilogue。 */
    let empty_segs: [&[u8]; 1] = [b""];
    let mut one: Vec<u8> = Vec::new();
    if frame_encode(TAG_ACK, &empty_segs, &mut one).is_ok() {
        t.eq_u64(
            one.len() as u64,
            (FRAME_PREAMBLE_LEN + FRAME_EPILOGUE_LEN) as u64,
            "empty frame is 49 bytes",
        );
        t.eq_u64(one[1] as u64, 1, "empty frame nseg 1");
        match frame_decode(&one) {
            Ok(f) => {
                t.eq_u64(f.tag as u64, TAG_ACK as u64, "empty frame tag");
                t.ok(f.is_empty(), "empty frame body");
            }
            Err(_) => t.ok(false, "empty frame decode failed"),
        }
    } else {
        t.ok(false, "empty frame encode failed");
    }

    /* 超过 4 段 → 编码拒绝。 */
    let five: [&[u8]; 5] = [b"a", b"b", b"c", b"d", b"e"];
    let mut out5: Vec<u8> = Vec::new();
    t.ok(
        err_eq(frame_encode(TAG_MSG, &five, &mut out5), EMSGSIZE),
        "5 segments -> -EMSGSIZE",
    );

    /* ---- 拒绝路径 ---- */
    let mut bad_payload = wire.clone();
    if let Some(b) = bad_payload.get_mut(33) {
        *b ^= 0xff;
    }
    t.ok(err_eq(frame_decode(&bad_payload), EIO), "corrupted payload -> -EIO");
    let mut bad_pre = wire.clone();
    if let Some(b) = bad_pre.get_mut(2) {
        *b ^= 0x01;
    }
    t.ok(err_eq(frame_decode(&bad_pre), EIO), "corrupted preamble -> -EIO");
    let mut bad_late = wire.clone();
    if let Some(b) = bad_late.get_mut(ep_at) {
        *b = 1;
    }
    t.ok(err_eq(frame_decode(&bad_late), EIO), "late_flags != 0 -> -EIO");
    /* 未使用段的 crc 必须为 0（非 0 说明线的语义被误解）。 */
    let mut bad_unused = wire.clone();
    if let Some(b) = bad_unused.get_mut(ep_at + 9) {
        *b = 0x5a;
    }
    t.ok(err_eq(frame_decode(&bad_unused), EIO), "nonzero unused crc -> -EIO");
    t.ok(err_eq(frame_decode(&wire[..31]), EIO), "short preamble -> -EIO");
    t.ok(err_eq(frame_decode(&wire[..ep_at]), EIO), "missing epilogue -> -EIO");
    /* 多一帧拼在后面 → 不是「恰好一帧」。 */
    let mut two_frames = wire.clone();
    two_frames.extend_from_slice(&wire);
    t.ok(err_eq(frame_decode(&two_frames), EIO), "two concatenated frames -> -EIO");

    /* 声明超长载荷 → -EMSGSIZE（在分配之前就拒）。 */
    let huge_lens: [u32; 4] = [FRAME_BODY_MAX as u32 + 1, 0, 0, 0];
    let huge = preamble_encode(TAG_MSG, 1, &huge_lens);
    t.ok(err_eq(frame_decode(&huge), EMSGSIZE), "oversized frame -> -EMSGSIZE");
    /* nseg = 0 / > 4 都不合法。 */
    let zero_seg = preamble_encode(TAG_MSG, 0, &[0u32; 4]);
    t.ok(err_eq(frame_decode(&zero_seg), EMSGSIZE), "nseg 0 -> -EMSGSIZE");
    let mut many = preamble_encode(TAG_MSG, 1, &[0u32; 4]);
    if let Some(b) = many.get_mut(1) {
        *b = (FRAME_MAX_SEGS + 1) as u8;
    }
    /* 改了 nseg 就得重算 preamble crc，否则先被 crc 拦下（两种拒绝都可接受）。 */
    let crc = crc_preamble(&many[..28]);
    many[28..32].copy_from_slice(&crc.to_le_bytes());
    t.ok(
        err_eq(frame_decode(&many), EMSGSIZE),
        "nseg > 4 -> -EMSGSIZE",
    );
}

/// ④c entity_addr_t / hello / auth_* / ident 的编解码。
fn selftest_handshake(t: &mut Tally) {
    let addr = EntityAddr::from_octets(ENTITY_ADDR_TYPE_MSGR2, [192, 168, 0, 5], 3300);
    let mut w = Wr::new();
    addr.encode(&mut w);
    let raw = w.into_vec();
    t.eq_u64(raw.len() as u64, ENTITY_ADDR_LEN as u64, "entity_addr is 16 bytes");
    t.eq_u64(raw[0] as u64, ENTITY_ADDR_TYPE_MSGR2 as u64, "addr type at 0");
    t.eq_u64(le_u32(&raw, 1), 0, "addr nonce at 1");
    t.eq_u64(raw[5] as u64, CEPH_AF_INET as u64, "addr family at 5");
    /* port 是**大端**（唯一的 BE 字段），3300 = 0x0CE4。 */
    t.eq_u64(raw[6] as u64, 0x0c, "addr port hi at 6");
    t.eq_u64(raw[7] as u64, 0xe4, "addr port lo at 7");
    t.eq_u64(raw[8] as u64, 192, "addr ip[0] at 8");
    t.eq_u64(raw[11] as u64, 5, "addr ip[3] at 11");
    t.eq_u64(le_u32(&raw, 12), 0, "addr pad at 12");
    let mut rd = Rd::new(&raw, "addr_selftest");
    match EntityAddr::decode(&mut rd) {
        Ok(a) => {
            t.eq_u64(a.ip as u64, addr.ip as u64, "addr round-trip ip");
            t.eq_u64(a.port as u64, 3300, "addr round-trip port");
            t.eq_u64(a.typ as u64, ENTITY_ADDR_TYPE_MSGR2 as u64, "addr round-trip type");
            t.eq_bytes(&a.octets(), &[192, 168, 0, 5], "addr octets");
        }
        Err(_) => t.ok(false, "EntityAddr::decode round-trip failed"),
    }
    /* IPv6（family=10）→ -EOPNOTSUPP，不猜长度。 */
    let mut v6 = raw.clone();
    if let Some(b) = v6.get_mut(5) {
        *b = 10;
    }
    let mut rd6 = Rd::new(&v6, "addr_v6");
    t.ok(
        err_eq(EntityAddr::decode(&mut rd6), EOPNOTSUPP),
        "AF_INET6 addr -> -EOPNOTSUPP",
    );

    /* hello：entity_type + peer addr。 */
    let mut hw = Wr::new();
    hello_encode(ENTITY_TYPE_OSD, &addr, &mut hw);
    let hbytes = hw.into_vec();
    t.eq_u64(hbytes.len() as u64, (1 + ENTITY_ADDR_LEN) as u64, "hello is 17 bytes");
    t.eq_u64(hbytes[0] as u64, ENTITY_TYPE_OSD as u64, "hello entity_type");
    match hello_decode(&hbytes) {
        Ok((typ, a)) => {
            t.eq_u64(typ as u64, ENTITY_TYPE_OSD as u64, "hello decode type");
            t.eq_u64(a.port as u64, 3300, "hello decode port");
        }
        Err(_) => t.ok(false, "hello_decode failed"),
    }
    t.ok(err_eq(hello_decode(&hbytes[..8]), EIO), "short hello -> -EIO");

    /* auth_request：method + modes 表。 */
    let mut aw = Wr::new();
    auth_request_encode(AUTH_NONE, &[CEPH_CON_MODE_CRC], &mut aw);
    let abytes = aw.into_vec();
    t.eq_u64(abytes.len() as u64, 12, "auth_request is 12 bytes");
    t.eq_u64(le_u32(&abytes, 0), AUTH_NONE as u64, "auth_request method at 0");
    t.eq_u64(le_u32(&abytes, 4), 1, "auth_request num_modes at 4");
    t.eq_u64(le_u32(&abytes, 8), CEPH_CON_MODE_CRC as u64, "auth_request mode crc");

    /* auth_done：global_id + con_mode。 */
    let mut dw = Wr::new();
    dw.u64(0x1234);
    dw.u32(CEPH_CON_MODE_CRC);
    match auth_done_decode(&dw.into_vec()) {
        Ok(d) => {
            t.eq_u64(d.global_id, 0x1234, "auth_done global_id");
            t.eq_u64(d.mode as u64, CEPH_CON_MODE_CRC as u64, "auth_done con_mode");
        }
        Err(_) => t.ok(false, "auth_done_decode failed"),
    }
    t.ok(err_eq(auth_done_decode(&[0u8; 6]), EIO), "short auth_done -> -EIO");

    /* auth_bad_method：mon 只给 cephx 时我们据此返 -EACCES。 */
    let mut bw = Wr::new();
    bw.u32(AUTH_NONE);
    bw.i32(EACCES);
    bw.u32(1);
    bw.u32(AUTH_CEPHX);
    bw.u32(1);
    bw.u32(CEPH_CON_MODE_CRC);
    match auth_bad_method_decode(&bw.into_vec()) {
        Ok(b) => {
            t.eq_u64(b.method as u64, AUTH_NONE as u64, "bad_method method");
            t.eq_i32(b.result, EACCES, "bad_method result");
            t.eq_u64(b.methods.len() as u64, 1, "bad_method n_methods");
            t.eq_u64(
                b.methods.first().copied().unwrap_or(0) as u64,
                AUTH_CEPHX as u64,
                "bad_method lists cephx only",
            );
        }
        Err(_) => t.ok(false, "auth_bad_method_decode failed"),
    }
    t.ok(
        err_eq(auth_more_check(b"ticket"), EOPNOTSUPP),
        "auth_more (cephx challenge) -> -EOPNOTSUPP",
    );

    /* server_ident：n addrs + target + 6 个 u64，尾部服务端字段不解析。 */
    let mut sw = Wr::new();
    sw.u32(1);
    addr.encode(&mut sw);
    addr.encode(&mut sw);
    sw.u64(7); /* gid */
    sw.u64(9); /* global_seq */
    sw.u64(0x2a); /* features */
    sw.u64(0); /* required */
    sw.u64(0); /* flags */
    sw.u64(0); /* cookie */
    sw.u32(0xdead_beef); /* 尾部服务端字段：不解析也不能报错 */
    match server_ident_decode(&sw.into_vec()) {
        Ok(s) => {
            t.eq_u64(s.gid, 7, "server_ident gid");
            t.eq_u64(s.global_seq, 9, "server_ident global_seq");
            t.eq_u64(s.features, 0x2a, "server_ident features");
        }
        Err(_) => t.ok(false, "server_ident_decode failed"),
    }

    /* client_ident 的长度：n(4) + n*16 + target(16) + 6*8。 */
    let mut cw = Wr::new();
    client_ident_encode(&[addr], &addr, 1, 2, 3, 0, 0, 0, &mut cw);
    t.eq_u64(
        cw.into_vec().len() as u64,
        (4 + ENTITY_ADDR_LEN + ENTITY_ADDR_LEN + 48) as u64,
        "client_ident length",
    );
}

/// 构造一份最小合法 osdmap（布局见模块文档 §F）：2 个 OSD、1 个池 `rbd`。
///
/// `up` 是 up 位图的内容，`w0`/`w1` 是两个 OSD 的权重。
fn build_osdmap(up: &[u32], w0: u32, w1: u32) -> Vec<u8> {
    let mut w = Wr::new();
    w.u8(OSDMAP_STRUCT_V);
    w.u8(0); /* struct_compat */
    w.u32(7); /* epoch */
    let mut fsid = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        fsid[i] = 0xaa;
        i += 1;
    }
    w.bytes(&fsid);
    w.u32(2); /* num_osds */
    EntityAddr::from_octets(ENTITY_ADDR_TYPE_MSGR2, [10, 0, 0, 1], 6800).encode(&mut w);
    EntityAddr::from_octets(ENTITY_ADDR_TYPE_MSGR2, [10, 0, 0, 2], 6801).encode(&mut w);
    w.u32(w0);
    w.u32(w1);
    w.u32(up.len() as u32);
    i = 0;
    while i < up.len() {
        w.u32(up[i]);
        i += 1;
    }
    w.u32(1); /* pool_count */
    w.i64(3); /* pool id */
    w.u32(8); /* pg_num */
    w.u32(8); /* pgp_num */
    w.u8(2); /* size（副本数） */
    w.lstr(b"rbd");
    w.u32(0); /* crush_len：不解析，跳过 */
    w.into_vec()
}

/// ④d osdmap 解码 / pgid / straw2 选主 / mon 信封。
fn selftest_osdmap(t: &mut Tally) {
    let bytes = build_osdmap(&[0, 1], CEPH_OSD_WEIGHT_ONE, CEPH_OSD_WEIGHT_HALF);

    let map = match osdmap_decode(&bytes) {
        Ok(m) => m,
        Err(e) => {
            t.ok(false, "osdmap_decode(minimal) failed");
            crate::klog!("[ceph] selftest: osdmap_decode err {}", e);
            return;
        }
    };
    t.eq_u64(map.epoch as u64, 7, "osdmap epoch");
    t.eq_u64(map.fsid[0] as u64, 0xaa, "osdmap fsid");
    t.eq_u64(map.addrs.len() as u64, 2, "osdmap num addrs");
    t.eq_u64(map.weights.len() as u64, 2, "osdmap num weights");
    t.eq_u64(map.up.len() as u64, 2, "osdmap num up");
    t.eq_u64(map.pools.len() as u64, 1, "osdmap pool count");
    match map.addr_of(1) {
        Some(a) => {
            t.eq_u64(a.ip as u64, 0x0a00_0002, "osd1 ip");
            t.eq_u64(a.port as u64, 6801, "osd1 port");
        }
        None => t.ok(false, "osdmap addr_of(1) missing"),
    }
    t.ok(map.addr_of(2).is_none(), "osdmap addr_of(2) out of range -> None");
    match map.pool_by_name(b"rbd") {
        Some(p) => {
            t.eq_u64(p.id as u64, 3, "pool_by_name id");
            t.eq_u64(p.pg_num as u64, 8, "pool pg_num");
            t.eq_u64(p.size as u64, 2, "pool size");
        }
        None => t.ok(false, "pool_by_name(rbd) missing"),
    }
    t.ok(map.pool_by_name(b"nope").is_none(), "pool_by_name(unknown) -> None");
    t.ok(map.pool_by_name(b"rb").is_none(), "pool_by_name(prefix) -> None");
    t.ok(map.pool_by_id(3).is_some(), "pool_by_id(3) found");
    t.ok(map.pool_by_id(4).is_none(), "pool_by_id(4) -> None");
    /* 候选集 = up ∩ weight > 0；这份图里两个都 up，权重都 > 0。 */
    t.eq_u64(map.candidates().len() as u64, 2, "candidates count");
    /* 权重 0 的 OSD 不进候选集。 */
    let zero_w = build_osdmap(&[0, 1], CEPH_OSD_WEIGHT_ONE, 0);
    match osdmap_decode(&zero_w) {
        Ok(m0) => t.eq_u64(m0.candidates().len() as u64, 1, "weight 0 osd excluded"),
        Err(_) => t.ok(false, "osdmap_decode(weight0) failed"),
    }
    /* up 位图只留 osd1 → 候选集只剩它。 */
    let one_up = build_osdmap(&[1], CEPH_OSD_WEIGHT_ONE, CEPH_OSD_WEIGHT_HALF);
    match osdmap_decode(&one_up) {
        Ok(m1) => {
            t.eq_u64(m1.up.len() as u64, 1, "num_up 1");
            t.eq_u64(m1.candidates().len() as u64, 1, "one up osd -> one candidate");
            t.eq_u64(m1.candidates().first().map(|c| c.0 as u64).unwrap_or(9), 1, "single candidate is osd1");
        }
        Err(_) => t.ok(false, "osdmap_decode(num_up=1) failed"),
    }

    /* ---- 拒绝路径 ---- */
    let mut bad_v = bytes.clone();
    if let Some(b) = bad_v.get_mut(0) {
        *b = 2;
    }
    t.ok(err_eq(osdmap_decode(&bad_v), EOPNOTSUPP), "osdmap struct_v 2 -> -EOPNOTSUPP");
    let mut trailing = bytes.clone();
    trailing.push(0x7f);
    t.ok(err_eq(osdmap_decode(&trailing), EIO), "osdmap trailing byte -> -EIO");
    t.ok(err_eq(osdmap_decode(&bytes[..40]), EIO), "truncated osdmap -> -EIO");
    t.ok(err_eq(osdmap_decode(&[]), EIO), "empty osdmap -> -EIO");
    /* up 里的 osd 号越界 → -EIO（不静默丢）。 */
    let mut bad_up = bytes.clone();
    if let Some(b) = bad_up.get_mut(26 + 32 + 8 + 4) {
        *b = 9; /* 第一个 up 项改成 9 > num_osds */
    }
    t.ok(err_eq(osdmap_decode(&bad_up), EIO), "osdmap up id >= num_osds -> -EIO");

    /* ---- pgid ---- */
    t.eq_u64(str_hash_rjenkins(b"") as u64, 0, "rjenkins(\"\") == 0");
    t.ok(str_hash_rjenkins(b"a") != 0, "rjenkins(\"a\") != 0");
    match pg_index_for(b"rbd_data.ab.0000000000000000", 8) {
        Ok(pg) => {
            t.ok(pg < 8, "pg_index in [0,pg_num)");
            t.eq_u64(
                pg as u64,
                (str_hash_rjenkins(b"rbd_data.ab.0000000000000000") & 7) as u64,
                "pg_index == rjenkins & (pg_num-1)",
            );
        }
        Err(_) => t.ok(false, "pg_index_for(pg_num 8) failed"),
    }
    t.ok(err_eq(pg_index_for(b"x", 0), EINVAL), "pg_num 0 -> -EINVAL");
    t.ok(err_eq(pg_index_for(b"x", 12), EINVAL), "pg_num 12 (not pow2) -> -EINVAL");

    /* ---- 选主 ---- */
    match pick_primary(&map, 3, b"rbd_header.foo") {
        Ok((pg, osd, addr)) => {
            t.ok((pg as u32) < 8, "pick_primary pg in range");
            t.ok(osd == 0 || osd == 1, "pick_primary osd in candidate set");
            t.ok(addr.port == 6800 || addr.port == 6801, "pick_primary addr from osdmap");
            /* 同 pg 同主：同一个对象名必须稳定选同一个 OSD。 */
            match pick_primary(&map, 3, b"rbd_header.foo") {
                Ok((_, osd2, _)) => t.eq_u64(osd2 as u64, osd as u64, "pick_primary deterministic"),
                Err(_) => t.ok(false, "pick_primary second call failed"),
            }
        }
        Err(_) => t.ok(false, "pick_primary(rbd_header.foo) failed"),
    }
    t.ok(err_eq(pick_primary(&map, 99, b"x"), ENOENT), "pick_primary unknown pool -> -ENOENT");

    /* ---- mon 信封 ---- */
    match mon_osdmap_cmd(0) {
        Ok(c) => t.eq_bytes(&c, b"{\"prefix\":\"osdmap\",\"epoch\":0}", "mon cmd epoch 0"),
        Err(_) => t.ok(false, "mon_osdmap_cmd(0) failed"),
    }
    match mon_osdmap_cmd(12345) {
        Ok(c) => t.eq_bytes(&c, b"{\"prefix\":\"osdmap\",\"epoch\":12345}", "mon cmd epoch 12345"),
        Err(_) => t.ok(false, "mon_osdmap_cmd(12345) failed"),
    }
    let cmd = match mon_osdmap_cmd(7) {
        Ok(c) => c,
        Err(_) => {
            t.ok(false, "mon_osdmap_cmd(7) failed");
            return;
        }
    };
    let mut rq = Wr::new();
    mon_osdmap_request(0x55, 0x66, 7, &cmd, &mut rq);
    let rq_bytes = rq.into_vec();
    t.eq_u64(le_u16(&rq_bytes, 0), MSG_MON_COMMAND as u64, "mon request msg_type");
    t.eq_u64(rq_bytes.len() as u64, (2 + 8 + 4 + 8 + 2 + 8 + 4 + 4 + cmd.len()) as u64, "mon request length");
    /* 应答：type | tid | result | len | map */
    let mut rp = Wr::new();
    rp.u16(MSG_MON_COMMAND_ACK);
    rp.u32(0x66);
    rp.i32(0);
    rp.u32(bytes.len() as u32);
    rp.bytes(&bytes);
    let rp_bytes = rp.into_vec();
    match mon_osdmap_reply(&rp_bytes) {
        Ok(m) => {
            t.eq_u64(m.len() as u64, bytes.len() as u64, "mon reply map length");
            t.ok(m == &bytes[..], "mon reply map bytes identical");
        }
        Err(_) => t.ok(false, "mon_osdmap_reply failed"),
    }
    /* mon 报错（比如 -EACCES / -EPERM）要原样透传。 */
    let mut rerr = Wr::new();
    rerr.u16(MSG_MON_COMMAND_ACK);
    rerr.u32(1);
    rerr.i32(EACCES);
    rerr.u32(0);
    t.ok(err_eq(mon_osdmap_reply(&rerr.into_vec()), EACCES), "mon reply result -EACCES");
    /* 不是 mon_command_ack → -EIO。 */
    let mut rtyp = Wr::new();
    rtyp.u16(MSG_OSD_MAP);
    rtyp.u32(1);
    rtyp.i32(0);
    rtyp.u32(0);
    t.ok(err_eq(mon_osdmap_reply(&rtyp.into_vec()), EIO), "mon reply wrong type -> -EIO");
    t.ok(err_eq(mon_osdmap_reply(&[0u8; 4]), EIO), "short mon reply -> -EIO");
}

/// ⑤ crc32c 与 `crypto.rs` 的一致性：拿一份**逐位**实现（不查表）交叉验证，
/// 并钉住 CRC-32C 的标准校验值。
fn selftest_crc(t: &mut Tally) {
    /* CRC-32C（Castagnoli，反射多项式 0x82F63B78，初值/终值取反）。 */
    fn bitwise(data: &[u8]) -> u32 {
        let mut crc: u32 = 0xffff_ffff;
        let mut i = 0;
        while i < data.len() {
            crc ^= data[i] as u32;
            let mut b = 0;
            while b < 8 {
                if (crc & 1) != 0 {
                    crc = (crc >> 1) ^ 0x82f6_3b78;
                } else {
                    crc >>= 1;
                }
                b += 1;
            }
            i += 1;
        }
        !crc
    }

    /* 同一份逐位实现，但按 msgr2 的「preamble」参数：init 0、不做终值取反。 */
    fn bitwise_init0(data: &[u8]) -> u32 {
        let mut crc: u32 = 0;
        let mut i = 0;
        while i < data.len() {
            crc ^= data[i] as u32;
            let mut b = 0;
            while b < 8 {
                if (crc & 1) != 0 {
                    crc = (crc >> 1) ^ 0x82f6_3b78;
                } else {
                    crc >>= 1;
                }
                b += 1;
            }
            i += 1;
        }
        crc
    }

    let check = b"123456789";
    t.eq_u64(crypto::crc32c(check, 0) as u64, 0xe306_9283, "crc32c(\"123456789\")");
    t.eq_u64(bitwise(check) as u64, 0xe306_9283, "bitwise crc32c vector");
    t.eq_u64(crypto::crc32c(&[], 0) as u64, 0, "crc32c(empty)");

    let mut buf = [0u8; 1024];
    let mut i = 0;
    while i < buf.len() {
        buf[i] = (i as u8).wrapping_mul(37).wrapping_add(11);
        i += 1;
    }
    t.eq_u64(
        crypto::crc32c(&buf, 0) as u64,
        bitwise(&buf) as u64,
        "crc32c table vs bitwise (1 KiB)",
    );
    /* 分段续算 == 整段一次算（自测文档里点名的性质）。 */
    let a = &buf[..300];
    let b = &buf[300..700];
    let c = &buf[700..];
    let chained = crypto::crc32c(c, crypto::crc32c(b, crypto::crc32c(a, 0)));
    t.eq_u64(chained as u64, crypto::crc32c(&buf, 0) as u64, "crc32c chaining");
    /* 两套 msgr2 crc 的换算必须与「init/xorout 的原文」一致：
     * preamble = init 0 / xorout 0，段 = init -1 / xorout 0。 */
    t.eq_u64(crc_preamble(check) as u64, bitwise_init0(check) as u64, "crc_preamble == init0/no-xorout");
    t.eq_u64(
        crc_segment(check) as u64,
        !bitwise(check) as u64,
        "crc_segment == init-1/no-xorout",
    );
    /* 空输入的两个钉值（init 0 → 0；init -1 → 0xffff_ffff）。 */
    t.eq_u64(crc_preamble(&[]) as u64, 0, "crc_preamble(empty) == 0");
    t.eq_u64(crc_segment(&[]) as u64, 0xffff_ffff, "crc_segment(empty) == 0xffff_ffff");
    t.eq_u64(crc_preamble(&buf) as u64, bitwise_init0(&buf) as u64, "crc_preamble vs bitwise (1 KiB)");
    t.eq_u64(crc_segment(&buf) as u64, !bitwise(&buf) as u64, "crc_segment vs bitwise (1 KiB)");
    t.ok(crc_preamble(&buf) != crc_segment(&buf), "preamble crc != segment crc");
    /* 段 crc 与 crypto.rs 的总自测保持独立（它在 lib 里另跑一遍）。 */
    t.ok(crypto::selftest() == 1, "crypto::selftest() == 1");
}

/// ⑥ 认证 / mon 解析 / CRT 钩子缺省行为。
fn selftest_wiring(t: &mut Tally) {
    t.ok(check_auth(AUTH_NONE).is_ok(), "auth_none accepted");
    t.ok(err_eq(check_auth(AUTH_CEPHX), EACCES), "auth_cephx -> -EACCES");
    t.ok(err_eq(check_auth(0x40), EACCES), "unknown auth mode -> -EACCES");

    match parse_mon(b"127.0.0.1:3300") {
        Ok((ip, port)) => {
            t.eq_u64(ip as u64, 0x7f00_0001, "mon ip host order");
            t.eq_u64(port as u64, 3300, "mon port");
        }
        Err(_) => t.ok(false, "parse_mon 127.0.0.1:3300 failed"),
    }
    match parse_mon(b"10.0.0.5") {
        Ok((ip, port)) => {
            t.eq_u64(ip as u64, 0x0a00_0005, "mon ip no port");
            t.eq_u64(port as u64, MON_PORT_DEFAULT as u64, "mon default port");
        }
        Err(_) => t.ok(false, "parse_mon 10.0.0.5 failed"),
    }
    t.ok(parse_mon(b"ceph-mon1").is_err(), "mon hostname -> -EINVAL");
    t.ok(parse_mon(b"256.0.0.1").is_err(), "mon octet > 255 -> -EINVAL");
    t.ok(parse_mon(b"1.2.3.4:0").is_err(), "mon port 0 -> -EINVAL");
    t.ok(parse_mon(b"1.2.3.4:99999").is_err(), "mon port > 65535 -> -EINVAL");
    t.ok(parse_mon(b"1.2.3.4.5").is_err(), "mon 5 octets -> -EINVAL");

    /* 空设备表：非法句柄一律 -ENODEV，不 panic。 */
    t.ok(table().is_some(), "device table allocatable");
    let mut buf = [0u8; 512];
    t.eq_i32(
        wenkernel_rbd_io(ptr::null_mut(), 0, buf.as_mut_ptr(), 1, false) as i32,
        EINVAL,
        "io null ctx -> -EINVAL",
    );
    t.eq_i32(
        wenkernel_rbd_io((9usize) as *mut c_void, 0, buf.as_mut_ptr(), 1, false) as i32,
        ENODEV,
        "io unknown handle -> -ENODEV",
    );
    t.eq_i32(
        wenkernel_rbd_io((1usize) as *mut c_void, 0, ptr::null_mut(), 1, false) as i32,
        EINVAL,
        "io null buf -> -EINVAL",
    );
    t.eq_i32(
        wenkernel_rbd_io((1usize) as *mut c_void, 0, buf.as_mut_ptr(), 9, false) as i32,
        EINVAL,
        "io sectors > 8 -> -EINVAL",
    );
    t.eq_u64(wenkernel_rbd_sectors((1usize) as *mut c_void), 0, "sectors unknown handle -> 0");
    t.eq_i32(
        wenkernel_rbd_detach((1usize) as *mut c_void),
        ENODEV,
        "detach unknown handle -> -ENODEV",
    );

    /* straw2 骨架：单 OSD 集群直接选它（replica count = 1）。 */
    match crush_pick_straw2(b"rbd_data.ab.0000000000000000", 0, &[(7, 0x10000)]) {
        Some(id) => t.eq_i32(id, 7, "crush_pick_straw2 single osd"),
        None => t.ok(false, "crush_pick_straw2 single osd returned None"),
    }
    t.ok(crush_pick_straw2(b"x", 0, &[]).is_none(), "crush_pick_straw2 empty -> None");
    match crush_pick_straw2(b"obj", 0, &[(1, 1), (2, 1), (3, 1)]) {
        Some(id) => t.ok(id == 1 || id == 2 || id == 3, "crush_pick_straw2 in candidate set"),
        None => t.ok(false, "crush_pick_straw2 three osds returned None"),
    }
    /* 确定性：同样的输入必须给同样的 OSD。 */
    let p1 = crush_pick_straw2(b"obj", 0, &[(1, 1), (2, 1), (3, 1)]);
    let p2 = crush_pick_straw2(b"obj", 0, &[(1, 1), (2, 1), (3, 1)]);
    t.ok(p1 == p2, "crush_pick_straw2 deterministic");
}

/// 模块自测入口。
///
/// 返回 1 = 离线断言全过；0 = 有条失败；-1 保留（模块未接线，理论上不会出现）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_rbd_selftest() -> i32 {
    let mut t = Tally { checks: 0, fails: 0 };
    selftest_header(&mut t);
    selftest_mapping(&mut t);
    selftest_mosdop(&mut t);
    selftest_banner(&mut t);
    selftest_frame(&mut t);
    selftest_handshake(&mut t);
    selftest_osdmap(&mut t);
    selftest_crc(&mut t);
    selftest_wiring(&mut t);

    /* 网络段：只探活，失败不影响返回值（内核里通常没有 mon）。 */
    match Session::connect(0x7f00_0001, MON_PORT_DEFAULT, POLLS_PROBE) {
        Ok(mut s) => {
            crate::klog!("[ceph] monitor at 127.0.0.1:{} answered", MON_PORT_DEFAULT);
            s.close();
        }
        Err(_) => {
            crate::klog!("[ceph] no monitor at 127.0.0.1:{}", MON_PORT_DEFAULT);
        }
    }

    if t.fails == 0 {
        crate::klog!("[ceph] selftest PASS ({} checks)", t.checks);
        1
    } else {
        crate::klog!("[ceph] selftest FAIL ({}/{} checks failed)", t.fails, t.checks);
        0
    }
}


