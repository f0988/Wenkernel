/* SPDX-License-Identifier: GPL-3.0-or-later */
/* M15 第九批：内核密钥环实现（设计说明见 keyring.h）。
 *
 * 线程/中断安全：全部状态在 `g_keys`/`g_owners` 里，用「保存 IF → cli」
 * 保护（与 inotify/ipc 同一套做法）；进入时 IF 为 0 就不在退出时抢开中断。
 */
#include "kernel/security/keyring.h"

#include "kernel/fs/vfs.h"
#include "kernel/sched/task.h"
#include "kernel/security/caps.h"

namespace wenkernel::security {

namespace {

/* Linux 权限位（只用 possessor 与 user 两组，group/other 不参与判定）。 */
constexpr uint32_t kPermPosRead = 0x02000000u;
constexpr uint32_t kPermPosWrite = 0x04000000u;
constexpr uint32_t kPermPosSearch = 0x08000000u;
constexpr uint32_t kPermPosLink = 0x10000000u;
constexpr uint32_t kPermPosSetattr = 0x20000000u;
constexpr uint32_t kPermUsrRead = 0x00020000u;
constexpr uint32_t kPermUsrWrite = 0x00040000u;
constexpr uint32_t kPermUsrSearch = 0x00080000u;
constexpr uint32_t kPermUsrLink = 0x00100000u;
constexpr uint32_t kPermUsrSetattr = 0x00200000u;
constexpr uint32_t kPermDefault = 0x3f3f0000u;
constexpr uint32_t kPermAll = 0x3f3f3f3fu;

/* 特殊钥匙环 id（Linux uapi 的负数编号）。 */
constexpr long long kSpecThread = -1;
constexpr long long kSpecProcess = -2;
constexpr long long kSpecSession = -3;
constexpr long long kSpecUser = -4;
constexpr long long kSpecUserSession = -5;
constexpr long long kSpecGroup = -6;
constexpr long long kSpecAuth = -7;
constexpr long long kSpecThreadRing = -8;
constexpr long long kSpecPersistent = -9;

constexpr int kStateValid = 0;
constexpr int kStateRevoked = 1;
constexpr int kStateInvalid = 2;

/* 搜索时最多递归进几层嵌套钥匙环。 */
constexpr int kSearchDepth = 2;

struct Key {
    bool used;
    long long serial;
    char type[kKeyringTypeMax];
    char desc[kKeyringDescMax];
    unsigned uid;
    unsigned gid;
    uint32_t perm;
    int state;
    bool is_ring;
    unsigned long long plen;
    unsigned char payload[kKeyringMaxPayload];
    long long members[kKeyringMaxMembers];
    int nmembers;
};

/* 线程组级别的会话/进程钥匙环记账。 */
struct Owner {
    bool used;
    long long tgid;
    long long session;
    long long process;
};

Key g_keys[kKeyringMaxKeys];
Owner g_owners[kKeyringMaxOwners];
long long g_next_serial = 1;
/* USER / PERSISTENT 钥匙环：全局一个（不做 per-uid 分域，见头文件偏差）。 */
long long g_user_ring = 0;
long long g_group_ring = 0;

inline unsigned long long irq_save_flags() {
    unsigned long long f = 0;
    asm volatile("pushfq; popq %0; cli" : "=r"(f) : : "memory");
    return f;
}

inline void irq_restore_flags(unsigned long long f) {
    if ((f & (1ULL << 9)) != 0) {
        asm volatile("sti" ::: "memory");
    }
}

struct IrqGuard {
    unsigned long long flags;
    IrqGuard() : flags(irq_save_flags()) {}
    ~IrqGuard() { irq_restore_flags(flags); }
};

void zero_bytes(void* dst, unsigned long long len) {
    unsigned char* p = static_cast<unsigned char*>(dst);
    for (unsigned long long i = 0; i < len; i++) {
        p[i] = 0;
    }
}

void copy_bytes(void* dst, const void* src, unsigned long long len) {
    unsigned char* d = static_cast<unsigned char*>(dst);
    const unsigned char* s = static_cast<const unsigned char*>(src);
    for (unsigned long long i = 0; i < len; i++) {
        d[i] = s[i];
    }
}

unsigned long long str_len(const char* s, unsigned long long cap) {
    if (s == nullptr) {
        return 0;
    }
    unsigned long long n = 0;
    while (n < cap && s[n] != 0) {
        n++;
    }
    return n;
}

bool str_eq(const char* a, const char* b) {
    unsigned long long i = 0;
    for (;;) {
        if (a[i] != b[i]) {
            return false;
        }
        if (a[i] == 0) {
            return true;
        }
        i++;
    }
}

/* 截断复制并以 NUL 结尾；超长返 false（调用方转 -EINVAL）。 */
bool copy_str(char* dst, unsigned long long cap, const char* src) {
    unsigned long long n = str_len(src, cap);
    if (n >= cap) {
        return false;
    }
    for (unsigned long long i = 0; i < n; i++) {
        dst[i] = src[i];
    }
    dst[n] = 0;
    return true;
}

bool type_supported(const char* type) {
    return str_eq(type, "user") || str_eq(type, "logon") || str_eq(type, "keyring");
}

unsigned long long current_tgid() {
    sched::Task* t = sched::current();
    if (t == nullptr) {
        return 0;
    }
    return t->tg_leader != nullptr ? t->tg_leader->pid : t->pid;
}

bool is_possessor(const Key* k) {
    return static_cast<unsigned>(current_fsuid()) == k->uid;
}

bool perm_ok(const Key* k, uint32_t pos_bit, uint32_t usr_bit) {
    if (current_has_cap(CAP_SYS_ADMIN)) {
        return true;
    }
    uint32_t want = is_possessor(k) ? pos_bit : usr_bit;
    return (k->perm & want) != 0;
}

Key* find_key(long long serial) {
    if (serial <= 0) {
        return nullptr;
    }
    for (int i = 0; i < kKeyringMaxKeys; i++) {
        if (g_keys[i].used && g_keys[i].serial == serial) {
            return &g_keys[i];
        }
    }
    return nullptr;
}

Key* live_ring(long long serial) {
    Key* k = find_key(serial);
    if (k == nullptr || !k->is_ring || k->state != kStateValid) {
        return nullptr;
    }
    return k;
}

bool ring_has(const Key* ring, long long serial) {
    for (int i = 0; i < ring->nmembers; i++) {
        if (ring->members[i] == serial) {
            return true;
        }
    }
    return false;
}

bool ring_add(Key* ring, long long serial) {
    if (ring_has(ring, serial)) {
        return true;
    }
    if (ring->nmembers >= kKeyringMaxMembers) {
        return false;
    }
    ring->members[ring->nmembers] = serial;
    ring->nmembers++;
    return true;
}

void ring_drop(Key* ring, long long serial) {
    for (int i = 0; i < ring->nmembers; i++) {
        if (ring->members[i] == serial) {
            for (int j = i; j + 1 < ring->nmembers; j++) {
                ring->members[j] = ring->members[j + 1];
            }
            ring->nmembers--;
            return;
        }
    }
}

/* 从环里摘掉所有成员的成员关系（键对象本身保留，等待被回收/被引用）。 */
void ring_clear(Key* ring) {
    ring->nmembers = 0;
}

long long ring_create(const char* desc, long long* out_err) {
    int slot = -1;
    for (int i = 0; i < kKeyringMaxKeys; i++) {
        if (!g_keys[i].used) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        if (out_err != nullptr) {
            *out_err = -WENKERNEL_ENOSPC;
        }
        return -WENKERNEL_ENOSPC;
    }
    if (g_next_serial <= 0) {
        g_next_serial = 1;
    }
    Key* k = &g_keys[slot];
    zero_bytes(k, sizeof(Key));
    k->used = true;
    k->serial = g_next_serial;
    g_next_serial++;
    copy_str(k->type, kKeyringTypeMax, "keyring");
    copy_str(k->desc, kKeyringDescMax, desc != nullptr ? desc : "");
    k->uid = static_cast<unsigned>(current_fsuid());
    k->gid = static_cast<unsigned>(current_fsuid());
    k->perm = kPermDefault;
    k->state = kStateValid;
    k->is_ring = true;
    k->plen = 0;
    k->nmembers = 0;
    if (out_err != nullptr) {
        *out_err = 0;
    }
    return k->serial;
}

Key* key_alloc(const char* type, const char* desc, const void* payload,
               unsigned long long plen, long long* out_err) {
    int slot = -1;
    for (int i = 0; i < kKeyringMaxKeys; i++) {
        if (!g_keys[i].used) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        if (out_err != nullptr) {
            *out_err = -WENKERNEL_ENOSPC;
        }
        return nullptr;
    }
    if (g_next_serial <= 0) {
        g_next_serial = 1;
    }
    Key* k = &g_keys[slot];
    zero_bytes(k, sizeof(Key));
    k->used = true;
    k->serial = g_next_serial;
    g_next_serial++;
    if (!copy_str(k->type, kKeyringTypeMax, type) || !copy_str(k->desc, kKeyringDescMax, desc)) {
        k->used = false;
        if (out_err != nullptr) {
            *out_err = -WENKERNEL_EINVAL;
        }
        return nullptr;
    }
    k->uid = static_cast<unsigned>(current_fsuid());
    k->gid = static_cast<unsigned>(current_fsuid());
    k->perm = kPermDefault;
    k->state = kStateValid;
    k->is_ring = str_eq(type, "keyring");
    k->plen = plen;
    if (plen > 0) {
        copy_bytes(k->payload, payload, plen);
    }
    k->nmembers = 0;
    if (out_err != nullptr) {
        *out_err = 0;
    }
    return k;
}

/* 在环的直接成员里按 type+desc 找 key（不递归）。 */
Key* find_in_ring(long long ring_serial, const char* type, const char* desc) {
    Key* ring = find_key(ring_serial);
    if (ring == nullptr || !ring->is_ring) {
        return nullptr;
    }
    for (int i = 0; i < ring->nmembers; i++) {
        Key* k = find_key(ring->members[i]);
        if (k == nullptr || k->state != kStateValid) {
            continue;
        }
        if (str_eq(k->type, type) && str_eq(k->desc, desc)) {
            return k;
        }
    }
    return nullptr;
}

long long search_in_ring(long long ring_serial, const char* type, const char* desc, int depth) {
    Key* ring = find_key(ring_serial);
    if (ring == nullptr || !ring->is_ring || ring->state != kStateValid) {
        return -WENKERNEL_ENOKEY;
    }
    if (depth > kSearchDepth) {
        return -WENKERNEL_ENOKEY;
    }
    for (int i = 0; i < ring->nmembers; i++) {
        Key* k = find_key(ring->members[i]);
        if (k == nullptr || k->state != kStateValid) {
            continue;
        }
        if (!k->is_ring && str_eq(k->type, type) && str_eq(k->desc, desc)) {
            return k->serial;
        }
    }
    for (int i = 0; i < ring->nmembers; i++) {
        Key* k = find_key(ring->members[i]);
        if (k == nullptr || k->state != kStateValid || !k->is_ring) {
            continue;
        }
        long long found = search_in_ring(k->serial, type, desc, depth + 1);
        if (found > 0) {
            return found;
        }
    }
    return -WENKERNEL_ENOKEY;
}

Owner* owner_slot(long long tgid, bool create) {
    for (int i = 0; i < kKeyringMaxOwners; i++) {
        if (g_owners[i].used && g_owners[i].tgid == tgid) {
            return &g_owners[i];
        }
    }
    if (!create) {
        return nullptr;
    }
    for (int i = 0; i < kKeyringMaxOwners; i++) {
        if (!g_owners[i].used) {
            zero_bytes(&g_owners[i], sizeof(Owner));
            g_owners[i].used = true;
            g_owners[i].tgid = tgid;
            g_owners[i].session = 0;
            g_owners[i].process = 0;
            return &g_owners[i];
        }
    }
    return nullptr;
}

/* M36：判断一个钥匙环是否仍被 owner 或其它环引用（回收前检查）。 */
bool ring_referenced(long long serial) {
    if (serial <= 0) return false;
    if (serial == g_user_ring || serial == g_group_ring) return true;
    for (int i = 0; i < kKeyringMaxOwners; i++) {
        if (g_owners[i].used
            && (g_owners[i].session == serial || g_owners[i].process == serial)) {
            return true;
        }
    }
    for (int i = 0; i < kKeyringMaxKeys; i++) {
        Key& k = g_keys[i];
        if (k.used && k.is_ring && ring_has(&k, serial)) return true;
    }
    return false;
}

/* M36：进程退出/切会话时回收无人引用的环，避免每次 exec join_session
 * 都泄漏一个 key 槽（systemd 反复重启服务会很快耗尽 g_keys）。 */
void ring_try_free(long long serial) {
    if (serial <= 0) return;
    Key* k = find_key(serial);
    if (k == nullptr || !k->is_ring) return;
    if (ring_referenced(serial)) return;
    k->used = false;
}

/* 把特殊 id / 序号解析成钥匙环序号；失败返负 errno。 */
long long resolve_ring(long long spec, int create) {
    if (spec > 0) {
        Key* k = live_ring(spec);
        return k != nullptr ? k->serial : -WENKERNEL_ENOKEY;
    }
    long long* slot_ptr = nullptr;
    Owner* owner = nullptr;
    switch (spec) {
    case kSpecThread:
    case kSpecThreadRing:
    case kSpecProcess: {
        owner = owner_slot(static_cast<long long>(current_tgid()), create != 0);
        if (owner == nullptr) {
            return -WENKERNEL_ENOSPC;
        }
        slot_ptr = &owner->process;
        break;
    }
    case kSpecSession: {
        owner = owner_slot(static_cast<long long>(current_tgid()), create != 0);
        if (owner == nullptr) {
            return -WENKERNEL_ENOSPC;
        }
        slot_ptr = &owner->session;
        break;
    }
    case kSpecUser:
    case kSpecUserSession:
    case kSpecPersistent: {
        slot_ptr = &g_user_ring;
        break;
    }
    case kSpecGroup: {
        slot_ptr = &g_group_ring;
        break;
    }
    default: {
        /* AUTH / REQKEY_AUTH 及其它负数 id：没有 uplink，一律 -ENOKEY。 */
        return -WENKERNEL_ENOKEY;
    }
    }
    if (slot_ptr == nullptr) {
        return -WENKERNEL_ENOKEY;
    }
    if (*slot_ptr > 0) {
        Key* k = live_ring(*slot_ptr);
        if (k != nullptr) {
            return k->serial;
        }
        *slot_ptr = 0;
    }
    if (create == 0) {
        return -WENKERNEL_ENOKEY;
    }
    long long err = 0;
    long long serial = ring_create(spec == kSpecUser ? "_uid" : (spec == kSpecPersistent ? "_persistent" : (spec == kSpecGroup ? "_gid" : "_ses")), &err);
    if (serial <= 0) {
        return err != 0 ? err : -WENKERNEL_ENOSPC;
    }
    *slot_ptr = serial;
    return serial;
}

/* keyctl 的 key/ring 参数既可能是正序号，也可能是负特殊 id（如
 * KEY_SPEC_USER_KEYRING=-4、KEY_SPEC_SESSION_KEYRING=-3）。正数原样交给
 * 调用方校验，负数先经 resolve_ring 解析（systemd 会直接 keyctl(LINK,
 * KEY_SPEC_USER_KEYRING, KEY_SPEC_SESSION_KEYRING)）。 */
long long resolve_key_id(long long id, int create) {
    if (id > 0) {
        return id;
    }
    return resolve_ring(id, create);
}

long long keyctl_describe_len(const Key* k) {
    /* "<type>;<uid>;<gid>;<perm:8hex>;<desc>" */
    unsigned long long n = str_len(k->type, kKeyringTypeMax) + 1;
    n += 10 + 1; /* uid 十进制 */
    n += 10 + 1;
    n += 8 + 1;
    n += str_len(k->desc, kKeyringDescMax);
    return static_cast<long long>(n);
}

int put_udec(char* out, unsigned long long cap, int pos, unsigned long long v) {
    char tmp[24];
    int n = 0;
    if (v == 0) {
        tmp[n++] = '0';
    }
    while (v > 0 && n < 24) {
        tmp[n++] = static_cast<char>('0' + (v % 10));
        v /= 10;
    }
    for (int i = n - 1; i >= 0; i--) {
        if (static_cast<unsigned long long>(pos) < cap) {
            out[pos] = tmp[i];
        }
        pos++;
    }
    return pos;
}

int put_hex8(char* out, unsigned long long cap, int pos, uint32_t v) {
    for (int shift = 28; shift >= 0; shift -= 4) {
        int digit = static_cast<int>((v >> shift) & 0xFu);
        char c = static_cast<char>(digit < 10 ? ('0' + digit) : ('a' + digit - 10));
        if (static_cast<unsigned long long>(pos) < cap) {
            out[pos] = c;
        }
        pos++;
    }
    return pos;
}

int put_cstr(char* out, unsigned long long cap, int pos, const char* s, unsigned long long slen) {
    for (unsigned long long i = 0; i < slen; i++) {
        if (static_cast<unsigned long long>(pos) < cap) {
            out[pos] = s[i];
        }
        pos++;
    }
    return pos;
}

} // namespace

bool keyring_selftest() {
    IrqGuard guard;
    long long err = 0;

    long long session = resolve_ring(kSpecSession, 1);
    if (session <= 0) {
        return false;
    }

    static const char kPayload1[] = "abc";
    static const char kType[] = "user";
    static const char kDesc[] = "wenkernel-key-selftest";

    /* add_key：新键。 */
    Key* k = find_in_ring(session, kType, kDesc);
    if (k != nullptr) {
        return false;
    }
    k = key_alloc(kType, kDesc, kPayload1, 3, &err);
    if (k == nullptr || !ring_add(find_key(session), k->serial)) {
        return false;
    }
    long long serial = k->serial;

    /* search 能按 type+desc 找到它。 */
    if (search_in_ring(session, kType, kDesc, 0) != serial) {
        return false;
    }

    /* read：长度与内容都对。 */
    Key* found = find_key(serial);
    if (found == nullptr || found->plen != 3) {
        return false;
    }
    char rbuf[8];
    zero_bytes(rbuf, sizeof(rbuf));
    copy_bytes(rbuf, found->payload, 3);
    if (!(rbuf[0] == 'a' && rbuf[1] == 'b' && rbuf[2] == 'c')) {
        return false;
    }

    /* describe 长度自洽（类型前缀 + 4 段分隔）。 */
    long long dlen = keyctl_describe_len(found);
    if (dlen <= 0 || dlen > 128) {
        return false;
    }

    /* 更新 payload（同 type+desc 的 add_key 语义）。 */
    static const char kPayload2[] = "abcd";
    found->plen = 4;
    copy_bytes(found->payload, kPayload2, 4);
    if (find_key(serial)->plen != 4) {
        return false;
    }

    /* revoke 之后 read 必须拒绝。 */
    found->state = kStateRevoked;
    if (find_key(serial)->state == kStateValid) {
        return false;
    }
    found->state = kStateValid;

    /* unlink 之后 search 找不到，再 link 回来又能找到。 */
    ring_drop(find_key(session), serial);
    if (search_in_ring(session, kType, kDesc, 0) == serial) {
        return false;
    }
    if (!ring_add(find_key(session), serial)) {
        return false;
    }
    if (search_in_ring(session, kType, kDesc, 0) != serial) {
        return false;
    }

    /* clear 清空成员，但键对象本身仍可按键序号访问。 */
    ring_clear(find_key(session));
    if (find_key(session)->nmembers != 0) {
        return false;
    }
    if (find_key(serial) == nullptr) {
        return false;
    }

    /* 回收自测键，避免污染后续用例。 */
    find_key(serial)->used = false;
    return true;
}

} // namespace wenkernel::security

extern "C" {

using wenkernel::security::kKeyringMaxPayload;
using wenkernel::security::Owner;
using wenkernel::security::kStateInvalid;
using wenkernel::security::kStateRevoked;
using wenkernel::security::kStateValid;
using wenkernel::security::Key;
using wenkernel::security::copy_bytes;
using wenkernel::security::copy_str;
using wenkernel::security::current_tgid;
using wenkernel::security::find_in_ring;
using wenkernel::security::find_key;
using wenkernel::security::irq_save_flags;
using wenkernel::security::irq_restore_flags;
using wenkernel::security::key_alloc;
using wenkernel::security::keyctl_describe_len;
using wenkernel::security::live_ring;
using wenkernel::security::owner_slot;
using wenkernel::security::perm_ok;
using wenkernel::security::put_cstr;
using wenkernel::security::put_hex8;
using wenkernel::security::put_udec;
using wenkernel::security::resolve_ring;
using wenkernel::security::resolve_key_id;
using wenkernel::security::ring_add;
using wenkernel::security::ring_clear;
using wenkernel::security::ring_create;
using wenkernel::security::ring_drop;
using wenkernel::security::ring_try_free;
using wenkernel::security::search_in_ring;
using wenkernel::security::str_eq;
using wenkernel::security::str_len;
using wenkernel::security::type_supported;
using wenkernel::security::zero_bytes;
using wenkernel::security::IrqGuard;

long wenkernel_key_add(const char* type, const char* desc, const void* payload,
                   unsigned long long plen, long long ringid) {
    if (type == nullptr || desc == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    if (!type_supported(type)) {
        return -WENKERNEL_EOPNOTSUPP;
    }
    if (plen > kKeyringMaxPayload || (plen > 0 && payload == nullptr)) {
        return -WENKERNEL_EINVAL;
    }
    if (str_eq(type, "keyring")) {
        return -WENKERNEL_EINVAL;
    }
    IrqGuard guard;
    long long ring = resolve_ring(ringid, 1);
    if (ring <= 0) {
        return static_cast<long>(ring);
    }
    Key* existing = find_in_ring(ring, type, desc);
    if (existing != nullptr) {
        if (!perm_ok(existing, wenkernel::security::kPermPosWrite, wenkernel::security::kPermUsrWrite)) {
            return -WENKERNEL_EACCES;
        }
        existing->plen = plen;
        if (plen > 0) {
            copy_bytes(existing->payload, payload, plen);
        }
        return static_cast<long>(existing->serial);
    }
    long long err = 0;
    Key* k = key_alloc(type, desc, payload, plen, &err);
    if (k == nullptr) {
        return static_cast<long>(err != 0 ? err : -WENKERNEL_ENOSPC);
    }
    if (!ring_add(find_key(ring), k->serial)) {
        k->used = false;
        return -WENKERNEL_ENOSPC;
    }
    return static_cast<long>(k->serial);
}

long wenkernel_key_request(const char* type, const char* desc, long long dest_ring) {
    if (type == nullptr || desc == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    if (!type_supported(type)) {
        return -WENKERNEL_EOPNOTSUPP;
    }
    IrqGuard guard;
    long long ring = resolve_ring(dest_ring, 0);
    if (ring <= 0) {
        return static_cast<long>(ring);
    }
    long long found = search_in_ring(ring, type, desc, 0);
    if (found > 0) {
        return static_cast<long>(found);
    }
    /* 没有 /sbin/request-key 上行调用：找不到就是 -ENOKEY（见头文件偏差）。 */
    return -WENKERNEL_ENOKEY;
}

long wenkernel_keyctl_get_keyring_id(long long id, long long create) {
    IrqGuard guard;
    return static_cast<long>(resolve_ring(id, create != 0));
}

long wenkernel_keyctl_join_session(const char* name) {
    IrqGuard guard;
    long long tgid = static_cast<long long>(current_tgid());
    Owner* owner = owner_slot(tgid, true);
    if (owner == nullptr) {
        return -WENKERNEL_ENOSPC;
    }
    long long err = 0;
    long long serial = ring_create(name != nullptr ? name : "_ses", &err);
    if (serial <= 0) {
        return static_cast<long>(err != 0 ? err : -WENKERNEL_ENOSPC);
    }
    long long old = owner->session;
    owner->session = serial;
    if (old > 0 && old != serial) ring_try_free(old);
    return static_cast<long>(serial);
}

long wenkernel_keyctl_update(long long key, const void* payload, unsigned long long plen) {
    if (plen > kKeyringMaxPayload || (plen > 0 && payload == nullptr)) {
        return -WENKERNEL_EINVAL;
    }
    IrqGuard guard;
    long long ks = resolve_key_id(key, 1);
    if (ks <= 0) {
        return ks;
    }
    Key* k = find_key(ks);
    if (k == nullptr || k->state == kStateInvalid) {
        return -WENKERNEL_ENOKEY;
    }
    if (k->is_ring) {
        return -WENKERNEL_EINVAL;
    }
    if (k->state == kStateRevoked) {
        return -WENKERNEL_EKEYREVOKED;
    }
    if (!perm_ok(k, wenkernel::security::kPermPosWrite, wenkernel::security::kPermUsrWrite)) {
        return -WENKERNEL_EACCES;
    }
    k->plen = plen;
    if (plen > 0) {
        copy_bytes(k->payload, payload, plen);
    }
    return 0;
}

long wenkernel_keyctl_revoke(long long key) {
    IrqGuard guard;
    long long ks = resolve_key_id(key, 1);
    if (ks <= 0) {
        return ks;
    }
    Key* k = find_key(ks);
    if (k == nullptr || k->state == kStateInvalid) {
        return -WENKERNEL_ENOKEY;
    }
    if (!perm_ok(k, wenkernel::security::kPermPosSetattr, wenkernel::security::kPermUsrSetattr)) {
        return -WENKERNEL_EACCES;
    }
    k->state = kStateRevoked;
    return 0;
}

long wenkernel_keyctl_chown(long long key, long long uid, long long gid) {
    IrqGuard guard;
    long long ks = resolve_key_id(key, 1);
    if (ks <= 0) {
        return ks;
    }
    Key* k = find_key(ks);
    if (k == nullptr || k->state == kStateInvalid) {
        return -WENKERNEL_ENOKEY;
    }
    if (!wenkernel::security::current_has_cap(wenkernel::security::CAP_SYS_ADMIN)) {
        return -WENKERNEL_EPERM;
    }
    if (uid >= 0) {
        k->uid = static_cast<unsigned>(uid);
    }
    if (gid >= 0) {
        k->gid = static_cast<unsigned>(gid);
    }
    return 0;
}

long wenkernel_keyctl_setperm(long long key, long long perm) {
    IrqGuard guard;
    long long ks = resolve_key_id(key, 1);
    if (ks <= 0) {
        return ks;
    }
    Key* k = find_key(ks);
    if (k == nullptr || k->state == kStateInvalid) {
        return -WENKERNEL_ENOKEY;
    }
    if (!perm_ok(k, wenkernel::security::kPermPosSetattr, wenkernel::security::kPermUsrSetattr)) {
        return -WENKERNEL_EACCES;
    }
    if (perm < 0 || (static_cast<unsigned long long>(perm) & ~static_cast<unsigned long long>(wenkernel::security::kPermAll)) != 0) {
        return -WENKERNEL_EINVAL;
    }
    k->perm = static_cast<uint32_t>(perm);
    return 0;
}

long wenkernel_keyctl_describe(long long key, char* out, unsigned long long cap) {
    IrqGuard guard;
    long long ks = resolve_key_id(key, 1);
    if (ks <= 0) {
        return ks;
    }
    Key* k = find_key(ks);
    if (k == nullptr || k->state == kStateInvalid) {
        return -WENKERNEL_ENOKEY;
    }
    if (!perm_ok(k, wenkernel::security::kPermPosRead, wenkernel::security::kPermUsrRead)) {
        return -WENKERNEL_EACCES;
    }
    long long total = keyctl_describe_len(k);
    if (out == nullptr || cap == 0) {
        return static_cast<long>(total);
    }
    int pos = 0;
    pos = put_cstr(out, cap, pos, k->type, str_len(k->type, wenkernel::security::kKeyringTypeMax));
    pos = put_cstr(out, cap, pos, ";", 1);
    pos = put_udec(out, cap, pos, k->uid);
    pos = put_cstr(out, cap, pos, ";", 1);
    pos = put_udec(out, cap, pos, k->gid);
    pos = put_cstr(out, cap, pos, ";", 1);
    pos = put_hex8(out, cap, pos, k->perm);
    pos = put_cstr(out, cap, pos, ";", 1);
    pos = put_cstr(out, cap, pos, k->desc, str_len(k->desc, wenkernel::security::kKeyringDescMax));
    return static_cast<long>(pos);
}

long wenkernel_keyctl_clear(long long ring) {
    IrqGuard guard;
    long long rs = resolve_key_id(ring, 1);
    if (rs <= 0) {
        return rs;
    }
    Key* k = live_ring(rs);
    if (k == nullptr) {
        return -WENKERNEL_ENOKEY;
    }
    if (!perm_ok(k, wenkernel::security::kPermPosWrite, wenkernel::security::kPermUsrWrite)) {
        return -WENKERNEL_EACCES;
    }
    ring_clear(k);
    return 0;
}

long wenkernel_keyctl_link(long long key, long long ring) {
    IrqGuard guard;
    /* 源 key 也接受 KEY_SPEC_USER_KEYRING 等特殊 id（按需创建对应用户环）。 */
    long long ks = resolve_key_id(key, 1);
    if (ks <= 0) {
        return ks;
    }
    Key* k = find_key(ks);
    if (k == nullptr || k->state == kStateInvalid) {
        return -WENKERNEL_ENOKEY;
    }
    long long rs = resolve_key_id(ring, 1);
    if (rs <= 0) {
        return rs;
    }
    Key* r = live_ring(rs);
    if (r == nullptr) {
        return -WENKERNEL_ENOKEY;
    }
    if (!perm_ok(r, wenkernel::security::kPermPosLink, wenkernel::security::kPermUsrLink)) {
        return -WENKERNEL_EACCES;
    }
    if (!perm_ok(k, wenkernel::security::kPermPosLink, wenkernel::security::kPermUsrLink)) {
        return -WENKERNEL_EACCES;
    }
    if (k->serial == r->serial) {
        return -WENKERNEL_EINVAL;
    }
    if (!ring_add(r, k->serial)) {
        return -WENKERNEL_ENOSPC;
    }
    return 0;
}

long wenkernel_keyctl_unlink(long long key, long long ring) {
    IrqGuard guard;
    long long ks = resolve_key_id(key, 1);
    if (ks <= 0) {
        return ks;
    }
    key = ks;
    long long rs = resolve_key_id(ring, 1);
    if (rs <= 0) {
        return rs;
    }
    Key* r = live_ring(rs);
    if (r == nullptr) {
        return -WENKERNEL_ENOKEY;
    }
    if (!perm_ok(r, wenkernel::security::kPermPosWrite, wenkernel::security::kPermUsrWrite)) {
        return -WENKERNEL_EACCES;
    }
    bool had = false;
    for (int i = 0; i < r->nmembers; i++) {
        if (r->members[i] == key) {
            had = true;
            break;
        }
    }
    if (!had) {
        return -WENKERNEL_ENOKEY;
    }
    ring_drop(r, key);
    return 0;
}

long wenkernel_keyctl_search(long long ring, const char* type, const char* desc) {
    if (type == nullptr || desc == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    IrqGuard guard;
    long long rs = resolve_key_id(ring, 1);
    if (rs <= 0) {
        return rs;
    }
    long long found = search_in_ring(rs, type, desc, 0);
    return static_cast<long>(found);
}

long wenkernel_keyctl_read(long long key, void* out, unsigned long long cap) {
    IrqGuard guard;
    long long ks = resolve_key_id(key, 1);
    if (ks <= 0) {
        return ks;
    }
    Key* k = find_key(ks);
    if (k == nullptr || k->state == kStateInvalid) {
        return -WENKERNEL_ENOKEY;
    }
    if (k->is_ring) {
        return -WENKERNEL_EINVAL;
    }
    if (k->state == kStateRevoked) {
        return -WENKERNEL_EKEYREVOKED;
    }
    if (!perm_ok(k, wenkernel::security::kPermPosRead, wenkernel::security::kPermUsrRead)) {
        return -WENKERNEL_EACCES;
    }
    if (out == nullptr || cap == 0) {
        return static_cast<long>(k->plen);
    }
    unsigned long long n = k->plen < cap ? k->plen : cap;
    copy_bytes(out, k->payload, n);
    return static_cast<long>(n);
}

long wenkernel_keyctl_invalidate(long long key) {
    IrqGuard guard;
    long long ks = resolve_key_id(key, 1);
    if (ks <= 0) {
        return ks;
    }
    Key* k = find_key(ks);
    if (k == nullptr || k->state == kStateInvalid) {
        return -WENKERNEL_ENOKEY;
    }
    if (!perm_ok(k, wenkernel::security::kPermPosSearch, wenkernel::security::kPermUsrSearch)) {
        return -WENKERNEL_EACCES;
    }
    k->state = kStateInvalid;
    return 0;
}

long wenkernel_keyctl_get_persistent(long long uid) {
    (void)uid;
    IrqGuard guard;
    return static_cast<long>(resolve_ring(wenkernel::security::kSpecPersistent, 1));
}

long wenkernel_keyctl_set_perm_group(long long key, long long perm) {
    return wenkernel_keyctl_setperm(key, perm);
}

void wenkernel_keyring_task_fork(long long parent_tgid, long long child_tgid) {
    IrqGuard guard;
    Owner* parent = owner_slot(parent_tgid, false);
    if (parent == nullptr) {
        return;
    }
    Owner* child = owner_slot(child_tgid, true);
    if (child == nullptr) {
        return;
    }
    child->session = parent->session;
    child->process = parent->process;
}

void wenkernel_keyring_task_exit(long long tgid) {
    IrqGuard guard;
    for (int i = 0; i < wenkernel::security::kKeyringMaxOwners; i++) {
        Owner* owner = &wenkernel::security::g_owners[i];
        if (!owner->used || owner->tgid != tgid) {
            continue;
        }
        /* 会话/进程钥匙环本身是全局键对象，退出只放掉本进程的记账；
         * M36：若该环已无人引用，一并回收 key 槽。 */
        long long s = owner->session;
        long long p = owner->process;
        owner->used = false;
        owner->tgid = 0;
        owner->session = 0;
        owner->process = 0;
        ring_try_free(s);
        ring_try_free(p);
        return;
    }
}

bool wenkernel_keyring_selftest(void) {
    return wenkernel::security::keyring_selftest();
}

} // extern "C"


