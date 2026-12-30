/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "drivers/drm/drm.h"

#include "arch/x86_64/mm/pagetable.h"
#include "arch/x86_64/mm/uspace.h"
#include "config/serial.h"
#include "drivers/fb/fb.h"
#include "drivers/virtio/virtio_gpu.h"
#include "kernel/lib/memory.h"
#include "kernel/mm/dma.h"
#include "kernel/time/timer.h"

/*
 * M11.2：DRM/KMS-lite 接口层实现（规范与偏差清单见 docs/drm.md）。
 * M11.2 续：补齐 GEM 名字导出（flink/open/close + 引用计数）、PRIME
 * dma-buf 导出/导入、vblank 事件队列、universal plane + property/blob +
 * MODE_ATOMIC；同一文件唯一锁仍是 Guard。
 * Linux uapi 结构体按 drm.h/drm_mode.h 公开 ABI 字段定义实现，
 * ioctl 号值取上游冻结值；不复制任何内核实现代码。
 * 后端：virtio-gpu（优先）或 fbcon（32bpp）；两者皆无则本模块缺席，
 * /dev/dri/card0 不出现（devfs 按 wenkernel_drm_present() 决定）。
 */

extern "C" unsigned long long wenkernel_copy_from_user_asm(void* dst,
                                                        const void* src,
                                                        unsigned long long len);
extern "C" unsigned long long wenkernel_copy_to_user_asm(void* dst,
                                                      const void* src,
                                                      unsigned long long len);

/* M11.2 续：dma-buf fd 与 fd→token（kernel/fs/vfs.cpp 的桥）。 */
extern "C" int wenkernel_vfs_alloc_dmabuf_fd(int handle);
extern "C" int wenkernel_vfs_dmabuf_handle(int fd);
extern "C" unsigned long long wenkernel_vfs_file_token(int fd);

namespace wenkernel {
namespace drm {

/* Internal symbols (not exposed in header). */
namespace {

constexpr int kErrFault = 14;    /* EFAULT */
constexpr int kErrBusy = 16;     /* EBUSY */
constexpr int kErrInval = 22;    /* EINVAL */
constexpr int kErrNoent = 2;     /* ENOENT */
constexpr int kErrOpNotSupp = 95; /* EOPNOTSUPP */
constexpr int kErrAgain = 11;     /* EAGAIN */
constexpr int kErrNoSpc = 28;     /* ENOSPC */
constexpr int kErrBadf = 9;       /* EBADF */
constexpr int kErrMfile = 24;     /* EMFILE */
/* drm_event_vblank 的用户 ABI 长度（time/sequence/user_data 24B + type/length 8B）。
 * 内核私有尾字段不得越过这个长度交给用户。 */
constexpr unsigned long long kDrmEventAbiSize = 32;

constexpr unsigned kMaxDumbs = 16;
constexpr unsigned kMaxFbs = 16;
constexpr unsigned kMaxMappings = 64;
constexpr unsigned long long kMaxDumbBytes = 16ULL << 20; /* 16 MiB 上限 */
constexpr unsigned long long kCopyLimit = 65536;          /* 单次用户拷贝上限 */

constexpr unsigned kDrmFormatXrgb8888 = 0x34325258u; /* XR24 */
constexpr unsigned kDrmFormatArgb8888 = 0x34325241u; /* AR24 */

/* M11.2 续：GEM/dma-buf/vblank/atomic 面用到的表容量与号值。 */
constexpr unsigned kMaxFlinkNames = 32;
constexpr unsigned kMaxBlobs = 16;
constexpr unsigned kBlobMax = 128;      /* 足够放下 ModeInfo(68B) */
constexpr unsigned kMaxEventClients = 16;
constexpr unsigned kEventQueueLen = 16;
constexpr unsigned kBlobIdBase = 0x5000;
constexpr unsigned kPlaneId = 0x100;

/* poll(2) 位（与 kernel/fs/vfs.cpp 同值）。 */
constexpr unsigned kPollIn = 0x01;
constexpr unsigned kPollOut = 0x04;

/* drm_event_type。 */
constexpr uint32_t kEventVblank = 1;
constexpr uint32_t kEventFlipComplete = 2;

/* drm_mode_object_type（Linux 冻结值，不是任意常量）。 */
constexpr uint32_t kObjCrtc = 0xccccccccu;
constexpr uint32_t kObjConnector = 0xc0c0c0c0u;
constexpr uint32_t kObjPlane = 0xeeeeeeeeu;

/* DRM_MODE_PROP_* 位（GETPROPERTY 上报用）。 */
constexpr uint32_t kPropRange = 1u << 1;
constexpr uint32_t kPropBlob = 1u << 2;
constexpr uint32_t kPropObject = 1u << 4;
constexpr uint32_t kPropSignedRange = 1u << 5;
constexpr uint32_t kPropAtomic = 1u << 31;

/* DRM_MODE_ATOMIC_* 与 PAGE_FLIP 位。 */
constexpr uint32_t kAtomicTestOnly = 0x100;
constexpr uint32_t kAtomicNonblock = 0x200;
constexpr uint32_t kAtomicAllowModeset = 0x400;
constexpr uint32_t kPageFlipEvent = 0x1;
constexpr uint32_t kPageFlipAsync = 0x2;
constexpr uint32_t kPageFlipAllowModeset = 0x4;

enum PropId : unsigned {
    PROP_CRTC_ACTIVE = 1,
    PROP_CRTC_MODE_ID = 2,
    PROP_CRTC_ID = 3,   /* connector 与 plane 共用 */
    PROP_PLANE_FB_ID = 4,
    PROP_PLANE_CRTC_X = 5,
    PROP_PLANE_CRTC_Y = 6,
    PROP_PLANE_CRTC_W = 7,
    PROP_PLANE_CRTC_H = 8,
    PROP_PLANE_SRC_X = 9,
    PROP_PLANE_SRC_Y = 10,
    PROP_PLANE_SRC_W = 11,
    PROP_PLANE_SRC_H = 12,
    PROP_PLANE_TYPE = 13,
};

constexpr unsigned kConnectorId = 3;
constexpr unsigned kEncoderId = 2;
constexpr unsigned kCrtcId = 1;
constexpr unsigned kFbIdBase = 0x4000;
constexpr unsigned kVirtioResBase = 0x10; /* 避开自测资源 1 */

/* modeinfo flags/type（drm_mode.h 语义）。 */
constexpr unsigned kFlagNhsync = 2u;
constexpr unsigned kFlagNvsync = 8u;
constexpr unsigned kTypePreferred = 8u;
constexpr unsigned kTypeDriver = 64u;

enum Backend { BACKEND_NONE = 0, BACKEND_VIRTIO = 1, BACKEND_FBCON = 2 };

/* 阻塞读的等待上限：正常由 vblank/flip 事件在呈现路径里入队唤醒，
 * 这里只是防止在没有显示输出的机器上把 syscall 卡死。 */
constexpr unsigned long long kEventWaitMs = 50;

/* ---- Linux uapi 结构（冻结 ABI，逐字段重建）---- */

#pragma pack(push, 1)

struct ModeInfo { /* drm_mode_modeinfo，68B */
    uint32_t clock;
    uint16_t hdisplay, hsync_start, hsync_end, htotal, hskew;
    uint16_t vdisplay, vsync_start, vsync_end, vtotal, vscan;
    uint32_t vrefresh;
    uint32_t flags;
    uint32_t type;
    char name[32];
};

struct ModeCrtc { /* drm_mode_crtc，104B */
    uint64_t set_connectors_ptr;
    uint32_t count_connectors;
    uint32_t crtc_id;
    uint32_t fb_id;
    uint32_t x;
    uint32_t y;
    uint32_t gamma_size;
    uint32_t mode_valid;
    ModeInfo mode;
};

struct ModeGetConnector { /* drm_mode_get_connector，80B */
    uint64_t encoders_ptr;
    uint64_t modes_ptr;
    uint64_t props_ptr;
    uint64_t prop_values_ptr;
    uint32_t count_modes;
    uint32_t count_props;
    uint32_t count_encoders;
    uint32_t encoder_id;
    uint32_t connector_id;
    uint32_t connector_type;
    uint32_t connector_type_id;
    int32_t connection;
    int32_t mm_width;
    int32_t mm_height;
    int32_t subpixel;
    int32_t pad;
};

struct ModeGetEncoder { /* drm_mode_get_encoder，20B */
    uint32_t encoder_id;
    uint32_t encoder_type;
    uint32_t crtc_id;
    uint32_t possible_crtcs;
    uint32_t possible_clones;
};

struct ModeFbCmd { /* drm_mode_fb_cmd，28B（ADDFB）*/
    uint32_t fb_id;
    uint32_t width;
    uint32_t height;
    uint32_t pitch;
    uint32_t bpp;
    uint32_t depth;
    uint32_t handle;
};

struct ModeFbCmd2 { /* drm_mode_fb_cmd2，104B（ADDFB2；modifier 不支持）*/
    uint32_t fb_id;
    uint32_t width;
    uint32_t height;
    uint32_t pixel_format;
    uint32_t flags;
    uint32_t handles[4];
    uint32_t pitches[4];
    uint32_t offsets[4];
    uint32_t pad0;
    uint64_t modifier[4];
};

struct ModeFbDirty { /* drm_mode_fb_dirty_cmd，24B */
    uint32_t fb_id;
    uint32_t flags;
    uint32_t color;
    uint32_t num_clips;
    uint64_t clips_ptr;
};

struct ModeCrtcPageFlip { /* drm_mode_crtc_page_flip，24B */
    uint32_t crtc_id;
    uint32_t fb_id;
    uint32_t flags;
    uint32_t reserved;
    uint64_t user_data;
};

struct ModeCreateDumb { /* drm_mode_create_dumb，32B */
    uint32_t width;
    uint32_t height;
    uint32_t bpp;
    uint32_t flags;
    uint32_t handle;
    uint32_t pitch;
    uint64_t size;
};

struct ModeMapDumb { /* drm_mode_map_dumb，16B */
    uint32_t handle;
    uint32_t pad;
    uint64_t offset;
};

struct ModeDestroyDumb { /* drm_mode_destroy_dumb，4B */
    uint32_t handle;
};

/* M23：GBM 的 drm 后端走 GEM_CREATE/GEM_MMAP（而非 dumb）。
 * drm_gem_create: { u32 size; u32 handle; }
 * drm_gem_mmap:   { u32 handle; u32 pad; u64 offset; } */
struct GemCreate {
    uint32_t size;
    uint32_t handle;
};
struct GemMmap {
    uint32_t handle;
    uint32_t pad;
    uint64_t offset;
};

struct DrmVersion { /* drm_version，64B
                     * 字段顺序按 Linux uapi 冻结：patch 之后紧跟 name_len/name，
                     * 再 date_len/date，最后 desc_len/desc。曾把三个 len 排在前、
                     * 三个指针排在后——sizeof 仍是 64 但偏移全错，libdrm
                     * drmGetVersion 第二趟会把 name 指针当 name_len 覆盖掉。 */
    int32_t major;
    int32_t minor;
    int32_t patch;
    uint32_t pad0;
    uint64_t name_len;
    uint64_t name;
    uint64_t date_len;
    uint64_t date;
    uint64_t desc_len;
    uint64_t desc;
};

struct DrmGetCap { /* drm_get_cap，16B */
    uint64_t capability;
    uint64_t value;
};

struct DrmSetClientCap { /* drm_set_client_cap，16B */
    uint64_t capability;
    uint64_t value;
};

struct DrmCardRes { /* drm_mode_card_res，64B */
    uint64_t fb_id_ptr;
    uint64_t crtc_id_ptr;
    uint64_t connector_id_ptr;
    uint64_t encoder_id_ptr;
    uint32_t count_fbs;
    uint32_t count_crtcs;
    uint32_t count_connectors;
    uint32_t count_encoders;
    uint32_t min_width;
    uint32_t max_width;
    uint32_t min_height;
    uint32_t max_height;
};

struct ClipRect { /* drm_clip_rect，8B */
    uint16_t x1, y1, x2, y2;
};

/* ---- M11.2 续：GEM / PRIME / vblank / atomic uapi ---- */

struct GemClose { /* drm_gem_close，8B */
    uint32_t handle;
    uint32_t pad;
};

struct GemFlink { /* drm_gem_flink，8B */
    uint32_t handle;
    uint32_t name;
};

struct GemOpen { /* drm_gem_open，16B */
    uint32_t name;
    uint32_t handle;
    uint64_t size;
};

struct PrimeHandle { /* drm_prime_handle，12B */
    uint32_t handle;
    uint32_t flags;
    int32_t fd;
};

struct WaitVblankReq { /* drm_wait_vblank_request */
    uint32_t type;
    uint32_t sequence;
    uint64_t signal;
};

struct WaitVblankRep { /* drm_wait_vblank_reply */
    uint32_t type;
    uint32_t sequence;
    int64_t tval_sec;
    int64_t tval_usec;
};

union WaitVblank { /* 24B：request 16 / reply 24，取大者 */
    WaitVblankReq request;
    WaitVblankRep reply;
};

struct DrmEvent { /* drm_event，8B 头 */
    uint32_t type;
    uint32_t length;
};

struct DrmEventVblank { /* drm_event_vblank，32B */
    DrmEvent base;
    uint64_t user_data;
    uint32_t tv_sec;
    uint32_t tv_usec;
    uint32_t sequence;
    uint32_t crtc_id;
};

struct ModeAtomic { /* drm_mode_atomic，56B */
    uint32_t flags;
    uint32_t count_objs;
    uint64_t objs_ptr;
    uint64_t count_props_ptr;
    uint64_t props_ptr;
    uint64_t prop_values_ptr;
    uint64_t reserved;
    uint64_t user_data;
};

struct ModeObjGetProperties { /* 28B */
    uint64_t props_ptr;
    uint64_t prop_values_ptr;
    uint32_t count_props;
    uint32_t obj_id;
    uint32_t obj_type;
};

struct ModeObjSetProperty { /* 16B */
    uint32_t obj_id;
    uint32_t obj_type;
    uint32_t prop_id;
    uint32_t prop_value;
};

struct ModeGetProperty { /* 64B */
    uint64_t values_ptr;
    uint64_t enum_blob_ptr;
    uint32_t prop_id;
    uint32_t flags;
    char name[32];
    uint32_t count_values;
    uint32_t count_enum_blobs;
};

struct ModeGetPropertyBlob { /* 16B */
    uint32_t blob_id;
    uint32_t length;
    uint64_t data;
};

struct ModeCreateBlob { /* 16B */
    uint64_t data;
    uint32_t length;
    uint32_t blob_id;
};

struct ModeGetPlaneRes { /* 12B */
    uint64_t plane_id_ptr;
    uint32_t count_planes;
};

struct ModeGetPlane { /* 32B */
    uint32_t plane_id;
    uint32_t crtc_id;
    uint32_t fb_id;
    uint32_t possible_crtcs;
    uint32_t gamma_size;
    uint32_t count_format_types;
    uint64_t format_type_ptr;
};

struct ModeSetPlane { /* 48B */
    uint32_t plane_id;
    uint32_t crtc_id;
    uint32_t fb_id;
    uint32_t flags;
    int32_t crtc_x;
    int32_t crtc_y;
    uint32_t crtc_w;
    uint32_t crtc_h;
    uint32_t src_x;
    uint32_t src_y;
    uint32_t src_w;
    uint32_t src_h;
};

#pragma pack(pop)

static_assert(sizeof(ModeInfo) == 68, "drm_mode_modeinfo ABI");
static_assert(sizeof(ModeCrtc) == 104, "drm_mode_crtc ABI");
static_assert(sizeof(ModeGetConnector) == 80, "drm_mode_get_connector ABI");
static_assert(sizeof(ModeGetEncoder) == 20, "drm_mode_get_encoder ABI");
static_assert(sizeof(ModeFbCmd) == 28, "drm_mode_fb_cmd ABI");
static_assert(sizeof(ModeFbCmd2) == 104, "drm_mode_fb_cmd2 ABI");
static_assert(sizeof(ModeFbDirty) == 24, "drm_mode_fb_dirty_cmd ABI");
static_assert(sizeof(ModeCrtcPageFlip) == 24, "drm_mode_crtc_page_flip ABI");
static_assert(sizeof(ModeCreateDumb) == 32, "drm_mode_create_dumb ABI");
static_assert(sizeof(ModeMapDumb) == 16, "drm_mode_map_dumb ABI");
static_assert(sizeof(DrmVersion) == 64, "drm_version ABI");
static_assert(sizeof(DrmCardRes) == 64, "drm_mode_card_res ABI");
static_assert(sizeof(ClipRect) == 8, "drm_clip_rect ABI");
static_assert(sizeof(GemClose) == 8, "drm_gem_close ABI");
static_assert(sizeof(GemFlink) == 8, "drm_gem_flink ABI");
static_assert(sizeof(GemOpen) == 16, "drm_gem_open ABI");
static_assert(sizeof(PrimeHandle) == 12, "drm_prime_handle ABI");
static_assert(sizeof(WaitVblank) == 24, "drm_wait_vblank ABI");
static_assert(sizeof(DrmEventVblank) == 32, "drm_event_vblank ABI");
static_assert(sizeof(ModeAtomic) == 56, "drm_mode_atomic ABI");
static_assert(sizeof(ModeObjGetProperties) == 28, "drm_mode_obj_get_properties ABI");
static_assert(sizeof(ModeObjSetProperty) == 16, "drm_mode_obj_set_property ABI");
static_assert(sizeof(ModeGetProperty) == 64, "drm_mode_get_property ABI");
static_assert(sizeof(ModeGetPropertyBlob) == 16, "drm_mode_get_blob ABI");
static_assert(sizeof(ModeCreateBlob) == 16, "drm_mode_create_blob ABI");
static_assert(sizeof(ModeGetPlaneRes) == 12, "drm_mode_get_plane_res ABI");
static_assert(sizeof(ModeGetPlane) == 32, "drm_mode_get_plane ABI");
static_assert(sizeof(ModeSetPlane) == 48, "drm_mode_set_plane ABI");

/* ---- 状态 ---- */

struct Dumb {
    bool used;
    bool mapped; /* mmap 已 resolve 且未解除（destroy 拒 -EBUSY）*/
    /* 「句柄已撤、仅剩映射持有」的过渡态：句柄号会被 CREATE_DUMB 复用，
     * addfb/flink/open/prime/destroy 见到该位一律 -ENOENT，防止新引用挂到
     * 待回收对象上。 */
    bool destroy_pending;
    /* M11.2 续：GEM 引用计数。1 = 句柄本身；ADDFB/flink 名/dma-buf fd 各占
     * 一份。归零且无映射时释放（Linux GEM 对象的生命周期模型）。 */
    int refs;
    unsigned flink; /* GEM_FLINK 导出的名字，0 = 未导出 */
    mm::DmaBuffer dma;
    unsigned width;
    unsigned height;
    unsigned pitch;
};

/* M11.2 续：单主平面的状态（SETPLANE / atomic 的落点）。后端一律整幅
 * present，因此只有 fb_id/crtc_id 影响输出，矩形仅记录供 GETPLANE 回读。 */
struct PlaneState {
    unsigned crtc_id;
    unsigned fb_id;
    int32_t crtc_x;
    int32_t crtc_y;
    unsigned crtc_w;
    unsigned crtc_h;
    unsigned src_x;
    unsigned src_y;
    unsigned src_w;
    unsigned src_h;
};

/* M11.2 续：flink 名字表（名字 1..N 与 Linux 一样是小整数）。 */
struct FlinkName {
    bool used;
    unsigned handle;
};

/* M11.2 续：property blob（MODE_ID 用 ModeInfo，其余按原始字节存）。 */
struct Blob {
    bool used;
    unsigned len;
    unsigned char data[kBlobMax];
};

/* M11.2 续：每个打开文件描述一条事件队列（vblank / flip-complete）。 */
struct EventClient {
    bool used;
    uint64_t token;
    /* open 序号（单调递增，0 保留为「无」）：客户端槽按 token 复用，旧 fd
     * 关掉后槽可能被新描述重开，ioctl/read/poll 靠序号复验身份。 */
    uint64_t open_seq;
    unsigned head;
    unsigned count;
    DrmEventVblank ev[kEventQueueLen];
};

struct Framebuffer {
    bool used;
    unsigned handle;
    unsigned width;
    unsigned height;
    unsigned pitch;
};

struct Mapping {
    bool used;
    uint64_t vaddr;
    uint64_t len;
    unsigned handle;
};

Backend s_backend = BACKEND_NONE;
unsigned s_width = 0;
unsigned s_height = 0;
unsigned s_tag = 0;      /* MAP_DUMB token 的 16 位盐 */
uint64_t s_open_seq = 0;      /* 事件客户端 open 序号（0 保留为「无」） */
unsigned s_crtc_mode_blob = 0; /* atomic 写入的 MODE_ID blob（仅记录，不持引用） */
unsigned s_crtc_fb = 0;  /* 0 = 未激活 */
Dumb s_dumbs[kMaxDumbs];
Framebuffer s_fbs[kMaxFbs];
Mapping s_mappings[kMaxMappings];
PlaneState s_plane;
FlinkName s_flinks[kMaxFlinkNames];
Blob s_blobs[kMaxBlobs];
EventClient s_clients[kMaxEventClients];
volatile bool s_lock;

/* 前置声明：munmap 记账表回收引用时要用（定义在匿名 namespace 尾部）。 */
void dumb_free_locked(int di);
void dumb_put_locked(int di);
/* M11.2 续：pageflip_core 在事件队列实现之前，需要先声明这两个。
 * 注意参数类型必须写 uint64_t（= unsigned long），写成 unsigned long long
 * 会变成另一个重载。 */
unsigned vblank_now();
EventClient* client_find_locked(uint64_t token);
void event_push_locked(uint64_t token, uint32_t type, uint32_t seq,
                       uint64_t user_data);
struct ModeAtomic;
int atomic_apply_locked(const ModeAtomic& a, const uint32_t* objs_in,
                        const uint32_t* nprops_in, const uint32_t* props_in,
                        const uint64_t* values_in, uint64_t token,
                        bool test_only);

inline unsigned long long drm_irq_save() {
    unsigned long long flags;
    __asm__ volatile("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
    return flags;
}

inline void drm_irq_restore(unsigned long long flags) {
    if ((flags & (1ULL << 9)) != 0) {
        __asm__ volatile("sti" ::: "memory");
    }
}

class Guard {
public:
    Guard() {
        for (;;) {
            const unsigned long long flags = drm_irq_save();
            if (!__atomic_test_and_set(&s_lock, __ATOMIC_ACQUIRE)) {
                flags_ = flags;
                return;
            }
            drm_irq_restore(flags);
            __asm__ volatile("pause");
        }
    }

    ~Guard() {
        __atomic_clear(&s_lock, __ATOMIC_RELEASE);
        drm_irq_restore(flags_);
    }

    Guard(const Guard&) = delete;
    Guard& operator=(const Guard&) = delete;

private:
    unsigned long long flags_ = 0;
};

/* ---- 用户指针预检拷贝（预检而非 fault-fixup，与内核既有风格一致）---- */

bool user_range_ok(uint64_t addr, uint64_t len) {
    if (len == 0) {
        return true;
    }
    if (addr < wenkernel::arch::USER_BASE ||
        addr + len > wenkernel::arch::USER_MMAP_LIMIT || addr + len < addr) {
        return false;
    }
    for (uint64_t page = addr & ~0xFFFULL; page < addr + len; page += 0x1000) {
        uint64_t phys = 0;
        uint64_t flags = 0;
        if (!wenkernel::arch::pagetable_get(page, &phys, &flags) ||
            !(flags & wenkernel::arch::PTE_USER)) {
            return false;
        }
    }
    return true;
}

bool copy_in(void* dst, uint64_t src, uint64_t len) {
    if (len == 0) {
        return true;
    }
    if (len > kCopyLimit || !user_range_ok(src, len)) {
        return false;
    }
    return wenkernel_copy_from_user_asm(dst, reinterpret_cast<const void*>(src), len) == 0;
}

bool copy_out(uint64_t dst, const void* src, uint64_t len) {
    if (len == 0) {
        return true;
    }
    if (len > kCopyLimit || !user_range_ok(dst, len)) {
        return false;
    }
    return wenkernel_copy_to_user_asm(reinterpret_cast<void*>(dst), src, len) == 0;
}

/* ---- core 操作（锁外约定：调用方持 Guard）---- */

void fill_modeinfo(ModeInfo* mi) {
    memset(mi, 0, sizeof(*mi));
    mi->clock = static_cast<uint32_t>((uint64_t)s_width * s_height * 60u / 1000u);
    mi->hdisplay = static_cast<uint16_t>(s_width);
    mi->hsync_start = static_cast<uint16_t>(s_width);
    mi->hsync_end = static_cast<uint16_t>(s_width);
    mi->htotal = static_cast<uint16_t>(s_width);
    mi->vdisplay = static_cast<uint16_t>(s_height);
    mi->vsync_start = static_cast<uint16_t>(s_height);
    mi->vsync_end = static_cast<uint16_t>(s_height);
    mi->vtotal = static_cast<uint16_t>(s_height);
    mi->vrefresh = 60;
    mi->flags = kFlagNhsync | kFlagNvsync;
    mi->type = kTypePreferred | kTypeDriver;
    /* memset 已把 name[32] 清零，只拷 6 字节（含 NUL）。此前循环写到
     * 31 字节，从 6 字节源数组越界读，mode.name 尾部是栈垃圾（客户端
     * 回传后 byte-compare 仍一致，但 libdrm 打印/比较会出现脏字符串）。 */
    const char name[6] = {'W', 'e', 'n', 'O', 'S', '\0'};
    for (unsigned i = 0; i < sizeof(name); i++) {
        mi->name[i] = name[i];
    }
}

int find_fb(unsigned fb_id) {
    if (fb_id < kFbIdBase || fb_id >= kFbIdBase + kMaxFbs) {
        return -1;
    }
    const unsigned i = fb_id - kFbIdBase;
    return s_fbs[i].used ? static_cast<int>(i) : -1;
}

int find_dumb(unsigned handle) {
    if (handle == 0 || handle > kMaxDumbs) {
        return -1;
    }
    const unsigned i = handle - 1;
    return s_dumbs[i].used ? static_cast<int>(i) : -1;
}

/* 把 fb 对应 dumb 的内容送上屏（SETCRTC/PAGE_FLIP/DIRTYFB 共用）。 */
int present_fb_locked(unsigned fb_id) {
    const int fi = find_fb(fb_id);
    if (fi < 0) {
        return -kErrNoent;
    }
    const int di = find_dumb(s_fbs[fi].handle);
    if (di < 0) {
        return -kErrNoent;
    }
    const Dumb& d = s_dumbs[di];
    if (s_backend == BACKEND_VIRTIO) {
        const unsigned res = kVirtioResBase + di;
        /* 资源几何取 dumb 自身尺寸（CREATE_2D 时就是这个尺寸）。此前用屏幕
         * 尺寸发送 SET_SCANOUT/TRANSFER/FLUSH，dumb 比模式小的时候会把越界
         * 矩形发给设备；dumb == 模式时两者等价。 */
        const unsigned w = d.width;
        const unsigned h = d.height;
        if (!virtio::gpu_drm_set_scanout(w, h, res) ||
            !virtio::gpu_drm_transfer(res, w, h) ||
            !virtio::gpu_drm_flush(res, w, h)) {
            return -kErrInval;
        }
    } else if (s_backend == BACKEND_FBCON) {
        const fb::Info* info = fb::info();
        unsigned char* frame = fb::frame();
        if (info == nullptr || frame == nullptr) {
            return -kErrInval;
        }
        /* dumb 与线性帧缓冲的 pitch 各自行进；行列数都取两边最小，
         * dumb 比屏幕大时不能按 s_width 整行读（会越界读出 DMA 缓冲）。 */
        unsigned rows = d.height < s_height ? d.height : s_height;
        if (rows > info->height) {
            rows = info->height;
        }
        unsigned cols = d.width < s_width ? d.width : s_width;
        if (cols > info->width) {
            cols = info->width;
        }
        const unsigned copy = cols * 4u < info->pitch ? cols * 4u : info->pitch;
        for (unsigned row = 0; row < rows; row++) {
            memcpy(frame + static_cast<uint64_t>(row) * info->pitch,
                   static_cast<const unsigned char*>(d.dma.virt) +
                       static_cast<uint64_t>(row) * d.pitch,
                   copy);
        }
    } else {
        return -kErrInval;
    }
    return 0;
}

int create_dumb_core(unsigned width, unsigned height, unsigned bpp,
                     unsigned flags, unsigned* out_handle,
                     unsigned* out_pitch, uint64_t* out_size) {
    if (flags != 0 || bpp != 32 || width == 0 || height == 0) {
        return -kErrInval;
    }
    if (width > 16384u || height > 16384u) {
        return -kErrInval;
    }
    const uint64_t pitch = static_cast<uint64_t>(width) * 4u;
    const uint64_t need = pitch * height;
    if (need == 0 || need > kMaxDumbBytes) {
        return -kErrInval;
    }
    unsigned slot = kMaxDumbs;
    for (unsigned i = 0; i < kMaxDumbs; i++) {
        if (!s_dumbs[i].used) {
            slot = i;
            break;
        }
    }
    if (slot == kMaxDumbs) {
        return -kErrBusy;
    }
    Dumb& d = s_dumbs[slot];
    memset(&d, 0, sizeof(d));
    if (!mm::dma_alloc(need, &d.dma)) {
        return -kErrBusy;
    }
    d.used = true;
    d.refs = 1; /* 句柄本身持有一份引用 */
    d.flink = 0;
    d.width = width;
    d.height = height;
    d.pitch = static_cast<unsigned>(pitch);
    if (s_backend == BACKEND_VIRTIO) {
        /* backing 长度按 DMA 实际分配（页对齐、2^order）上报；此前传
         * pitch*height（可能非 4KiB 倍数）。attach 失败时把已创建的
         * 主机资源 unref，否则宿主侧资源表泄漏。 */
        if (!virtio::gpu_drm_resource_create_2d(kVirtioResBase + slot, width, height)) {
            mm::dma_free(&d.dma);
            d.used = false;
            return -kErrInval;
        }
        if (!virtio::gpu_drm_resource_attach(kVirtioResBase + slot, d.dma.phys,
                                             d.dma.size)) {
            (void)virtio::gpu_drm_resource_unref(kVirtioResBase + slot);
            mm::dma_free(&d.dma);
            d.used = false;
            return -kErrInval;
        }
    }
    *out_handle = slot + 1;
    *out_pitch = static_cast<unsigned>(pitch);
    *out_size = (need + 0xFFFULL) & ~0xFFFULL;
    return 0;
}

int destroy_dumb_core(unsigned handle) {
    const int di = find_dumb(handle);
    if (di < 0) {
        return -kErrNoent;
    }
    Dumb& d = s_dumbs[di];
    if (d.destroy_pending) {
        return -kErrNoent; /* 句柄已撤：同号可能已是新对象的等待者 */
    }
    if (d.mapped) {
        return -kErrBusy;
    }
    /* 若该 dumb 仍被某个 fb 引用，一并拆掉 fb（各归还一份引用）。 */
    for (unsigned i = 0; i < kMaxFbs; i++) {
        if (s_fbs[i].used && s_fbs[i].handle == handle) {
            if (s_crtc_fb == kFbIdBase + i) {
                s_crtc_fb = 0;
            }
            s_fbs[i].used = false;
            if (d.refs > 0) {
                d.refs--;
            }
        }
    }
    /* flink 名或 dma-buf fd 仍持有引用时**不能**像 Linux 那样「撤句柄、对象
     * 活到最后一个引用归还」：本驱动的句柄就是 s_dumbs 下标，表项释放后同号
     * 立刻会被 CREATE_DUMB 复用，旧 flink 名 / 旧 dma-buf fd 就会指向新缓冲
     * （曾因此让 flink 的 fd 踩已释放页）。所以只剩额外引用时保守回 -EBUSY：
     * 先 GEM_CLOSE 掉那些引用再销毁。 */
    if (d.refs > 1) {
        return -kErrBusy;
    }
    d.refs = 0;
    dumb_free_locked(di);
    return 0;
}

int addfb_core(unsigned handle, unsigned width, unsigned height,
               unsigned pitch, unsigned format) {
    const int di = find_dumb(handle);
    if (di < 0) {
        return -kErrNoent;
    }
    const Dumb& d = s_dumbs[di];
    if (d.destroy_pending) {
        return -kErrNoent;
    }
    if (width != d.width || height != d.height || pitch != d.pitch) {
        return -kErrInval;
    }
    if (format != kDrmFormatXrgb8888 && format != kDrmFormatArgb8888) {
        return -kErrInval;
    }
    unsigned slot = kMaxFbs;
    for (unsigned i = 0; i < kMaxFbs; i++) {
        if (!s_fbs[i].used) {
            slot = i;
            break;
        }
    }
    if (slot == kMaxFbs) {
        return -kErrBusy;
    }
    s_fbs[slot].used = true;
    s_fbs[slot].handle = handle;
    s_fbs[slot].width = width;
    s_fbs[slot].height = height;
    s_fbs[slot].pitch = pitch;
    s_dumbs[di].refs++; /* fb 引用让 dumb 存活到 RMFB */
    return static_cast<int>(kFbIdBase + slot);
}

int setcrtc_core(unsigned crtc_id, unsigned fb_id, unsigned x, unsigned y,
                 const ModeInfo* mode) {
    if (crtc_id != kCrtcId || x != 0 || y != 0) {
        return -kErrInval;
    }
    if (fb_id == 0 || mode == nullptr) {
        /* 关屏（Linux 语义 mode_valid=0）：解除激活即可。 */
        s_crtc_fb = 0;
        return 0;
    }
    ModeInfo want;
    fill_modeinfo(&want);
    /* freestanding：自写字节比较（memory.h 只有 memcpy/memset）。 */
    const auto* a = reinterpret_cast<const unsigned char*>(mode);
    const auto* b = reinterpret_cast<const unsigned char*>(&want);
    unsigned diff = 0;
    for (unsigned i = 0; i < sizeof(ModeInfo); i++) {
        diff |= static_cast<unsigned>(a[i] ^ b[i]);
    }
    if (diff != 0) {
        return -kErrInval;
    }
    if (find_fb(fb_id) < 0) {
        return -kErrNoent;
    }
    const int rc = present_fb_locked(fb_id);
    if (rc != 0) {
        return rc;
    }
    s_crtc_fb = fb_id;
    s_plane.fb_id = fb_id;
    s_plane.crtc_id = kCrtcId;
    return 0;
}

int pageflip_core(unsigned crtc_id, unsigned fb_id, unsigned flags,
                  uint64_t token, uint64_t user_data) {
    if ((flags & ~(kPageFlipEvent | kPageFlipAsync | kPageFlipAllowModeset)) != 0) {
        return -kErrInval;
    }
    if (crtc_id != kCrtcId || s_crtc_fb == 0) {
        return -kErrInval;
    }
    if (find_fb(fb_id) < 0) {
        return -kErrNoent;
    }
    const int rc = present_fb_locked(fb_id);
    if (rc != 0) {
        return rc;
    }
    s_crtc_fb = fb_id;
    s_plane.fb_id = fb_id;
    /* M11.2 续：PAGE_FLIP_EVENT 要求切换完成后把 flip-complete 事件投递到
     * 发起方的队列；后端是同步呈现，直接以当前虚拟 vblank 计数入队。 */
    if ((flags & kPageFlipEvent) != 0) {
        event_push_locked(token, kEventFlipComplete, vblank_now(), user_data);
    }
    return 0;
}

int rmfb_core(unsigned fb_id) {
    const int fi = find_fb(fb_id);
    if (fi < 0) {
        return -kErrNoent;
    }
    if (s_crtc_fb == fb_id) {
        s_crtc_fb = 0;
    }
    if (s_plane.fb_id == fb_id) {
        s_plane.fb_id = 0;
    }
    const unsigned handle = s_fbs[fi].handle;
    s_fbs[fi].used = false;
    const int di = find_dumb(handle);
    if (di >= 0) {
        dumb_put_locked(di);
    }
    return 0;
}

uint64_t map_token(unsigned handle) {
    return (0xD1BULL << 44) | (static_cast<uint64_t>(s_tag) << 28) |
           (static_cast<uint64_t>(handle) << 12);
}

/* ---------- M11.2 续：GEM 引用计数与 flink 名 ---------- */

void flink_drop_locked(unsigned name) {
    if (name == 0 || name > kMaxFlinkNames) {
        return;
    }
    s_flinks[name - 1].used = false;
    s_flinks[name - 1].handle = 0;
}

void dumb_free_locked(int di) {
    Dumb& d = s_dumbs[di];
    flink_drop_locked(d.flink);
    d.flink = 0;
    if (s_backend == BACKEND_VIRTIO) {
        (void)virtio::gpu_drm_resource_unref(kVirtioResBase + di);
    }
    mm::dma_free(&d.dma);
    d.used = false;
    d.mapped = false;
    d.destroy_pending = false;
    d.refs = 0;
}

/* 归还一份 GEM 引用；归零且无用户映射时释放对象。 */
void dumb_put_locked(int di) {
    if (di < 0 || di >= static_cast<int>(kMaxDumbs) || !s_dumbs[di].used) {
        return;
    }
    Dumb& d = s_dumbs[di];
    if (d.refs > 0) {
        d.refs--;
    }
    if (d.refs == 0 && !d.mapped) {
        dumb_free_locked(di);
    }
}

/* ---------- M11.2 续：vblank 计数与每 fd 事件队列 ---------- */

/* 虚拟 vblank 计数：固定 60Hz 刷新率下由系统滴答换算（无真实 vblank 中断，
 * docs/drm.md 记偏差）。单调递增，重启归零。 */
unsigned vblank_now() {
    const uint64_t hz = time::timer_frequency();
    if (hz == 0) {
        return 0;
    }
    return static_cast<unsigned>(time::timer_ticks() * 60ull / hz);
}

EventClient* client_find_locked(uint64_t token) {
    if (token == 0) {
        return nullptr;
    }
    for (unsigned i = 0; i < kMaxEventClients; i++) {
        if (s_clients[i].used && s_clients[i].token == token) {
            return &s_clients[i];
        }
    }
    return nullptr;
}

/* 投递事件；队列满丢最旧的（与 Linux drm 的「事件不会阻塞渲染」一致）。 */
void event_push_locked(uint64_t token, uint32_t type, uint32_t seq,
                       uint64_t user_data) {
    EventClient* c = client_find_locked(token);
    if (c == nullptr) {
        return;
    }
    DrmEventVblank e;
    memset(&e, 0, sizeof(e));
    e.base.type = type;
    e.base.length = sizeof(e);
    e.user_data = user_data;
    const uint64_t ms = time::timer_frequency() == 0
                            ? 0
                            : time::timer_ticks() * 1000ull / time::timer_frequency();
    e.tv_sec = static_cast<uint32_t>(ms / 1000ull);
    e.tv_usec = static_cast<uint32_t>((ms % 1000ull) * 1000ull);
    e.sequence = seq;
    e.crtc_id = kCrtcId;
    if (c->count == kEventQueueLen) {
        c->head = (c->head + 1) % kEventQueueLen;
        c->count--;
    }
    c->ev[(c->head + c->count) % kEventQueueLen] = e;
    c->count++;
}

/* ---------- M11.2 续：property / blob 表 ---------- */

const char* prop_name(unsigned id) {
    switch (id) {
    case PROP_CRTC_ACTIVE: return "ACTIVE";
    case PROP_CRTC_MODE_ID: return "MODE_ID";
    case PROP_CRTC_ID: return "CRTC_ID";
    case PROP_PLANE_FB_ID: return "FB_ID";
    case PROP_PLANE_CRTC_X: return "CRTC_X";
    case PROP_PLANE_CRTC_Y: return "CRTC_Y";
    case PROP_PLANE_CRTC_W: return "CRTC_W";
    case PROP_PLANE_CRTC_H: return "CRTC_H";
    case PROP_PLANE_SRC_X: return "SRC_X";
    case PROP_PLANE_SRC_Y: return "SRC_Y";
    case PROP_PLANE_SRC_W: return "SRC_W";
    case PROP_PLANE_SRC_H: return "SRC_H";
    case PROP_PLANE_TYPE: return "type";
    default: return "";
    }
}

uint32_t prop_flags(unsigned id) {
    switch (id) {
    case PROP_CRTC_ACTIVE: return kPropRange | kPropAtomic;
    case PROP_CRTC_MODE_ID: return kPropBlob | kPropAtomic;
    case PROP_CRTC_ID: return kPropObject | kPropAtomic | kPropRange;
    case PROP_PLANE_FB_ID: return kPropObject | kPropAtomic;
    case PROP_PLANE_CRTC_X:
    case PROP_PLANE_CRTC_Y:
    case PROP_PLANE_CRTC_W:
    case PROP_PLANE_CRTC_H: return kPropRange | kPropSignedRange | kPropAtomic;
    case PROP_PLANE_SRC_X:
    case PROP_PLANE_SRC_Y:
    case PROP_PLANE_SRC_W:
    case PROP_PLANE_SRC_H: return kPropRange | kPropAtomic;
    case PROP_PLANE_TYPE: return kPropRange; /* 不可变 */
    default: return 0;
    }
}

/* 对象支持哪些属性（按 Linux 的 CRTC/connector/plane 分组）。 */
unsigned prop_ids_for(unsigned obj, unsigned* out, unsigned cap) {
    unsigned n = 0;
    auto add = [&](unsigned id) {
        if (n < cap) {
            out[n] = id;
        }
        n++;
    };
    if (obj == kCrtcId) {
        add(PROP_CRTC_ACTIVE);
        add(PROP_CRTC_MODE_ID);
    } else if (obj == kConnectorId) {
        add(PROP_CRTC_ID);
    } else if (obj == kPlaneId) {
        add(PROP_PLANE_FB_ID);
        add(PROP_CRTC_ID);
        add(PROP_PLANE_CRTC_X);
        add(PROP_PLANE_CRTC_Y);
        add(PROP_PLANE_CRTC_W);
        add(PROP_PLANE_CRTC_H);
        add(PROP_PLANE_SRC_X);
        add(PROP_PLANE_SRC_Y);
        add(PROP_PLANE_SRC_W);
        add(PROP_PLANE_SRC_H);
        add(PROP_PLANE_TYPE);
    }
    return n;
}

int blob_find(unsigned id) {
    if (id < kBlobIdBase || id >= kBlobIdBase + kMaxBlobs) {
        return -1;
    }
    const unsigned i = id - kBlobIdBase;
    return s_blobs[i].used ? static_cast<int>(i) : -1;
}

int blob_create_locked(const void* data, unsigned len) {
    if (len == 0 || len > kBlobMax) {
        return -kErrInval;
    }
    unsigned slot = kMaxBlobs;
    for (unsigned i = 0; i < kMaxBlobs; i++) {
        if (!s_blobs[i].used) {
            slot = i;
            break;
        }
    }
    if (slot == kMaxBlobs) {
        return -kErrBusy;
    }
    s_blobs[slot].used = true;
    s_blobs[slot].len = len;
    memcpy(s_blobs[slot].data, data, len);
    return static_cast<int>(kBlobIdBase + slot);
}

/* MODE_ID 的值必须是内容与本驱动唯一模式一致的 blob（Linux 也做同样校验）。 */
bool blob_is_mode_blob(unsigned id) {
    const int bi = blob_find(id);
    if (bi < 0 || s_blobs[bi].len != sizeof(ModeInfo)) {
        return false;
    }
    ModeInfo want;
    fill_modeinfo(&want);
    const auto* a = s_blobs[bi].data;
    const auto* b = reinterpret_cast<const unsigned char*>(&want);
    unsigned diff = 0;
    for (unsigned i = 0; i < sizeof(ModeInfo); i++) {
        diff |= static_cast<unsigned>(a[i] ^ b[i]);
    }
    return diff == 0;
}

/* 读属性当前值（GETPROPERTY / OBJ_GETPROPERTIES / GETCRTC 辅助）。 */
uint64_t prop_get_locked(unsigned obj, unsigned prop) {
    if (obj == kCrtcId) {
        switch (prop) {
        case PROP_CRTC_ACTIVE: return s_crtc_fb != 0 ? 1u : 0u;
        case PROP_CRTC_MODE_ID: return 0; /* 未单独记录 blob id，返 0 */
        default: return 0;
        }
    }
    if (obj == kConnectorId) {
        return prop == PROP_CRTC_ID ? s_plane.crtc_id : 0;
    }
    if (obj == kPlaneId) {
        switch (prop) {
        case PROP_PLANE_FB_ID: return s_plane.fb_id;
        case PROP_CRTC_ID: return s_plane.crtc_id;
        case PROP_PLANE_CRTC_X: return static_cast<uint32_t>(s_plane.crtc_x);
        case PROP_PLANE_CRTC_Y: return static_cast<uint32_t>(s_plane.crtc_y);
        case PROP_PLANE_CRTC_W: return s_plane.crtc_w;
        case PROP_PLANE_CRTC_H: return s_plane.crtc_h;
        case PROP_PLANE_SRC_X: return s_plane.src_x;
        case PROP_PLANE_SRC_Y: return s_plane.src_y;
        case PROP_PLANE_SRC_W: return s_plane.src_w;
        case PROP_PLANE_SRC_H: return s_plane.src_h;
        case PROP_PLANE_TYPE: return 1; /* DRM_PLANE_TYPE_PRIMARY */
        default: return 0;
        }
    }
    return 0;
}

/* 属性写入（atomic 与 OBJ_SETPROPERTY / SETPLANE 共用）。apply=false 时只做
 * 校验（TEST_ONLY）。返回 0 或负 errno。 */
int prop_apply_locked(unsigned obj, unsigned prop, uint64_t value, bool apply) {
    if (obj == kCrtcId) {
        if (prop == PROP_CRTC_MODE_ID) {
            if (value != 0 && !blob_is_mode_blob(static_cast<unsigned>(value))) {
                return -kErrInval;
            }
            if (!apply) {
                return 0;
            }
            if (value == 0) {
                s_crtc_fb = 0;
            } else if (s_plane.fb_id != 0) {
                const int rc = present_fb_locked(s_plane.fb_id);
                if (rc != 0) {
                    return rc;
                }
                s_crtc_fb = s_plane.fb_id;
            }
            return 0;
        }
        if (prop == PROP_CRTC_ACTIVE) {
            if (value > 1) {
                return -kErrInval;
            }
            if (!apply) {
                return 0;
            }
            if (value == 0) {
                s_crtc_fb = 0;
            } else if (s_plane.fb_id != 0) {
                const int rc = present_fb_locked(s_plane.fb_id);
                if (rc != 0) {
                    return rc;
                }
                s_crtc_fb = s_plane.fb_id;
            }
            return 0;
        }
        return -kErrInval;
    }
    if (obj == kConnectorId) {
        if (prop != PROP_CRTC_ID) {
            return -kErrInval;
        }
        if (value != 0 && value != kCrtcId) {
            return -kErrInval;
        }
        if (apply) {
            s_plane.crtc_id = static_cast<unsigned>(value);
        }
        return 0;
    }
    if (obj == kPlaneId) {
        switch (prop) {
        case PROP_PLANE_FB_ID: {
            const unsigned fb = static_cast<unsigned>(value);
            if (fb != 0 && find_fb(fb) < 0) {
                return -kErrNoent;
            }
            if (!apply) {
                return 0;
            }
            s_plane.fb_id = fb;
            if (fb == 0) {
                return 0;
            }
            const int rc = present_fb_locked(fb);
            if (rc != 0) {
                return rc;
            }
            s_crtc_fb = fb;
            return 0;
        }
        case PROP_CRTC_ID:
            if (value != 0 && value != kCrtcId) {
                return -kErrInval;
            }
            if (apply) {
                s_plane.crtc_id = static_cast<unsigned>(value);
            }
            return 0;
        case PROP_PLANE_CRTC_X:
        case PROP_PLANE_CRTC_Y:
        case PROP_PLANE_CRTC_W:
        case PROP_PLANE_CRTC_H:
        case PROP_PLANE_SRC_X:
        case PROP_PLANE_SRC_Y:
        case PROP_PLANE_SRC_W:
        case PROP_PLANE_SRC_H:
            if (!apply) {
                return 0;
            }
            /* 后端只支持整幅扫描输出：矩形只记录，不裁剪（docs/drm.md 偏差）。 */
            if (prop == PROP_PLANE_CRTC_X) s_plane.crtc_x = static_cast<int32_t>(value);
            else if (prop == PROP_PLANE_CRTC_Y) s_plane.crtc_y = static_cast<int32_t>(value);
            else if (prop == PROP_PLANE_CRTC_W) s_plane.crtc_w = static_cast<unsigned>(value);
            else if (prop == PROP_PLANE_CRTC_H) s_plane.crtc_h = static_cast<unsigned>(value);
            else if (prop == PROP_PLANE_SRC_X) s_plane.src_x = static_cast<unsigned>(value);
            else if (prop == PROP_PLANE_SRC_Y) s_plane.src_y = static_cast<unsigned>(value);
            else if (prop == PROP_PLANE_SRC_W) s_plane.src_w = static_cast<unsigned>(value);
            else s_plane.src_h = static_cast<unsigned>(value);
            return 0;
        case PROP_PLANE_TYPE:
            return -kErrInval; /* 不可变 */
        default:
            return -kErrInval;
        }
    }
    return -kErrNoent;
}

/* ---------- M11.2 续：atomic 提交 ---------- */

/* atomic 本体：请求已拷进栈数组（objs/nprops/props/values），一次提交的
 * 全部对象/属性都在这里校验与落盘。selftest 直接调它，ioctl 走下面的
 * atomic_commit_locked 包装（那层做 copy_in）。 */
int atomic_apply_locked(const ModeAtomic& a, const uint32_t* objs_in,
                        const uint32_t* nprops_in, const uint32_t* props_in,
                        const uint64_t* values_in, uint64_t token,
                        bool test_only) {
    const uint32_t* objs = objs_in;
    const uint32_t* nprops = nprops_in;
    const uint32_t* props = props_in;
    const uint64_t* values = values_in;
    const unsigned old_crtc_fb = s_crtc_fb;
    /* 第一遍只校验，全部合法才落盘（atomic 必须是全成功或全不变）。 */
    unsigned k = 0;
    for (unsigned i = 0; i < a.count_objs; i++) {
        for (unsigned j = 0; j < nprops[i]; j++, k++) {
            const int rc = prop_apply_locked(objs[i], props[k], values[k], false);
            if (rc != 0) {
                return rc;
            }
        }
    }
    if (test_only) {
        return 0;
    }
    k = 0;
    for (unsigned i = 0; i < a.count_objs; i++) {
        for (unsigned j = 0; j < nprops[i]; j++, k++) {
            const int rc = prop_apply_locked(objs[i], props[k], values[k], true);
            if (rc != 0) {
                return rc;
            }
        }
    }
    /* flip-complete 只在真的换了扫描输出缓冲时投递：TEST_ONLY 不落盘，
     * 也不该产生完成事件；FB_ID 未变（或未指定）同理。 */
    if ((a.flags & kPageFlipEvent) != 0 && (a.flags & kAtomicTestOnly) == 0) {
        unsigned target_fb = s_crtc_fb;
        bool has_fb = false;
        unsigned kk = 0;
        for (unsigned i = 0; i < a.count_objs; i++) {
            for (unsigned j = 0; j < nprops[i]; j++, kk++) {
                if (objs[i] == kPlaneId && props[kk] == PROP_PLANE_FB_ID) {
                    target_fb = static_cast<unsigned>(values[kk]);
                    has_fb = true;
                }
            }
        }
        if (has_fb && target_fb != 0 && target_fb != old_crtc_fb) {
            event_push_locked(token, kEventFlipComplete, vblank_now(),
                              a.user_data);
        }
    }
    return 0;
}

/* ioctl 入口侧包装：先把请求从用户内存拷进栈（预检失败 -EFAULT），再走本体。 */
int atomic_commit_locked(const ModeAtomic& a, uint64_t token, bool test_only) {
    if (a.count_objs == 0 || a.count_objs > 8) {
        return -kErrInval;
    }
    uint32_t objs[8];
    uint32_t nprops[8];
    if (!copy_in(objs, a.objs_ptr, sizeof(uint32_t) * a.count_objs) ||
        !copy_in(nprops, a.count_props_ptr, sizeof(uint32_t) * a.count_objs)) {
        return -kErrFault;
    }
    unsigned total = 0;
    for (unsigned i = 0; i < a.count_objs; i++) {
        if (nprops[i] > 16) {
            return -kErrInval;
        }
        total += nprops[i];
    }
    if (total == 0 || total > 32) {
        return -kErrInval;
    }
    uint32_t props[32];
    uint64_t values[32];
    if (!copy_in(props, a.props_ptr, sizeof(uint32_t) * total) ||
        !copy_in(values, a.prop_values_ptr, sizeof(uint64_t) * total)) {
        return -kErrFault;
    }
    return atomic_apply_locked(a, objs, nprops, props, values, token, test_only);
}

} // namespace

/* ---- 初始化与查询 ---- */

void init() {
    Guard guard;
    s_backend = BACKEND_NONE;
    s_crtc_fb = 0;
    for (unsigned i = 0; i < kMaxDumbs; i++) {
        s_dumbs[i].used = false;
    }
    for (unsigned i = 0; i < kMaxFbs; i++) {
        s_fbs[i].used = false;
    }
    for (unsigned i = 0; i < kMaxMappings; i++) {
        s_mappings[i].used = false;
    }
    for (unsigned i = 0; i < kMaxFlinkNames; i++) {
        s_flinks[i].used = false;
        s_flinks[i].handle = 0;
    }
    for (unsigned i = 0; i < kMaxBlobs; i++) {
        s_blobs[i].used = false;
        s_blobs[i].len = 0;
    }
    for (unsigned i = 0; i < kMaxEventClients; i++) {
        s_clients[i].used = false;
        s_clients[i].token = 0;
        s_clients[i].open_seq = 0;
        s_clients[i].head = 0;
        s_clients[i].count = 0;
    }
    s_open_seq = 0;
    s_crtc_mode_blob = 0;
    memset(&s_plane, 0, sizeof(s_plane));

    if (virtio::gpu_drm_ready()) {
        s_width = 1024;
        s_height = 768;
        (void)virtio::gpu_drm_display_mode(&s_width, &s_height);
        s_backend = BACKEND_VIRTIO;
    } else {
        const fb::Info* info = fb::info();
        if (fb::present() && info != nullptr && info->depth == 32) {
            s_width = info->width;
            s_height = info->height;
            s_backend = BACKEND_FBCON;
        }
    }

    if (s_backend != BACKEND_NONE) {
        /* MAP_DUMB 伪 offset 的盐：boot 时间熵（非密码学）。 */
        s_tag = static_cast<unsigned>(time::timer_ticks() ^
                                      reinterpret_cast<uint64_t>(&s_dumbs)) &
                0xFFFFu;
        serial_write_str("[drm] backend=");
        serial_write_str(s_backend == BACKEND_VIRTIO ? "virtio-gpu" : "fbcon");
        serial_write_str(" mode=");
        serial_write_dec(s_width);
        serial_write_str("x");
        serial_write_dec(s_height);
        serial_write_str("\r\n");
    }
}

bool present() {
    Guard guard;
    return s_backend != BACKEND_NONE;
}

/* ---- mmap 钩子（uspace.cpp 调用）---- */

extern "C" int wenkernel_drm_mmap_resolve(unsigned long long fd,
                                      unsigned long long offset,
                                      unsigned long long len,
                                      unsigned long long vaddr,
                                      unsigned long long* out_phys) {
    (void)fd; /* 伪 offset 路径不校验 fd 归属（docs/drm.md §4）。 */
    if (out_phys == nullptr || len == 0) {
        return -kErrInval;
    }
    const uint64_t magic = offset >> 44;
    unsigned tag = 0;
    unsigned handle = 0;
    bool token_path = false;
    if (magic == 0xD1B) {
        tag = static_cast<unsigned>((offset >> 28) & 0xFFFF);
        handle = static_cast<unsigned>((offset >> 12) & 0xFFFF);
        token_path = true;
    } else if (offset == 0) {
        /* M11.2 续：dma-buf fd 的 mmap 用 offset 0（Linux 语义），句柄由
         * fd 表反查；不是 dma-buf fd 就交回常规文件映射路径。 */
        const int h = wenkernel_vfs_dmabuf_handle(static_cast<int>(fd));
        if (h <= 0) {
            return 0;
        }
        handle = static_cast<unsigned>(h);
    } else {
        return 0; /* 不是 DRM token，交回常规 mmap 路径 */
    }
    Guard guard;
    if (token_path && tag != s_tag) {
        return -kErrInval;
    }
    const int di = find_dumb(handle);
    if (di < 0) {
        return -kErrNoent;
    }
    Dumb& d = s_dumbs[di];
    if (d.destroy_pending || d.refs <= 0) {
        return -kErrNoent; /* 句柄已撤：不得再挂新映射 */
    }
    /* 一个对象同时只允许一个映射（Linux 允许多次 mmap 到不同 vaddr，这里
     * 收窄）：记账表按 vaddr 记窗口，同一批 DMA 页有两条记录时，解除其中
     * 一条就会把另一条还在用的页放走。重复映射返 -EBUSY。 */
    if (d.mapped) {
        return -kErrBusy;
    }
    if (len > ((d.dma.size + 0xFFFULL) & ~0xFFFULL)) {
        return -kErrInval;
    }
    unsigned slot = kMaxMappings;
    for (unsigned i = 0; i < kMaxMappings; i++) {
        if (!s_mappings[i].used) {
            slot = i;
            break;
        }
    }
    if (slot == kMaxMappings) {
        return -kErrBusy;
    }
    d.mapped = true;
    /* 映射占一份 GEM 引用：映射期间 destroy 必返 -EBUSY；引用归零而映射还在
     * 时对象也不释放（dumb_put_locked 的条件），munmap 时再由下面重算段归还。 */
    d.refs++;
    s_mappings[slot].used = true;
    s_mappings[slot].vaddr = vaddr;
    s_mappings[slot].len = len;
    s_mappings[slot].handle = handle;
    *out_phys = d.dma.phys;
    return 1;
}

extern "C" int wenkernel_drm_mapped_page(unsigned long long vaddr) {
    Guard guard;
    for (unsigned i = 0; i < kMaxMappings; i++) {
        if (s_mappings[i].used && vaddr >= s_mappings[i].vaddr &&
            vaddr < s_mappings[i].vaddr + s_mappings[i].len) {
            return 1;
        }
    }
    return 0;
}

extern "C" void wenkernel_drm_munmap_range(unsigned long long vaddr,
                                       unsigned long long len) {
    if (len == 0) {
        return;
    }
    Guard guard;
    for (unsigned i = 0; i < kMaxMappings; i++) {
        if (!s_mappings[i].used) {
            continue;
        }
        const uint64_t a = s_mappings[i].vaddr;
        const uint64_t b = a + s_mappings[i].len;
        if (!(a < vaddr + len && vaddr < b)) {
            continue;
        }
        /* 部分解除：把区间从记录里切掉、余下两侧另立记录（最多 +1）。
         * 表满切不开时保守整段保留——dumb 一直 EBUSY 拒 destroy，
         * 宁可泄漏映射记录也不放走仍映射在用户页表里的 DMA 页。 */
        uint64_t p_start[2];
        uint64_t p_len[2];
        unsigned np = 0;
        if (a < vaddr) {
            p_start[np] = a;
            p_len[np] = vaddr - a;
            np++;
        }
        if (vaddr + len < b) {
            p_start[np] = vaddr + len;
            p_len[np] = b - (vaddr + len);
            np++;
        }
        if (np == 0) {
            s_mappings[i].used = false;
            continue;
        }
        unsigned free_slots = 0;
        for (unsigned j = 0; j < kMaxMappings; j++) {
            if (j != i && !s_mappings[j].used) {
                free_slots++;
            }
        }
        if (free_slots + 1 < np) {
            continue; /* 切不开：保守保留整段记录 */
        }
        const unsigned handle = s_mappings[i].handle;
        s_mappings[i].vaddr = p_start[0];
        s_mappings[i].len = p_len[0];
        if (np == 2) {
            for (unsigned j = 0; j < kMaxMappings; j++) {
                if (!s_mappings[j].used) {
                    s_mappings[j].used = true;
                    s_mappings[j].vaddr = p_start[1];
                    s_mappings[j].len = p_len[1];
                    s_mappings[j].handle = handle;
                    break;
                }
            }
        }
    }
    /* dumb.mapped 以映射记录表为准重算（destroy 的 -EBUSY 闸门）。 */
    for (unsigned i = 0; i < kMaxDumbs; i++) {
        if (!s_dumbs[i].used) {
            continue;
        }
        const unsigned handle = i + 1;
        bool referenced = false;
        for (unsigned j = 0; j < kMaxMappings; j++) {
            if (s_mappings[j].used && s_mappings[j].handle == handle) {
                referenced = true;
                break;
            }
        }
        const bool was_mapped = s_dumbs[i].mapped;
        s_dumbs[i].mapped = referenced;
        /* 只有「映射真的消失」才归还映射占的那一份引用；本段对整张表重算，
         * 与本次 munmap 无关的对象若早已归还句柄（destroy_pending）不该被再减。 */
        if (was_mapped && !referenced && s_dumbs[i].refs > 0) {
            s_dumbs[i].refs--;
        }
        if (!referenced && s_dumbs[i].refs == 0) {
            /* M11.2 续：所有引用（句柄/flink/dma-buf）早已归还、映射刚解除，
             * 这时才真正释放 DMA 页与宿主资源。 */
            dumb_free_locked(static_cast<int>(i));
        }
    }
}

/* ---- ioctl 分派 ---- */

extern "C" long long wenkernel_drm_ioctl(int fd, unsigned int req,
                                     unsigned long long arg,
                                     unsigned long long seq) {
    if (s_backend == BACKEND_NONE) {
        return -kErrOpNotSupp;
    }

    const uint64_t uarg = static_cast<uint64_t>(arg);
    /* M11.2 续：本打开文件描述的事件队列 token（vblank/flip-complete 与
     * atomic 事件都投给发起 ioctl 的那个 fd，不是设备级队列）。 */
    const uint64_t token = wenkernel_vfs_file_token(fd);
    /* M11.2 续：seq 是 open 时记下的客户端序号。事件槽按 token 复用，序号
     * 对不上说明这条描述已关闭、槽已换主人：不能再按别人的队列/状态办事
     * （与 vfs 的 read/poll 复验同一条规矩）。seq == 0 = 调用方不校验，
     * 仅限内核自测。 */
    if (seq != 0) {
        const uint64_t cur = wenkernel_drm_client_seq(token);
        if (cur == 0 || cur != seq) {
            return -kErrBadf;
        }
    }
    switch (req) {
    case 0xC0406400u: { /* DRM_IOCTL_VERSION */
        DrmVersion v;
        if (!copy_in(&v, uarg, sizeof(v))) {
            return -kErrFault;
        }
        v.major = 1;
        v.minor = 0;
        v.patch = 0;
        const char name[16] = "wenkernel";
        const char date[5] = "2026";
        const char desc[24] = "WenKernel KMS-lite";
        if (!copy_out(v.name, name, v.name_len < sizeof(name) ? v.name_len : sizeof(name)) ||
            !copy_out(v.date, date, v.date_len < sizeof(date) ? v.date_len : sizeof(date)) ||
            !copy_out(v.desc, desc, v.desc_len < sizeof(desc) ? v.desc_len : sizeof(desc))) {
            return -kErrFault;
        }
        v.name_len = sizeof(name) - 1;
        v.date_len = sizeof(date) - 1;
        v.desc_len = sizeof(desc) - 1;
        if (!copy_out(uarg, &v, sizeof(v))) {
            return -kErrFault;
        }
        return 0;
    }
    case 0x80046402u: { /* DRM_IOCTL_GET_MAGIC */
        uint32_t magic = 1;
        if (!copy_out(uarg, &magic, sizeof(magic))) {
            return -kErrFault;
        }
        return 0;
    }
    case 0xC0106407u: { /* DRM_IOCTL_SET_VERSION */
        char buf[16];
        if (!copy_in(buf, uarg, sizeof(buf))) {
            return -kErrFault;
        }
        return 0;
    }
    case 0x4010640Du: { /* DRM_IOCTL_SET_CLIENT_CAP（IOW，64 位号值） */
        DrmSetClientCap cap;
        if (!copy_in(&cap, uarg, sizeof(cap))) {
            return -kErrFault;
        }
        /* 1 = STEREO_3D、2 = UNIVERSAL_PLANES、3 = ATOMIC：M11.2 续起全部
         * 接受（plane 资源、property 与 MODE_ATOMIC 均已实现），value 只能
         * 是 0/1。之前 2/3 回 -EOPNOTSUPP 会让 libdrm 客户端退化成
         * legacy SetCrtc 路径。
         * 之前号值写成 0xC0106409（不存在的号），客户端能力设置实际全被
         * 落进 default -EINVAL，且把 stereo 的 value==0 当唯一合法值。 */
        if (cap.capability >= 1 && cap.capability <= 3) {
            return cap.value <= 1 ? 0 : -kErrInval;
        }
        return -kErrInval;
    }
    case 0xC010640Cu: { /* DRM_IOCTL_GET_CAP */
        DrmGetCap cap;
        if (!copy_in(&cap, uarg, sizeof(cap))) {
            return -kErrFault;
        }
        uint64_t value = 0;
        switch (cap.capability) {
        case 1: value = 1; break;  /* DUMB_BUFFER */
        case 2: value = 1; break;  /* VBLANK（M11.2 续：WAIT_VBLANK 已实现） */
        case 3: value = 32; break; /* DUMB_PREFERRED_DEPTH */
        case 4: value = 0; break;  /* DUMB_PREFER_SHADOW */
        case 5: value = 1; break;  /* PRIME（M11.2 续：dma-buf 句柄/事件） */
        case 6: value = 1; break;  /* TIMESTAMP_MONOTONIC */
        case 8: value = 64; break; /* CURSOR_WIDTH（Linux 值 8，不是 9） */
        case 9: value = 64; break; /* CURSOR_HEIGHT（Linux 值 9，不是 10） */
        case 0x10: value = 0; break; /* ADDFB2_MODIFIERS：不支持 modifier */
        default: return -kErrInval;
        }
        cap.value = value;
        if (!copy_out(uarg, &cap, sizeof(cap))) {
            return -kErrFault;
        }
        return 0;
    }
    case 0x40046411u: { /* DRM_IOCTL_AUTH_MAGIC */
        return 0;
    }
    case 0x641Eu: { /* DRM_IOCTL_SET_MASTER */
        return 0;
    }
    case 0x641Fu: { /* DRM_IOCTL_DROP_MASTER */
        return 0;
    }
    case 0xC04064A0u: { /* DRM_IOCTL_MODE_GETRESOURCES */
        DrmCardRes res;
        if (!copy_in(&res, uarg, sizeof(res))) {
            return -kErrFault;
        }
        Guard guard;
        uint32_t fb_ids[kMaxFbs];
        unsigned num_fbs = 0;
        for (unsigned i = 0; i < kMaxFbs; i++) {
            if (s_fbs[i].used) {
                fb_ids[num_fbs++] = kFbIdBase + i;
            }
        }
        const uint32_t crtcs[1] = {kCrtcId};
        const uint32_t connectors[1] = {kConnectorId};
        const uint32_t encoders[1] = {kEncoderId};
        const uint32_t n_fbs = num_fbs < res.count_fbs ? num_fbs : res.count_fbs;
        if (res.fb_id_ptr != 0 && n_fbs > 0 &&
            !copy_out(res.fb_id_ptr, fb_ids, sizeof(uint32_t) * n_fbs)) {
            return -kErrFault;
        }
        if (res.crtc_id_ptr != 0 && res.count_crtcs > 0 &&
            !copy_out(res.crtc_id_ptr, crtcs, sizeof(uint32_t) * 1)) {
            return -kErrFault;
        }
        if (res.connector_id_ptr != 0 && res.count_connectors > 0 &&
            !copy_out(res.connector_id_ptr, connectors, sizeof(uint32_t) * 1)) {
            return -kErrFault;
        }
        if (res.encoder_id_ptr != 0 && res.count_encoders > 0 &&
            !copy_out(res.encoder_id_ptr, encoders, sizeof(uint32_t) * 1)) {
            return -kErrFault;
        }
        res.count_fbs = num_fbs;
        res.count_crtcs = 1;
        res.count_connectors = 1;
        res.count_encoders = 1;
        res.min_width = 1;
        res.max_width = 8192;
        res.min_height = 1;
        res.max_height = 8192;
        if (!copy_out(uarg, &res, sizeof(res))) {
            return -kErrFault;
        }
        return 0;
    }
    case 0xC06864A1u: { /* DRM_IOCTL_MODE_GETCRTC */
        ModeCrtc c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        Guard guard;
        memset(&c, 0, sizeof(c));
        c.crtc_id = kCrtcId;
        c.fb_id = s_crtc_fb;
        c.x = 0;
        c.y = 0;
        c.gamma_size = 0;
        c.mode_valid = s_crtc_fb != 0 ? 1u : 0u;
        fill_modeinfo(&c.mode);
        if (!copy_out(uarg, &c, sizeof(c))) {
            return -kErrFault;
        }
        return 0;
    }
    case 0xC06864A2u: { /* DRM_IOCTL_MODE_SETCRTC */
        ModeCrtc c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        Guard guard;
        return setcrtc_core(c.crtc_id, c.fb_id, c.x, c.y,
                            c.mode_valid != 0 ? &c.mode : nullptr);
    }
    case 0xC01464A6u: { /* DRM_IOCTL_MODE_GETENCODER */
        ModeGetEncoder e;
        if (!copy_in(&e, uarg, sizeof(e))) {
            return -kErrFault;
        }
        if (e.encoder_id != kEncoderId) {
            return -kErrNoent;
        }
        Guard guard;
        e.encoder_type = 5; /* DRM_MODE_ENCODER_VIRTUAL */
        e.crtc_id = s_crtc_fb != 0 ? kCrtcId : 0;
        e.possible_crtcs = 1;
        e.possible_clones = 0;
        if (!copy_out(uarg, &e, sizeof(e))) {
            return -kErrFault;
        }
        return 0;
    }
    case 0xC05064A7u: { /* DRM_IOCTL_MODE_GETCONNECTOR */
        ModeGetConnector c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        if (c.connector_id != 0 && c.connector_id != kConnectorId) {
            return -kErrNoent;
        }
        Guard guard;
        const uint32_t encoders[1] = {kEncoderId};
        const uint32_t n_enc = c.count_encoders < 1 ? c.count_encoders : 1;
        if (c.encoders_ptr != 0 && n_enc > 0 &&
            !copy_out(c.encoders_ptr, encoders, sizeof(uint32_t) * n_enc)) {
            return -kErrFault;
        }
        const uint32_t n_modes = c.count_modes < 1 ? c.count_modes : 1;
        if (c.modes_ptr != 0 && n_modes > 0) {
            ModeInfo mi;
            fill_modeinfo(&mi);
            if (!copy_out(c.modes_ptr, &mi, sizeof(mi))) {
                return -kErrFault;
            }
        }
        c.connector_id = kConnectorId;
        c.connector_type = 15; /* DRM_MODE_CONNECTOR_VIRTUAL */
        c.connector_type_id = 0;
        c.connection = 1; /* connected */
        c.mm_width = 0;
        c.mm_height = 0;
        c.subpixel = 0; /* unknown */
        c.encoder_id = kEncoderId;
        c.count_encoders = 1;
        c.count_modes = 1;
        c.count_props = 0;
        if (!copy_out(uarg, &c, sizeof(c))) {
            return -kErrFault;
        }
        return 0;
    }
    case 0xC01C64AEu: { /* DRM_IOCTL_MODE_ADDFB */
        ModeFbCmd c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        Guard guard;
        const int fb = addfb_core(c.handle, c.width, c.height, c.pitch,
                                  kDrmFormatXrgb8888);
        if (fb < 0) {
            return fb;
        }
        c.fb_id = static_cast<uint32_t>(fb);
        if (!copy_out(uarg, &c, sizeof(c))) {
            (void)rmfb_core(c.fb_id);
            return -kErrFault;
        }
        return 0;
    }
    case 0xC06864B8u: { /* DRM_IOCTL_MODE_ADDFB2 */
        ModeFbCmd2 c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        if (c.modifier[0] != 0) {
            return -kErrInval; /* 不支持 modifier */
        }
        /* 单平面 dumb 后端：多平面句柄/偏移一律拒绝（否则会被静默忽略）。 */
        if (c.handles[1] != 0 || c.handles[2] != 0 || c.handles[3] != 0 ||
            c.offsets[1] != 0 || c.offsets[2] != 0 || c.offsets[3] != 0) {
            return -kErrInval;
        }
        Guard guard;
        const int fb = addfb_core(c.handles[0], c.width, c.height,
                                  c.pitches[0], c.pixel_format);
        if (fb < 0) {
            return fb;
        }
        c.fb_id = static_cast<uint32_t>(fb);
        if (!copy_out(uarg, &c, sizeof(c))) {
            (void)rmfb_core(c.fb_id);
            return -kErrFault;
        }
        return 0;
    }
    case 0xC00464AFu: { /* DRM_IOCTL_MODE_RMFB */
        ModeDestroyDumb c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        Guard guard;
        return rmfb_core(c.handle /* 借结构位传 fb_id */);
    }
    case 0xC01864B0u: { /* DRM_IOCTL_MODE_PAGE_FLIP */
        ModeCrtcPageFlip c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        Guard guard;
        return pageflip_core(c.crtc_id, c.fb_id, c.flags, token, c.user_data);
    }
    case 0xC01864B1u: { /* DRM_IOCTL_MODE_DIRTYFB */
        ModeFbDirty c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        if (c.num_clips > 16) {
            return -kErrInval;
        }
        /* clips 数组只作计数上限；后端一律整幅 present（docs/drm.md §2）。 */
        Guard guard;
        const int fi = find_fb(c.fb_id);
        if (fi < 0) {
            return -kErrNoent;
        }
        const int rc = present_fb_locked(c.fb_id);
        return rc;
    }
    case 0xC02064B2u: { /* DRM_IOCTL_MODE_CREATE_DUMB */
        ModeCreateDumb c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        Guard guard;
        const int rc = create_dumb_core(c.width, c.height, c.bpp, c.flags,
                                        &c.handle, &c.pitch, &c.size);
        if (rc != 0) {
            return rc;
        }
        if (!copy_out(uarg, &c, sizeof(c))) {
            (void)destroy_dumb_core(c.handle);
            return -kErrFault;
        }
        return 0;
    }
    case 0xC01064B3u: { /* DRM_IOCTL_MODE_MAP_DUMB */
        ModeMapDumb c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        Guard guard;
        if (find_dumb(c.handle) < 0) {
            return -kErrNoent;
        }
        c.offset = map_token(c.handle);
        if (!copy_out(uarg, &c, sizeof(c))) {
            return -kErrFault;
        }
        return 0;
    }
    case 0xC00464B4u: { /* DRM_IOCTL_MODE_DESTROY_DUMB */
        ModeDestroyDumb c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        Guard guard;
        return destroy_dumb_core(c.handle);
    }
    /* ---- M23：GBM 需要的 GEM_CREATE / GEM_MMAP ---- */
    case 0xC0086400u: { /* DRM_IOCTL_GEM_CREATE */
        GemCreate c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        if (c.size == 0 || c.size > kMaxDumbBytes) {
            return -kErrInval;
        }
        /* dumb 核心固定 bpp=32：用 (size+3)/4 列 × 1 行凑出 >= size 的缓冲。 */
        const unsigned width = (c.size + 3u) / 4u;
        unsigned pitch = 0;
        uint64_t actual = 0;
        Guard guard;
        const int rc = create_dumb_core(width, 1, 32, 0, &c.handle, &pitch, &actual);
        if (rc != 0) {
            return rc;
        }
        if (!copy_out(uarg, &c, sizeof(c))) {
            (void)destroy_dumb_core(c.handle);
            return -kErrFault;
        }
        return 0;
    }
    case 0xC0106411u: { /* DRM_IOCTL_GEM_MMAP */
        GemMmap c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        Guard guard;
        if (find_dumb(c.handle) < 0) {
            return -kErrNoent;
        }
        c.offset = map_token(c.handle);
        if (!copy_out(uarg, &c, sizeof(c))) {
            return -kErrFault;
        }
        return 0;
    }
    /* ---- M11.2 续：GEM 句柄面 ---- */
    case 0x40086409u: { /* DRM_IOCTL_GEM_CLOSE */
        GemClose c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        Guard guard;
        const int di = find_dumb(c.handle);
        if (di < 0) {
            return -kErrNoent;
        }
        dumb_put_locked(di);
        return 0;
    }
    case 0xC008640Au: { /* DRM_IOCTL_GEM_FLINK */
        GemFlink c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        Guard guard;
        const int di = find_dumb(c.handle);
        if (di < 0) {
            return -kErrNoent;
        }
        if (s_dumbs[di].flink != 0) {
            c.name = s_dumbs[di].flink; /* 同一句柄重复导出返回同一个名字 */
        } else {
            unsigned slot = kMaxFlinkNames;
            for (unsigned i = 0; i < kMaxFlinkNames; i++) {
                if (!s_flinks[i].used) {
                    slot = i;
                    break;
                }
            }
            if (slot == kMaxFlinkNames) {
                return -kErrBusy;
            }
            s_flinks[slot].used = true;
            s_flinks[slot].handle = c.handle;
            s_dumbs[di].flink = slot + 1;
            s_dumbs[di].refs++; /* 名字持有一份引用，直到对象释放 */
            c.name = slot + 1;
        }
        if (!copy_out(uarg, &c, sizeof(c))) {
            return -kErrFault;
        }
        return 0;
    }
    case 0xC010640Bu: { /* DRM_IOCTL_GEM_OPEN */
        GemOpen c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        Guard guard;
        if (c.name == 0 || c.name > kMaxFlinkNames || !s_flinks[c.name - 1].used) {
            return -kErrNoent;
        }
        const unsigned handle = s_flinks[c.name - 1].handle;
        const int di = find_dumb(handle);
        if (di < 0) {
            return -kErrNoent;
        }
        s_dumbs[di].refs++; /* 新句柄引用（本实现复用同一句柄号，记偏差） */
        c.handle = handle;
        c.size = (s_dumbs[di].dma.size + 0xFFFULL) & ~0xFFFULL;
        if (!copy_out(uarg, &c, sizeof(c))) {
            return -kErrFault;
        }
        return 0;
    }
    /* ---- M11.2 续：PRIME / dma-buf ---- */
    case 0xC00C642Du: { /* DRM_IOCTL_PRIME_HANDLE_TO_FD */
        PrimeHandle c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        Guard guard;
        const int di = find_dumb(c.handle);
        if (di < 0) {
            return -kErrNoent;
        }
        s_dumbs[di].refs++; /* dma-buf fd 持有引用，关闭时归还 */
        const int nfd = wenkernel_vfs_alloc_dmabuf_fd(static_cast<int>(c.handle));
        if (nfd < 0) {
            dumb_put_locked(di);
            return nfd;
        }
        c.fd = nfd;
        if (!copy_out(uarg, &c, sizeof(c))) {
            return -kErrFault;
        }
        return 0;
    }
    case 0xC00C642Eu: { /* DRM_IOCTL_PRIME_FD_TO_HANDLE */
        PrimeHandle c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        const int h = wenkernel_vfs_dmabuf_handle(c.fd);
        if (h <= 0) {
            return -kErrInval;
        }
        Guard guard;
        const int di = find_dumb(static_cast<unsigned>(h));
        if (di < 0) {
            return -kErrNoent;
        }
        s_dumbs[di].refs++;
        c.handle = static_cast<uint32_t>(h);
        if (!copy_out(uarg, &c, sizeof(c))) {
            return -kErrFault;
        }
        return 0;
    }
    /* ---- M11.2 续：vblank ---- */
    case 0xC018643Au: { /* DRM_IOCTL_WAIT_VBLANK（union 共 24B，号值是 0xC018 不是 0xC010） */
        WaitVblank vb;
        if (!copy_in(&vb, uarg, sizeof(vb))) {
            return -kErrFault;
        }
        const uint32_t type = vb.request.type;
        const uint32_t flags = type & 0xFFFF0000u;
        if ((flags & ~(0x4000000u /*EVENT*/ | 0x8000000u /*FLIP*/ |
                       0x10000000u /*NEXTONMISS*/)) != 0) {
            return -kErrInval; /* SIGNAL / SECONDARY / 未知位不支持 */
        }
        const bool relative = (type & 0x1u) != 0; /* DRM_VBLANK_RELATIVE */
        const bool want_event = (flags & 0x4000000u) != 0;
        unsigned cur = 0;
        {
            Guard guard;
            cur = vblank_now();
            if (want_event) {
                /* 事件模式下 Linux 立刻返回，完成时投递 drm_event_vblank。 */
                const unsigned target = relative ? cur + vb.request.sequence
                                                 : vb.request.sequence;
                event_push_locked(token, kEventVblank, target, vb.request.signal);
                return 0;
            }
        }
        const unsigned target = relative ? cur + vb.request.sequence
                                         : vb.request.sequence;
        /* 无真实 vblank 中断：以 hlt 睡到下一个定时器滴答，最多等 50ms 后
         * 按当前计数返回（宁可早返回也不让 syscall 卡住）。 */
        if (target > cur) {
            const uint64_t hz = time::timer_frequency();
            const uint64_t span = hz == 0 ? 1 : hz / 20ull;
            const uint64_t deadline = time::timer_ticks() + (span == 0 ? 1 : span);
            for (;;) {
                unsigned now = 0;
                {
                    Guard guard;
                    now = vblank_now();
                }
                if (now >= target || time::timer_ticks() >= deadline) {
                    break;
                }
                __asm__ volatile("sti; hlt; cli" ::: "memory");
            }
        }
        {
            Guard guard;
            const unsigned now = vblank_now();
            const uint64_t hz = time::timer_frequency();
            const uint64_t ms = hz == 0 ? 0 : time::timer_ticks() * 1000ull / hz;
            vb.reply.type = type;
            vb.reply.sequence = now;
            vb.reply.tval_sec = static_cast<int64_t>(ms / 1000ull);
            vb.reply.tval_usec = static_cast<int64_t>((ms % 1000ull) * 1000ull);
        }
        if (!copy_out(uarg, &vb, sizeof(vb))) {
            return -kErrFault;
        }
        return 0;
    }
    /* ---- M11.2 续：plane / property / blob / atomic ---- */
    case 0xC00C64B5u: { /* DRM_IOCTL_MODE_GETPLANERESOURCES */
        ModeGetPlaneRes c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        if (c.plane_id_ptr != 0 && c.count_planes > 0) {
            const uint32_t id = kPlaneId;
            if (!copy_out(c.plane_id_ptr, &id, sizeof(id))) {
                return -kErrFault;
            }
        }
        c.count_planes = 1;
        if (!copy_out(uarg, &c, sizeof(c))) {
            return -kErrFault;
        }
        return 0;
    }
    case 0xC02064B6u: { /* DRM_IOCTL_MODE_GETPLANE */
        ModeGetPlane c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        if (c.plane_id != kPlaneId) {
            return -kErrNoent;
        }
        const uint32_t formats[2] = {kDrmFormatXrgb8888, kDrmFormatArgb8888};
        const uint32_t n = c.count_format_types < 2 ? c.count_format_types : 2u;
        if (c.format_type_ptr != 0 && n > 0 &&
            !copy_out(c.format_type_ptr, formats, sizeof(uint32_t) * n)) {
            return -kErrFault;
        }
        Guard guard;
        c.crtc_id = s_plane.crtc_id;
        c.fb_id = s_plane.fb_id;
        c.possible_crtcs = 1;
        c.gamma_size = 0;
        c.count_format_types = 2;
        if (!copy_out(uarg, &c, sizeof(c))) {
            return -kErrFault;
        }
        return 0;
    }
    case 0xC03064B7u: { /* DRM_IOCTL_MODE_SETPLANE */
        ModeSetPlane c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        if (c.plane_id != kPlaneId) {
            return -kErrNoent;
        }
        if (c.flags != 0) {
            return -kErrInval;
        }
        Guard guard;
        /* 与 Linux 一致：SETPLANE 等价于一次性写这些 plane 属性。矩形/源尺寸
         * 先落（后端整幅呈现，只记录），FB_ID 最后写（触发呈现）。 */
        int rc = prop_apply_locked(kPlaneId, PROP_CRTC_ID, c.crtc_id, true);
        if (rc == 0) rc = prop_apply_locked(kPlaneId, PROP_PLANE_CRTC_X,
                                           static_cast<uint32_t>(c.crtc_x), true);
        if (rc == 0) rc = prop_apply_locked(kPlaneId, PROP_PLANE_CRTC_Y,
                                           static_cast<uint32_t>(c.crtc_y), true);
        if (rc == 0) rc = prop_apply_locked(kPlaneId, PROP_PLANE_CRTC_W, c.crtc_w, true);
        if (rc == 0) rc = prop_apply_locked(kPlaneId, PROP_PLANE_CRTC_H, c.crtc_h, true);
        if (rc == 0) rc = prop_apply_locked(kPlaneId, PROP_PLANE_SRC_X, c.src_x, true);
        if (rc == 0) rc = prop_apply_locked(kPlaneId, PROP_PLANE_SRC_Y, c.src_y, true);
        if (rc == 0) rc = prop_apply_locked(kPlaneId, PROP_PLANE_SRC_W, c.src_w, true);
        if (rc == 0) rc = prop_apply_locked(kPlaneId, PROP_PLANE_SRC_H, c.src_h, true);
        if (rc == 0) rc = prop_apply_locked(kPlaneId, PROP_PLANE_FB_ID, c.fb_id, true);
        return rc;
    }
    case 0xC01C64B9u: { /* DRM_IOCTL_MODE_OBJ_GETPROPERTIES */
        ModeObjGetProperties c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        Guard guard;
        unsigned ids[16];
        const unsigned n = prop_ids_for(c.obj_id, ids, 16);
        if (n == 0) {
            return -kErrNoent;
        }
        const unsigned out_n = c.count_props < n ? c.count_props : n;
        uint32_t props[16];
        uint64_t values[16];
        for (unsigned i = 0; i < out_n; i++) {
            props[i] = ids[i];
            values[i] = prop_get_locked(c.obj_id, ids[i]);
        }
        /* 先写值再写 id（两者都是独立数组，任一处失败按 EFAULT 处理）。 */
        if (c.props_ptr != 0 && out_n > 0 &&
            !copy_out(c.props_ptr, props, sizeof(uint32_t) * out_n)) {
            return -kErrFault;
        }
        if (c.prop_values_ptr != 0 && out_n > 0 &&
            !copy_out(c.prop_values_ptr, values, sizeof(uint64_t) * out_n)) {
            return -kErrFault;
        }
        c.count_props = n;
        if (!copy_out(uarg, &c, sizeof(c))) {
            return -kErrFault;
        }
        return 0;
    }
    case 0x401064BAu: { /* DRM_IOCTL_MODE_OBJ_SETPROPERTY */
        ModeObjSetProperty c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        Guard guard;
        return prop_apply_locked(c.obj_id, c.prop_id, c.prop_value, true);
    }
    case 0xC04064AAu: { /* DRM_IOCTL_MODE_GETPROPERTY */
        ModeGetProperty c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        if (prop_name(c.prop_id)[0] == '\0') {
            return -kErrNoent;
        }
        memset(c.name, 0, sizeof(c.name));
        const char* nm = prop_name(c.prop_id);
        for (unsigned i = 0; i < sizeof(c.name) - 1 && nm[i] != '\0'; i++) {
            c.name[i] = nm[i];
        }
        c.flags = prop_flags(c.prop_id);
        c.count_values = 0;
        c.count_enum_blobs = 0;
        /* 无枚举属性：values_ptr/enum_blob_ptr 系列留空，客户端按 count 处理。 */
        if (!copy_out(uarg, &c, sizeof(c))) {
            return -kErrFault;
        }
        return 0;
    }
    case 0xC01064BDu: { /* DRM_IOCTL_MODE_CREATEPROPBLOB */
        ModeCreateBlob c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        if (c.length == 0 || c.length > kBlobMax) {
            return -kErrInval;
        }
        unsigned char tmp[kBlobMax];
        if (!copy_in(tmp, c.data, c.length)) {
            return -kErrFault;
        }
        Guard guard;
        const int id = blob_create_locked(tmp, c.length);
        if (id < 0) {
            return id;
        }
        c.blob_id = static_cast<uint32_t>(id);
        if (!copy_out(uarg, &c, sizeof(c))) {
            return -kErrFault;
        }
        return 0;
    }
    case 0xC01064ACu: { /* DRM_IOCTL_MODE_GETPROPBLOB */
        ModeGetPropertyBlob c;
        if (!copy_in(&c, uarg, sizeof(c))) {
            return -kErrFault;
        }
        Guard guard;
        const int bi = blob_find(c.blob_id);
        if (bi < 0) {
            return -kErrNoent;
        }
        if (c.length != 0 && c.data != 0 &&
            !copy_out(c.data, s_blobs[bi].data, s_blobs[bi].len)) {
            return -kErrFault;
        }
        c.length = s_blobs[bi].len;
        if (!copy_out(uarg, &c, sizeof(c))) {
            return -kErrFault;
        }
        return 0;
    }
    case 0x400464BEu: { /* DRM_IOCTL_MODE_DESTROYPROPBLOB */
        const uint32_t blob_id = static_cast<uint32_t>(uarg);
        Guard guard;
        const int bi = blob_find(blob_id);
        if (bi < 0) {
            return -kErrNoent;
        }
        s_blobs[bi].used = false;
        return 0;
    }
    case 0xC03864BCu: { /* DRM_IOCTL_MODE_ATOMIC */
        ModeAtomic a;
        if (!copy_in(&a, uarg, sizeof(a))) {
            return -kErrFault;
        }
        if ((a.flags & ~(kPageFlipEvent | kPageFlipAsync | kAtomicTestOnly |
                          kAtomicNonblock | kAtomicAllowModeset)) != 0) {
            return -kErrInval;
        }
        Guard guard;
        const bool test_only = (a.flags & kAtomicTestOnly) != 0;
        return atomic_commit_locked(a, token, test_only);
    }
    default:
        return -kErrInval;
    }
}

extern "C" int wenkernel_drm_present(void) {
    return present() ? 1 : 0;
}

/* ---- M11.2 续：事件队列 / dma-buf 的 VFS 桥 ---- */

extern "C" int wenkernel_drm_client_attach(unsigned long long token) {
    Guard guard;
    if (s_backend == BACKEND_NONE) {
        return 0;
    }
    if (token == 0) {
        return 0;
    }
    for (unsigned i = 0; i < kMaxEventClients; i++) {
        if (s_clients[i].used && s_clients[i].token == token) {
            /* 同一 fd 重复 open（dup/fork 共享 file 描述）复用同槽，但每次
             * open 都换一个序号：VFS 侧记录本次 open 的序号，旧描述关掉后
             * 新描述能凭旧序号被拒绝。0 保留为「无」。 */
            ++s_open_seq;
            if (s_open_seq == 0) {
                ++s_open_seq;
            }
            s_clients[i].open_seq = s_open_seq;
            return 1;
        }
    }
    for (unsigned i = 0; i < kMaxEventClients; i++) {
        if (!s_clients[i].used) {
            ++s_open_seq;
            if (s_open_seq == 0) {
                ++s_open_seq;
            }
            s_clients[i].used = true;
            s_clients[i].token = token;
            s_clients[i].open_seq = s_open_seq;
            s_clients[i].head = 0;
            s_clients[i].count = 0;
            return 1;
        }
    }
    return -kErrNoSpc; /* 不阻断 open：VFS 侧按失败降级为无事件 fd */
}

extern "C" unsigned long long wenkernel_drm_client_seq(unsigned long long token) {
    Guard guard;
    const EventClient* c = client_find_locked(token);
    return c == nullptr ? 0ULL : c->open_seq;
}

extern "C" long long wenkernel_drm_event_read(unsigned long long token, void* buf,
                                          unsigned long long len,
                                          unsigned long long nonblock) {
    if (buf == nullptr || len < kDrmEventAbiSize) {
        return -kErrInval;
    }
    const uint64_t hz = time::timer_frequency();
    const uint64_t ticks = hz == 0 ? 0 : hz / 1000ull * kEventWaitMs;
    const uint64_t deadline = time::timer_ticks() + (ticks == 0 ? 1 : ticks);
    for (;;) {
        {
            Guard guard;
            EventClient* c = client_find_locked(token);
            if (c != nullptr && c->count > 0) {
                /* 队头未到期（假想的 vblank 时刻还在将来）时**停在队头**：
                 * read 必须按时间顺序交事件，跳过后面的条目会把这条永远丢掉
                 * （drmWaitVBlank 之类的调用方就再也读不到它）。 */
                if (c->ev[c->head].sequence > vblank_now()) {
                    break;
                }
                unsigned n = 0;
                while (n < c->count &&
                       static_cast<unsigned long long>(n + 1) * kDrmEventAbiSize <=
                           len) {
                    n++;
                }
                unsigned char* out = static_cast<unsigned char*>(buf);
                for (unsigned i = 0; i < n; i++) {
                    const DrmEventVblank& e = c->ev[c->head];
                    c->head = (c->head + 1) % kEventQueueLen;
                    /* 只交付用户 ABI 的 32 字节：结构尾部的内核私有字段不
                     * 得越过 len 交给用户。 */
                    memcpy(out + static_cast<uint64_t>(i) * kDrmEventAbiSize, &e,
                           kDrmEventAbiSize);
                }
                c->count -= n;
                if (c->count == 0) {
                    c->head = 0;
                }
                if (n > 0) {
                    return static_cast<long long>(n * kDrmEventAbiSize);
                }
                /* n == 0：len 连一条都放不下，已在上面的入参校验里挡下。 */
                return -kErrInval;
            }
            if (client_find_locked(token) == nullptr) {
                return -kErrNoent; /* fd 未 attach（非 card0） */
            }
        }
        if (nonblock != 0 || time::timer_ticks() >= deadline) {
            return -kErrAgain;
        }
        __asm__ volatile("sti; hlt; cli" ::: "memory");
    }
}

extern "C" unsigned wenkernel_drm_event_poll(unsigned long long token,
                                         unsigned events) {
    Guard guard;
    const EventClient* c = client_find_locked(token);
    if (c == nullptr || c->count == 0) {
        return 0;
    }
    /* 与 event_read 一致：队头未到期时 read 会阻塞/返 -EAGAIN，此刻不能报
     * 可读，否则 poll 醒来的 read 立刻失败。 */
    if (c->ev[c->head].sequence > vblank_now()) {
        return 0;
    }
    return static_cast<unsigned>(kPollIn & events);
}

extern "C" void wenkernel_drm_file_release(unsigned long long token) {
    if (token == 0) {
        return;
    }
    Guard guard;
    for (unsigned i = 0; i < kMaxEventClients; i++) {
        if (s_clients[i].used && s_clients[i].token == token) {
            s_clients[i].used = false;
            s_clients[i].token = 0;
            s_clients[i].open_seq = 0;
            s_clients[i].head = 0;
            s_clients[i].count = 0;
        }
    }
}

extern "C" void wenkernel_drm_dmabuf_release(int handle) {
    if (handle <= 0) {
        return;
    }
    Guard guard;
    const int di = find_dumb(static_cast<unsigned>(handle));
    if (di >= 0) {
        dumb_put_locked(di);
    }
}

/* ---- 自测（每次 boot 全跑，kmain 挂载 devfs 之前调用）---- */

int selftest() {
    Guard guard;
    if (s_backend == BACKEND_NONE) {
        serial_puts_line("[drm] selftest SKIP (no display backend)");
        return -1;
    }

    unsigned handle = 0;
    unsigned pitch = 0;
    uint64_t size = 0;
    if (create_dumb_core(s_width, s_height, 32, 0, &handle, &pitch, &size) != 0 ||
        handle == 0 || pitch != s_width * 4u) {
        serial_puts_line("[drm] selftest FAIL (create_dumb)");
        return 0;
    }
    if (map_token(handle) == 0) {
        serial_puts_line("[drm] selftest FAIL (map token)");
        (void)destroy_dumb_core(handle);
        return 0;
    }
    const int fb = addfb_core(handle, s_width, s_height, pitch,
                              kDrmFormatXrgb8888);
    if (fb < 0) {
        serial_puts_line("[drm] selftest FAIL (addfb)");
        (void)destroy_dumb_core(handle);
        return 0;
    }
    /* 模拟映射记账：mapped 置位时 destroy 必须拒绝。 */
    const int di = find_dumb(handle);
    if (di < 0 || s_dumbs[di].dma.virt == nullptr) {
        serial_puts_line("[drm] selftest FAIL (dumb dma)");
        (void)rmfb_core(static_cast<unsigned>(fb));
        (void)destroy_dumb_core(handle);
        return 0;
    }
    memset(s_dumbs[di].dma.virt, 0x5A, 64);
    s_dumbs[di].mapped = true;
    if (destroy_dumb_core(handle) != -kErrBusy) {
        serial_puts_line("[drm] selftest FAIL (mapped destroy guard)");
        s_dumbs[di].mapped = false;
        (void)rmfb_core(static_cast<unsigned>(fb));
        (void)destroy_dumb_core(handle);
        return 0;
    }
    s_dumbs[di].mapped = false;

    if (setcrtc_core(kCrtcId, static_cast<unsigned>(fb), 0, 0, nullptr) != 0) {
        serial_puts_line("[drm] selftest FAIL (setcrtc without mode)");
        (void)rmfb_core(static_cast<unsigned>(fb));
        (void)destroy_dumb_core(handle);
        return 0;
    }
    ModeInfo mi;
    fill_modeinfo(&mi);
    /* fbcon 后端：自测会把 dumb 整幅 present 进线性帧缓冲。先把当前屏幕
     * 内容拷进 dumb（行宽/pitch 取两边最小），present 写回同一份像素，
     * 启动日志不会被 0x5A 测试图案从屏幕上抹掉；virtio 后端屏幕不在内核
     * fbcon 里，保持测试图案即可。 */
    if (s_backend == BACKEND_FBCON) {
        const fb::Info* info = fb::info();
        unsigned char* frame = fb::frame();
        if (info != nullptr && frame != nullptr) {
            Dumb& d = s_dumbs[di];
            unsigned rows = d.height < info->height ? d.height : info->height;
            unsigned cols = d.width < info->width ? d.width : info->width;
            const unsigned copy = cols * 4u < d.pitch ? cols * 4u : d.pitch;
            for (unsigned row = 0; row < rows; row++) {
                memcpy(static_cast<unsigned char*>(d.dma.virt) +
                           static_cast<uint64_t>(row) * d.pitch,
                       frame + static_cast<uint64_t>(row) * info->pitch, copy);
            }
        }
    }
    if (setcrtc_core(kCrtcId, static_cast<unsigned>(fb), 0, 0, &mi) != 0) {
        serial_puts_line("[drm] selftest FAIL (setcrtc)");
        (void)rmfb_core(static_cast<unsigned>(fb));
        (void)destroy_dumb_core(handle);
        return 0;
    }
    if (pageflip_core(kCrtcId, static_cast<unsigned>(fb), 0, 0, 0) != 0 ||
        rmfb_core(static_cast<unsigned>(fb)) != 0 ||
        destroy_dumb_core(handle) != 0 ||
        s_crtc_fb != 0) {
        serial_puts_line("[drm] selftest FAIL (flip/rm/destroy chain)");
        return 0;
    }
    serial_puts_line("[drm] selftest PASS (dumb->fb->setcrtc->flip->rm->destroy)");
    return 1;
}

} // namespace drm
} // namespace wenkernel

