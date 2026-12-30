/* SPDX-License-Identifier: GPL-3.0-or-later */


#ifndef WENKERNEL_KERNEL_FS_FANOTIFY_H
#define WENKERNEL_KERNEL_FS_FANOTIFY_H

#include <stdint.h>

namespace wenkernel::vfs {

constexpr int kFanotifyMaxInstances = 4;
constexpr int kFanotifyMaxMarks = 64;
constexpr int kFanotifyQueueEvents = 32;
constexpr int kFanotifyPathMax = 256;

/* fanotify_init(2) 的 flags。 */
constexpr uint32_t kFanCloexec = 0x00000001u;
constexpr uint32_t kFanNonblock = 0x00000002u;
constexpr uint32_t kFanClassContent = 0x00000004u;
constexpr uint32_t kFanClassPreContent = 0x00000008u;
constexpr uint32_t kFanUnlimitedQueue = 0x00000010u;
constexpr uint32_t kFanUnlimitedMarks = 0x00000020u;
constexpr uint32_t kFanEnableAudit = 0x00000040u;
constexpr uint32_t kFanReportTid = 0x00000100u;
constexpr uint32_t kFanReportFid = 0x00000200u;
constexpr uint32_t kFanReportDirFid = 0x00000400u;
constexpr uint32_t kFanReportName = 0x00000800u;

/* fanotify_mark(2) 的 flags。 */
constexpr uint32_t kFanMarkAdd = 0x00000001u;
constexpr uint32_t kFanMarkRemove = 0x00000002u;
constexpr uint32_t kFanMarkFlush = 0x00000004u;
constexpr uint32_t kFanMarkDontFollow = 0x00000008u;
constexpr uint32_t kFanMarkOnlydir = 0x00000010u;
constexpr uint32_t kFanMarkMount = 0x00000020u;
constexpr uint32_t kFanMarkIgnoredMask = 0x00000040u;
constexpr uint32_t kFanMarkIgnoredSurvModify = 0x00000080u;
constexpr uint32_t kFanMarkEvictable = 0x00000200u;
constexpr uint32_t kFanMarkIgnore = 0x00000400u;

/* 事件 mask（低位与 inotify 对齐，仅供对照）。 */
constexpr uint64_t kFanAccess = 0x00000001ull;
constexpr uint64_t kFanModify = 0x00000002ull;
constexpr uint64_t kFanCloseWrite = 0x00000008ull;
constexpr uint64_t kFanCloseNowrite = 0x00000010ull;
constexpr uint64_t kFanOpen = 0x00000020ull;
constexpr uint64_t kFanOpenExec = 0x00001000ull;
constexpr uint64_t kFanQOverflow = 0x00004000ull;
constexpr uint64_t kFanEventOnChild = 0x08000000ull;
constexpr uint64_t kFanOndir = 0x40000000ull;
/* 本批真正能产生的事件集合。 */
constexpr uint64_t kFanSupportedEvents =
    kFanAccess | kFanModify | kFanCloseWrite | kFanCloseNowrite | kFanOpen |
    kFanOpenExec | kFanOndir;

/* 事件元数据的固定部分（Linux `struct fanotify_event_metadata`，24 字节）。 */
constexpr uint32_t kFanMetadataLen = 24;
constexpr uint8_t kFanMetadataVersion = 3;
constexpr int32_t kFanNoFd = -1;

/* 实例级 API（slot 是实例槽号，不是 fd）。 */
int fanotify_inst_create(uint32_t flags, int event_f_flags, int* out_fd);
int fanotify_inst_mark(int slot, uint32_t flags, uint64_t mask, const char* path,
                       int* out_wd);
bool fanotify_inst_readable(int slot);
int64_t fanotify_inst_read(int slot, void* buf, uint64_t len);
void fanotify_inst_release(int slot);

/* VFS 钩子：ino 命中的标记投递一条事件；path 用于 read 时重新打开对象。 */
void fanotify_notify_ino(uint64_t ino, uint64_t mask, const char* path);

bool fanotify_selftest();

} // namespace wenkernel::vfs

extern "C" bool wenkernel_fanotify_selftest(void);

#endif

