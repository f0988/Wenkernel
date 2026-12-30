/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_BLK_BLKID_H
#define WENKERNEL_KERNEL_BLK_BLKID_H

/* M14.5：块设备身份解析（blkid）。
 *
 * 背景：M10.11 起 `root=` 只按 `/dev/<name>` 匹配块设备名。发行版镜像
 * （GRUB 生成的 `root=UUID=...`）、U 盘/多盘机器（盘符随探测顺序变化）
 * 都需要按「文件系统身份」或「分区身份」找根，而不是按名字。
 *
 * 本模块只读文件系统超级块（不挂载、不写盘）；分区身份由 part.cpp 在
 * 分区扫描时登记。不建 `/dev/disk/by-*` 节点（只解析这些路径形态的
 * root= 值）。
 */

namespace wenkernel::blk {

/* 解析 root= 值，返回块设备槽位（≥0）或 -1。
 *
 * 支持的形态（`UUID=` 等前缀关键字大小写不敏感；`/dev/disk/by-*` 路径
 * 按 Linux 习惯区分大小写）：
 *   /dev/<name>、<name>                 按块设备名（M10.11 旧行为）
 *   UUID=<uuid>                         ext2/3/4 s_uuid 或 FAT 卷序列号
 *   LABEL=<label>                       ext2/3/4 s_volume_name 或 FAT 卷标
 *   PARTUUID=<uuid>                     GPT 分区唯一 GUID / MBR 磁盘签名-分区号
 *   PARTLABEL=<label>                   GPT 分区名（UTF-16LE → UTF-8）
 *   /dev/disk/by-{uuid,label,partuuid,partlabel}/<value>  以上四类的路径别名
 *
 * UUID 比较忽略大小写与连字符（`1234-ABCD` == `1234abcd`）；LABEL /
 * PARTLABEL 按字节精确比较（与 Linux blkid 一致）。命中多个设备时取槽位
 * 最小者并告警。out_name 写入设备名（不含 /dev/），可为 nullptr；
 * out_identity 返回是否走了身份匹配（false = 按名字），可为 nullptr。 */
int root_resolve(const char* spec, char* out_name, unsigned name_cap,
                 bool* out_identity);

/* 分区身份登记：part.cpp 在分区注册成功后调用；slot 是分区设备槽位。
 * partuuid/partlabel 为空指针或空串表示该字段缺席。 */
void part_identity_set(unsigned slot, const char* partuuid, const char* partlabel);
/* 槽位注销时清空（blk_unregister → part_on_unregister 调用）。 */
void part_identity_clear(unsigned slot);

/* 失败诊断：按块设备逐条打印探测到的 UUID/LABEL/PARTUUID/PARTLABEL。 */
void blkid_log_devices();

/* 供 part.cpp 构造身份文本。 */
/* GPT 分区项 GUID（EFI mixed-endian，16 字节）→ 标准小写文本。 */
void format_gpt_guid(const unsigned char guid[16], char* out, unsigned cap);
/* MBR PARTUUID：磁盘签名 + 分区号，格式 `%08x-%02x`（Linux blkid 约定）。 */
void format_mbr_partuuid(unsigned disk_signature, unsigned number, char* out,
                         unsigned cap);
/* GPT 分区名 UTF-16LE → UTF-8，遇到 NUL 停止；不合法代理项写 '?'。 */
void utf16le_to_utf8(const unsigned char* in, unsigned bytes, char* out,
                     unsigned cap);

/* 自测：两个内存盘（ext2 身份 + FAT 身份）与人工分区身份，覆盖名字/
 * UUID/LABEL/PARTUUID/PARTLABEL、大小写/连字符归一化与未命中。 */
bool blkid_selftest();

} // namespace wenkernel::blk

#endif /* WENKERNEL_KERNEL_BLK_BLKID_H */
