# AGENTS.md

WenOS（WenKernel）：x86_64 宏内核（C++23/C11 freestanding + Rust 2024 `no_std`）。主要在 Linux/WSL（bash）环境构建；仓库可位于 Windows 路径，但构建/测试脚本按 bash 运行。

## 构建 / 运行 / 验证

- 唯一构建入口是 `wbuild.toml`（WBuild >= 0.2.0）。不要手拼编译命令；新增/重命名/删除源码时同步更新 `wbuild.toml` 和 `INDEX.md`。
- 构建：`wbuild build`（debug）/ `wbuild build -p test`（优化 + 自测）/ `wbuild build -p release`。
- 构建期功能开关用 `wbuild.toml` 的 `[profiles.*].defines` 注入，缺省值在 `config/build.h`；现有 `WENKERNEL_SELFTEST`：release 默认 `0`，debug/test 默认 `1`（`test` 继承 debug 并设 `opt=2, debug=false`），代码中按 `#if WENKERNEL_SELFTEST` 保护启动自测调用。profile `defines` 只进 C/C++ 编译命令，不传给 custom 目标（cargo/脚本）。
- 启动 QEMU：`wbuild run qemu`（依赖 ISO 构建）。QEMU 不会自动退出；脚本化运行用 `timeout 90 wbuild run qemu`。
- 串口日志：`wbuild run qemu` 默认写 `out/serial.log`（见 `tools/wbuild/qemu.sh`）；需要直连终端用 `WENKERNEL_SERIAL_STDIO=1 wbuild run qemu`；跟日志用 `wbuild task serial` 或 `tail -n 200 -f out/serial.log`。
- QEMU 运行期开关由 `tools/wbuild/qemu.sh` 读取（如 `WENKERNEL_BOOT=uefi`、`WENKERNEL_Q35`、`WENKERNEL_VIRTIO_NET`、`WENKERNEL_DISKROOT`、`WENKERNEL_ROOTFS_IMAGE`、`WENKERNEL_MEM`、`WENKERNEL_GDB`、`WENKERNEL_SERIAL_STDIO` 等）；以脚本实现为准。
- 回归（QEMU 启动自测）：`bash tools/test-qemu.sh`（quick）/ `bash tools/test-qemu.sh --all`。脚本会先 `wbuild build` 一次，再直接用 `qemu-system-x86_64 -kernel out/wenkernel.bzImage -initrd out/alpine-boot.cpio ...` 跑多组 case；无“单 case”参数，复现单场景时按脚本中的 case 参数手工运行对应 QEMU 命令。
- 其他验证脚本：`bash tools/test-rootfs-exec.sh`（从根文件系统启动原生程序，QEMU）；`bash tools/test-mkcpio.sh [path-to-mkcpio]`（宿主侧 mkcpio 验证，默认用/编译 `out/mkcpio`）。

## 结构与源码事实

- `INDEX.md` 是文件职责索引；不确定模块归属先查它。内核主入口 `kernel/init/kmain.cpp`；启动链 `arch/x86_64/boot/boot.asm` + `arch/x86_64/boot/linker.ld`。
- 关键目录：`arch/x86_64/`（引导/CPU/中断/内存/调度/syscall）、`kernel/`（核心子系统）、`drivers/`、`net/`、`modules/`（内核模块 .ko 源码）、`rust/wenkernel-sys/`（Rust `no_std` 静态库）、`rust/wenolib/`（用户态 SDK）、`userland/`、`tools/`、`initramfs/`、`third_party/`。
- Rust：workspace 成员 `rust/wenkernel-sys`、`rust/wenolib`（`Cargo.toml`）；工具链见 `rust-toolchain.toml`（stable + `x86_64-unknown-none`）；内核目标配置在 `.cargo/config.toml`（`panic=abort`、static relocation、no redzone/SSE）。
- 生成/嵌入链路：cbindgen 生成 `include/native/wenkernel.h`（被 gitignore）；native 模块先编译成 ELF64 ET_REL `.ko` 再 objcopy 嵌入内核；initramfs 由 `mkcpio` 打包；ISO/镜像由 `tools/wbuild/*.sh` 与 `tools/mkbzimage.c` 产出。

## 约定与坑

- 许可证：仓库主体 `GPL-3.0-or-later`；用户态 SDK（`rust/wenolib/`、`userland/libwenkernel.c`、`userland/libwenkernel.h`）为 `MIT OR Apache-2.0`；第三方组件见 `THIRD_PARTY_NOTICES.md`。新增源码按目录选择 SPDX 头。
- 提交需 DCO：`git commit -s`（`Signed-off-by`）。不要提交 `out/`、`target/`、`.wbuild/` 等构建产物/本地缓存/未授权二进制。
- WBuild 指纹不包含部分构建脚本读取的环境变量：`tools/wbuild/module.sh` 的 `WENKERNEL_NO_ACCEL`、`tools/wbuild/iso.sh` 的 `WENKERNEL_DISKROOT`/`WENKERNEL_BLK_TEST`、`tools/wbuild/linux_module.sh` 的 `WENKERNEL_KO_KDIR`；`out/alpine-rootfs` 树变化也不进指纹（`alpine.sh` 注释）。切换这些输入后用 `wbuild build --force` 重建相关目标。
- 链接/模块细节：`wbuild.toml` 中内核链接顺序有约束（`rust_lib:libwenkernel_sys.a` 置于 links 末尾以满足 ld 单遍扫描）；用户态程序 `userland/crt0.asm` 必须是第一个 source。模块会包含 `kernel/net/config/arch` 头，改这些头时要考虑与 `.ko` 的布局/ABI 一致性（模块目标 inputs 已包含这些目录）。
- `tools/test-qemu.sh` 判断 PASS/FAIL 依赖串口日志中的自测标记（如 `[xxx] ... -> PASS`/`FAIL`、panic/异常行）；排查失败先看对应 `out/test-*.log`（必要时 `tools/symbolize.sh`）。
