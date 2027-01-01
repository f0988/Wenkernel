# Wenkernel

一个实验性的 x86_64 宏内核项目

<p>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0--or--later-19b5e0" alt="GPL-3.0-or-later"></a>
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/userland%20SDK-MIT%20OR%20Apache--2.0-8b5cf6" alt="MIT OR Apache-2.0"></a>
</p>





详细文件职责见 [`INDEX.md`](./INDEX.md)。

## 构建与运行

WenKernel 主要在 Linux/WSL 环境中构建（脚本为 bash），构建入口为 `wbuild.toml`。

### 依赖

按构建目标可能需要：

- `wbuild`（>= 0.2.0）
- `nasm`
- `gcc` / `g++`
- `cargo` / `rustc`（见 `rust-toolchain.toml`）
- `cbindgen`
- `musl-gcc`
- `qemu-system-x86_64`
- `grub-mkrescue` / `xorriso`（ISO）
- OVMF + `grub-efi-amd64-bin`（UEFI）

### 常用命令

```bash
# 构建
wbuild build

# 构建发布版本（默认关闭启动自测）
wbuild build -p release

# 构建优化版验证镜像（继承 debug 的构建开关，含启动自测）
wbuild build -p test

# QEMU 启动（BIOS/GRUB）
wbuild run qemu

# QEMU 启动（UEFI/OVMF）
WENKERNEL_BOOT=uefi wbuild run qemu
```

QEMU 默认不会自动退出；脚本化运行时可自行加超时，例如：

```bash
timeout 90 wbuild run qemu
```

### 构建开关与 profile

构建期功能开关由 `wbuild.toml` 的 `[profiles.*].defines` 注入，缺省值在
`config/build.h` 中定义（代码中使用 `#if WENKERNEL_SELFTEST`，头文件用 `#ifndef` 兜底）：

- `WENKERNEL_SELFTEST`：启动链中的内核自测与自测线程。
  - `release`：默认关闭（`=0`），不执行自测，也不链接自测静态辅助代码。
  - `debug`（默认 profile）：开启（`=1`），保持完整启动自测。
  - `test`：继承 `debug` 的开关，采用 `opt=2, debug=false` 的优化构建，仍开启自测。
  - 直接编译未传宏时由 `config/build.h` 保守默认 `0`。

注意：profile 的 `defines` 只作用于 wbuild 的 C/C++ 目标，不会自动传给
`custom` 目标（cargo / shell 脚本）。运行期命令行开关（如
`wenkernel_blk_selftest=1`、`wenkernel_fs_selftest=1`）仍受
`WENKERNEL_SELFTEST` 约束：关闭该宏时不会被编译进内核。

### 常用环境变量

由 `tools/wbuild/qemu.sh` 读取：

- `WENKERNEL_Q35=1`：使用 q35/ECAM
- `WENKERNEL_VIRTIO_NET=1`：启用 virtio-net + user-net
- `WENKERNEL_DISKROOT=1`：附加磁盘根文件系统
- `WENKERNEL_ROOTFS_IMAGE=<path>`：指定根文件系统镜像
- `WENKERNEL_MEM=1024M`：设置虚拟机内存
- `WENKERNEL_GDB=1`：启用 GDB（`:1234`）
- `WENKERNEL_SERIAL_STDIO=1`：将串口日志镜像到标准输出



## 许可证

- **项目主体**：[`GPL-3.0-or-later`](./LICENSE)
- **用户态 SDK**（`rust/wenolib/`、`userland/libwenkernel.c`、`userland/libwenkernel.h`）：[`MIT OR Apache-2.0`](./LICENSE-MIT) / [`LICENSE-APACHE`](./LICENSE-APACHE)
- **第三方组件**：见 [`THIRD_PARTY_NOTICES.md`](./THIRD_PARTY_NOTICES.md) 及 `third_party/` 目录中的许可证文件

## 贡献

欢迎提交 Issue / PR。贡献前请先阅读 [`CONTRIBUTING.md`](./CONTRIBUTING.md)。