# AGENTS.md

WenKernel：x86_64 宏内核（C++23 freestanding + Rust `no_std`），唯一构建入口为 `wbuild.toml`（WBuild 0.2.0）。构建/QEMU 脚本为 bash，主要在 WSL/Linux 环境运行。

许可证：内核与项目主体采用 `GPL-3.0-or-later`（见 `LICENSE`）；用户态 SDK（`rust/wenolib/`、`userland/libwenkernel.c`、`userland/libwenkernel.h`）采用 `MIT OR Apache-2.0`（见 `LICENSE-MIT`、`LICENSE-APACHE`）；第三方组件按 `THIRD_PARTY_NOTICES.md` 与各自目录许可证分发。

## 代码导航

- 修改代码前先看根目录 `INDEX.md`，按索引定位文件。
- 需要查符号时优先用 `rg`/`grep` 精确定位，不做无关全仓扫描。
- 新增/删除/重命名文件后，同步更新 `INDEX.md`。


## 约定

- C++23 / C11 / Rust 2024。
- 提交信息建议使用 Conventional Commits（如 `fix(...)`、`refactor(...)`）。
- 变更涉及许可证、第三方代码或构建链时，同步更新对应文档。