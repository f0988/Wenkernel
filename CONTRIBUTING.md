# 贡献指南

感谢你对 WenKernel 的关注。

## 许可证与授权

- 本项目整体采用 `GPL-3.0-or-later`（见 `LICENSE`）。
- 用户态 SDK（`rust/wenolib/`、`userland/libwenkernel.c`、`userland/libwenkernel.h`）采用 `MIT OR Apache-2.0`（见 `LICENSE-MIT`、`LICENSE-APACHE`）。
- 提交贡献即表示你有权以对应目录/文件所适用的许可证提交该贡献。

## DCO（Developer Certificate of Origin）

提交补丁/PR 时，请在提交信息中附带 `Signed-off-by` 行，表示你同意 DCO：

```text
Signed-off-by: Your Name <you@example.com>
```

可使用：

```bash
git commit -s
```

## 开发与提交建议

- 分支与提交粒度：长期开发或需要多个提交的改动，请先开分支；很小的改动（如单点小修复、单个问题）直接在当前分支提交即可，不必单独开分支。
- 构建入口以 `wbuild.toml` 为准；新增/重命名/删除源码时，请同步更新构建配置与 `INDEX.md`。
- 不要提交构建产物、本地工具缓存、个人临时文件或未授权的第三方二进制。
- 第三方代码/资源必须有清晰的许可证与来源说明，并同步更新 `THIRD_PARTY_NOTICES.md`。
- 修改涉及内核行为时，请在提交说明中写清：影响范围、验证方式、未覆盖的风险。

## 代码与文档风格

- 保持与现有模块风格一致（C++23 / C11 / Rust 2024；内核 freestanding）。
- 注释优先说明约束、不变量、硬件/协议前提和边界条件，避免冗余描述。
- 文档请使用可核实的技术表述，避免夸大兼容性或完成度。