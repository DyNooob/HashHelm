# HashHelm 0.11.2 维护补丁

适用于 HashHelm v0.11.0 正式版源码，基线提交为 `dd747af36a80a36d0b4d804f00e7af246c5c7074`。本次按源码补丁分发，应用后需重新构建。

- 修复设置写入失败后丢失待保存内容的问题。恢复磁盘空间或解除文件占用后，再次保存或关闭窗口会重试，并保留最新更改。
- 发现更新后，点击侧栏提示可直接查看已获取的更新信息。下载完成后可从同一入口查看保存位置。启动时手动检查一次即可满足本次启动的自动检查。
- Windows 的 `Diagnose.cmd /quiet` 可供脚本调用。它会返回诊断程序的退出码，并在无法创建报告目录时提示原因。

## 应用

在干净的 v0.11.0 源码目录中，将下载的补丁放在当前目录，按顺序执行：

```sh
git apply --check HashHelm-0.11.2-maintenance.patch
git apply HashHelm-0.11.2-maintenance.patch
```

按项目的 [构建说明](https://github.com/DyNooob/HashHelm/blob/v0.11.0/BUILDING.md) 重新构建。校验补丁可使用随附的 SHA256SUMS。已经改动过源码的用户应先检查补丁是否适用。

在 Windows 上从干净基线验证了补丁应用、8 项设置和更新单元测试、6 组前端测试、Rust 桌面编译检查，以及诊断脚本的正常退出、非零退出和报告目录创建失败三种情况。

Originally developed by dynooob. [Official Website](https://www.foren.dev) · [Original Project](https://github.com/dynooob/HashHelm)
