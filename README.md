# Hello Privacy

macOS 本地加密文件空间。文件在解锁时解密到本地工作目录，锁定时重新加密回保险库；所有加密都在本机完成，不包含网络代码。

## 环境

- macOS 14.0 或更高版本
- Apple Silicon / Intel
- Xcode 15+（命令行工具可用）

## 构建

```bash
bash build.sh
```

输出：`build/dev/Build/Products/Release/HelloPrivacy.app`，同时复制一份到项目根目录的 `HelloPrivacy.app`。默认构建 arm64 + x86_64 通用架构；只要当前架构可以设置 `ARCHS=arm64 bash build.sh`。

## 测试

```bash
bash Tests/run_tests.sh
```

测试使用独立的临时目录和隔离的 Keychain service，不会触碰真实的 `~/.HelloPrivacy` 数据。当前覆盖 140 项断言：密钥信封、每文件子密钥、密文清单、篡改与回滚检测、改密轮换、归档、旧版兼容迁移等。

## 核心设计

- **v3 信封密钥**：`vault.key` 保存随机 256 位 VMK（口令经 PBKDF2-HMAC-SHA256 1,200,000 次与 HKDF 派生 KEK 后以 AES-GCM 包装）。改密时轮换 VMK、vaultID 和盐并重建信封。
- **文件格式 HPF3**：每文件独立 16 字节盐，HKDF 派生独立子密钥；分块 AAD 绑定 vaultID、fileID、文件盐、块序号和块数。
- **元数据 HPM3**：元数据含逐密文 SHA-256 清单，AAD 绑定 vaultID 与代次；Keychain 仅保存代次高水位。
- **恢复与兼容**：改密交换使用 `rekey-prepared` 事务标记支持中断恢复；旧版 v1/v2 保险库在改密时自动迁移到 v3；旧归档保持只读兼容。

## 已知边界

- 解锁期间明文存在于 `~/.HelloPrivacy/保险库/`（0700、排除 Time Machine 备份）；建议开启 FileVault 并使用自动锁定。
- APFS/SSD 上随机覆写不保证底层物理擦除。
- 未做第三方独立安全审计或完整 GUI 自动化测试。

## 许可证

MIT，见 `LICENSE`。讨论：linux.do
