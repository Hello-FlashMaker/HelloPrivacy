import SwiftUI

struct AboutView: View {
    @State private var changelogExpanded: [String: Bool] = [:]

    private let appVersion: String = {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "5.1.0"
    }()
    private let buildNumber: String = {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "6"
    }()

    var body: some View {
        ScrollView {
            VStack(spacing: 20) {
                headerSection
                    .padding(.top, 8)

                descriptionSection

                techInfoSection

                changelogSection

                copyrightSection
                    .padding(.bottom, 4)
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 12)
        }
    }

    private var headerSection: some View {
        VStack(spacing: 8) {
            Group {
                if let appIcon = NSApp.applicationIconImage {
                    Image(nsImage: appIcon)
                        .resizable()
                        .aspectRatio(contentMode: .fit)
                } else {
                    Image(systemName: "lock.shield.fill")
                        .font(.system(size: 40))
                        .foregroundColor(.accentColor)
                }
            }
            .frame(width: 64, height: 64)

            Text("Hello Privacy")
                .font(.system(size: 18, weight: .bold))

            Text("版本 \(appVersion)（\(buildNumber)）")
                .font(.system(size: 11))
                .foregroundColor(.secondary)

            Text("本地加密文件空间")
                .font(.system(size: 12))
                .foregroundColor(.secondary)
        }
        .frame(maxWidth: .infinity)
    }

    private var descriptionSection: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 8) {
                Text("Hello Privacy 在您的 Mac 上创建一个加密文件空间。解锁后，文件临时解密到本地文件夹，直接在访达中管理。锁定时自动重新加密并清理临时文件。v3 采用随机保险库主密钥信封、每文件独立子密钥与密文清单完整性校验；覆写清理受 APFS/SSD 特性限制，建议同时开启 FileVault。")
                    .font(.system(size: 11.5))
                    .foregroundColor(.secondary)
                    .lineSpacing(2)
                    .fixedSize(horizontal: false, vertical: true)

                Text("永久免费，无广告，不联网。")
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundColor(.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(2)
        }
    }

    private var techInfoSection: some View {
        GroupBox("技术信息") {
            VStack(spacing: 6) {
                infoRow("加密算法", value: "AES-256-GCM")
                infoRow("密钥体系", value: "随机 VMK 信封 + PBKDF2 1.2M + HKDF")
                infoRow("凭据存储", value: "Keychain 仅代次高水位（口令由信封认证）")
                infoRow("安全擦除", value: "随机覆写（尽力而为）")
                Divider()
                infoRow("运行环境", value: "\(macOSVersion)  \(cpuArchitecture)")
            }
            .padding(2)
        }
    }

    private func infoRow(_ label: String, value: String) -> some View {
        HStack {
            Text(label)
                .font(.system(size: 11))
                .foregroundColor(.secondary)
                .frame(width: 72, alignment: .trailing)
            Text(value)
                .font(.system(size: 11, design: .monospaced))
                .foregroundColor(.primary)
                .textSelection(.enabled)
            Spacer()
        }
    }

    private var changelogSection: some View {
        GroupBox("版本历史") {
            VStack(spacing: 0) {
                ForEach(Array(changelogData.enumerated()), id: \.element.version) { index, entry in
                    if index > 0 {
                        Divider().padding(.vertical, 2)
                    }
                    changelogRow(entry)
                }
            }
            .padding(2)
        }
    }

    private func changelogRow(_ entry: ChangelogEntry) -> some View {
        DisclosureGroup(
            isExpanded: Binding(
                get: { changelogExpanded[entry.version] ?? false },
                set: { changelogExpanded[entry.version] = $0 }
            )
        ) {
            VStack(alignment: .leading, spacing: 4) {
                ForEach(entry.changes, id: \.self) { change in
                    HStack(alignment: .firstTextBaseline, spacing: 6) {
                        Text("\u{2022}")
                            .font(.system(size: 10))
                            .foregroundColor(Color(nsColor: .tertiaryLabelColor))
                        Text(change)
                            .font(.system(size: 10.5))
                            .foregroundColor(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            .padding(.top, 4)
            .padding(.leading, 4)
        } label: {
            HStack {
                Text(entry.version)
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                Text(entry.date)
                    .font(.system(size: 10))
                    .foregroundColor(Color(nsColor: .tertiaryLabelColor))
            }
        }
    }

    private var copyrightSection: some View {
        Text("Copyright \u{00A9} 2026  All rights reserved.")
            .font(.system(size: 10))
            .foregroundColor(Color(nsColor: .tertiaryLabelColor))
            .frame(maxWidth: .infinity)
    }

    private var macOSVersion: String {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        return "macOS \(v.majorVersion).\(v.minorVersion)"
    }

    private var cpuArchitecture: String {
        #if arch(arm64)
        return "Apple Silicon"
        #else
        return "Intel"
        #endif
    }

    private var changelogData: [ChangelogEntry] {
        [
            ChangelogEntry(
                version: "v5.1",
                date: "2026-12",
                changes: [
                    "商业级发布：通用架构（Apple Silicon + Intel）Release、DMG 打包、Developer ID 签名/公证与校验脚本",
                    "完整 AppIcon 多尺寸资源目录、应用元数据与发布文档（隐私政策/安全策略/威胁模型/支持/发布清单）",
                    "v3 安全架构：随机 VMK 信封、每文件子密钥 HPF3、密文清单与回滚防护、改密轮换吊销与旧库迁移",
                    "应用内设置与关键流程文案同步更新"
                ]
            ),
            ChangelogEntry(
                version: "v5.0",
                date: "2026-04",
                changes: [
                    "v3 安全架构：随机 VMK 信封（PBKDF2-HMAC-SHA256 1,200,000 次 + HKDF + AES-GCM 包装）",
                    "每文件随机盐与独立子密钥 HPF3；完整上下文 AAD + 密文清单 SHA-256 + 代次高水位",
                    "改密轮换 VMK/vaultID 并纳入 vault.key 原子交换事务；旧密码无法解密新数据；旧版 v2 改密自动迁移 v3",
                    "Keychain 不再保存口令派生校验值；锁屏/休眠/会话退出立即锁定；140 项自动化回归测试",
                    "全新架构：移除内置文件管理器，文件空间即访达文件夹",
                    "解锁后自动在访达中打开文件，支持所有系统应用直接编辑",
                    "锁定时自动重新加密并随机覆写清理临时文件（受 APFS/SSD 限制，建议开启 FileVault）",
                    "新增统一设置面板（\u{2318},），整合通用、安全、关于三个标签页",
                    "新增自动锁定时间配置（5/10/30/60 分钟或永不），休眠/锁屏时立即锁定",
                    "崩溃恢复：启动检测残留明文并提供重加密/丢弃选择；退出重加密失败时保留明文不删除",
                    "安全加固：口令改为 PBKDF2-HMAC-SHA256(600,000) + HKDF 域分离；Keychain 校验值与加密密钥解耦",
                    "密文块与元数据引入 AAD 与代次高水位；文件加解密全部流式分块",
                    "锁定重建元数据保留符号链接；归档路径组件白名单与长度上限校验"
                ]
            ),
            ChangelogEntry(
                version: "v4.0",
                date: "2026-03",
                changes: [
                    "全新「加密文件空间」概念，重新定义产品定位",
                    "重写新用户引导流程，围绕文件空间概念介绍产品",
                    "引导页 TabView 增加文字标签，优化原生风格",
                    "归档浏览器底栏按钮改为系统胶囊型样式",
                    "统一全应用文案，从「保险库」升级为「文件空间」"
                ]
            ),
            ChangelogEntry(
                version: "v2.1",
                date: "2026-03",
                changes: [
                    "新增新用户引导流程（4 页引导：欢迎 → 功能 → 安全 → 密码设置）",
                    "重写关于页面，新增版本历史与技术栈展示",
                    "新增修改密码功能（旧密码验证 + 全量重加密）",
                    "新增文件空间导出为 .hpvault 加密归档",
                    "新增打开 .hpvault 归档只读浏览（树形视图）",
                    "新增归档文件拖拽导出到 Finder",
                    "新增归档文件拖拽合并到当前文件空间",
                    "优化归档浏览器为紧凑树形弹窗，支持多选",
                    "修复导出文件空间窗口文件预览不显示的问题"
                ]
            ),
            ChangelogEntry(
                version: "v2.0",
                date: "2026-02",
                changes: [
                    "全新 Hello Privacy 2.0 架构重写",
                    "AES-256-GCM 加密引擎（CryptoKit）",
                    "密码哈希通过 macOS Keychain 安全存储",
                    "内置文件管理器（图标 / 列表 / 分栏视图）",
                    "文件预览面板、拖拽导入导出、文件夹嵌套管理",
                    "10 分钟闲置自动锁定",
                    "安全文件删除（覆写磁盘数据）",
                    "文件关联：双击 .hpvault 自动打开"
                ]
            ),
            ChangelogEntry(
                version: "v1.0",
                date: "2025-12",
                changes: [
                    "Hello Privacy 初始版本",
                    "基本文件加密存储功能",
                    "密码设置与验证"
                ]
            )
        ]
    }
}

private struct ChangelogEntry {
    let version: String
    let date: String
    let changes: [String]
}

#if DEBUG
struct AboutView_Previews: PreviewProvider {
    static var previews: some View {
        AboutView()
            .frame(width: 500, height: 560)
    }
}
#endif
