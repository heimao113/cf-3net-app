# CF-3Net App（三网优化 IP 优选 & VLESS 一键节点客户端）

一套跨平台 Flutter 代码，通过 GitHub Actions 自动编译出 **Windows 桌面客户端（`.exe`）** 和 **Android 手机 App（`.apk`）**。

## 核心功能
1. **三网优选扫描（单网也能测三网）**
   - 内置 22 个经实测验证的 S/A 级三网精品 `/24` 网段（DMIT Pro/EB、搬瓦工 DC6/DC9/HK、ACE HK、DATAWING HK、ISIF HK、阿里云新/港/韩、MOACK KR 等）；
   - 支持 Cloudflare 官方段抽样、自定义 CIDR / IP 列表粘贴、或直接导入本地 `.txt` / `.csv` 文件；
   - 本地并发 TCP 443 握手初筛 + **Globalping 远程中国电信/联通/移动三网实测** + 可选 **MTR 路由识别（CN2 / AS9929 / CMIN2）**；
   - 内置防风控限流：温和并发、请求间隔、Globalping `429` 自动熔断。
2. **无 CF 账号模式（纯 IP 文本导出）**
   - 无需任何 Cloudflare 账号，直接一键导出 `ip-3net-best.txt` / `.csv` 或复制到剪贴板。
3. **有 CF 账号模式（Workers 一键部署 + 生成 VLESS 节点）**
   - 填入 Cloudflare `Account ID` 与 `API Token`（仅存本地设备），一键自动部署精简 VLESS-over-WS Worker；
   - 自动将筛出的三网优选 IP 批量合成 `vless://` 节点链接与二维码，支持 v2rayN / Shadowrocket / Clash / sing-box 直接导入。

## 云端自动打包（无需本地安装 Flutter / Android Studio）
推送代码到 GitHub 后，打开仓库 **Actions → Build Windows & Android**（可点 `Run workflow` 手动触发），约 5 分钟即可直接下载：
- **Android 手机安装包**：`cf-3net-app-android.apk`
- **Windows 电脑客户端**：`cf-3net-app-windows-x64.zip`（解压双击 `cf_3net_app.exe` 即可运行）
