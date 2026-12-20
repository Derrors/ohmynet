# ohmynet 官方介绍页（新粗野主义 · Neo-Brutalism）

本目录是 ohmynet 的产品介绍落地页，由 10 套风格探索中的 **方案 07「新粗野 · 撞色硬阴影」** 深化而成。
纯静态、零构建、零运行时依赖：`index.html` 内联全部 CSS/JS/SVG，仅通过 Google Fonts 加载字体（失败自动回退系统字体）。

## 本地预览

```bash
cd site
python3 -m http.server 8900 --bind 127.0.0.1
# 打开 http://127.0.0.1:8900/
```

也可以直接用浏览器打开 `index.html`（`assets/` 下为相对路径素材）。

## 目录内容

- `index.html` — 简体中文正式介绍页（Hero / 痛点 / 三支柱 / Exposure 流程 / netx / 安全 / MCP / 架构 / 快速开始 / 对比 / FAQ / CTA / 页脚）。
- `en.html` — 英文版本，与中文版结构、样式、锚点一致；导航右上角 `EN` / `中` 切换。
- `assets/favicon.svg` — 站点图标（新双鸽品牌标）。
- `assets/apple-touch-icon.png` — iOS 主屏幕图标（方形底色）。
- `assets/og-cover.png` / `og-cover-en.png` — 中 / 英社交分享图（1200×630，与本风格一致）。
- `assets/architecture-zh.svg` / `architecture-en.svg` — 仓库 `docs/images/architecture-zh-light.svg` / `architecture-light.svg` 的副本，分别用于中 / 英页面的「官方架构详图」。

## 发布到 GitHub Pages

仓库已带 `.github/workflows/pages.yml`：推送 `main` 且 `site/**` 有变更（或手动 workflow_dispatch）时，自动把 `site/` 发布到 GitHub Pages。

首次使用需在 **Settings → Pages → Build and deployment → Source** 选择 **GitHub Actions**。
发布后地址为 `https://derrors.github.io/ohmynet/`（中文默认页）与 `.../en.html`（英文）。

也可以手动发布：

1. **仓库设置直接发布 `site/`**：Settings → Pages → Source 选「Deploy from a branch」，Branch 选 `main`、目录选 `/site`。
2. **Actions 发布**：即上面的 workflow（`actions/upload-pages-artifact`，`path: site` + `actions/deploy-pages`）。

> 注意：`index.html` / `en.html` 里的 `canonical` 与 Open Graph 的 `og:url` / `og:image` 当前按默认项目页地址
> `https://derrors.github.io/ohmynet/` 填写。若使用自定义域名或其他 Pages 路径，请全局替换为实际地址
> （OG 图地址需与最终域名一致，否则社交抓取可能取不到图）。

## 内容与事实口径

- 功能、数字、命令、对比与 MCP 工具名均与 `README.md`、`docs/design.md` 及 `internal/mcp/tools.go` 对齐；
  MCP 列出全部 15 个真实只读工具名（diagnostics 2 / link 2 / traffic 4 / devices 3 / exposure 3 / audit 1）。
- 演示数据全部使用保留地址（`192.168.1.0/24`、`198.51.100.0/24`、`203.0.113.0/24`、`2001:db8::/32`、`example.com`），
  不含任何真实内网/公网信息。
- 页面中的模拟 AI 对话、流量数字为示意，已在界面标注「模拟 / 示例环境」。

## 后续可选深化

- 接入真实产品截图（Web UI 各页面）替换部分纯 SVG mock。
- 增加英文版（`index.en.html` + 语言切换），或做成中英双语单页。
- 增加 GitHub Actions 自动发布 Pages。
