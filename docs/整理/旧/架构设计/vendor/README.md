# vendor 说明

- **文件**：`mermaid.min.js`（UMD 构建）
- **来源**：`https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.min.js`
- **拉取日期**：2026-11-25
- **SHA-256**：`581ED7D74BD9048D0E3A91363927D72EF22942D7722546B27F7CC29E35390EB8`
- **用途**：`架构设计-mermaid.html` 的离线渲染依赖。选用非 module 的 UMD 构建，
  使 `file://` 协议直接双击打开即可渲染（ESM 构建在 file:// 下受模块 CORS 限制）。
- **更新方式**：从上述 CDN 重新下载覆盖，并同步更新本文件的哈希与日期。
