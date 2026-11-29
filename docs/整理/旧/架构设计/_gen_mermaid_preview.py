import re
import pathlib
import html

base = pathlib.Path(__file__).resolve().parent
sources = [base / '架构设计.md', base / '框架实现蓝图.md']
dst = base / '架构设计-mermaid.html'

sections = []
total = 0
for src in sources:
    s = src.read_text(encoding='utf-8')
    blocks = re.findall(r'```mermaid([\s\S]*?)```', s)
    total += len(blocks)
    if not blocks:
        continue
    previews = '\n'.join('<pre class="mermaid">' + html.escape(b) + '</pre>' for b in blocks)
    sections.append(f'<h2>{html.escape(src.stem)}（{len(blocks)} 图）</h2>\n' + previews)

previews = '\n'.join(sections)

page = '''<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>架构设计 Mermaid 预览</title>
<script src="./vendor/mermaid.min.js"></script>
<script>
mermaid.initialize({ startOnLoad: true, theme: 'dark', securityLevel: 'loose' });
</script>
<style>
body { background: #1a1a1a; color: #e6e6e6; font-family: system-ui, sans-serif; margin: 16px; }
h1 { font-size: 18px; font-weight: 500; }
h2 { font-size: 16px; font-weight: 500; color: #9ad; border-bottom: 1px solid #444; padding-bottom: 4px; }
.mermaid { background: #242424; border: 1px solid #444; border-radius: 8px; padding: 12px; margin: 16px 0; overflow: auto; }
</style>
</head>
<body>
<h1>基于 v5.2 协议的设计图集（架构设计 + 框架实现蓝图，Mermaid 离线预览）</h1>
''' + previews + '''
</body>
</html>
'''

dst.write_text(page, encoding='utf-8')
print('mermaid blocks:', total)
print(dst)
