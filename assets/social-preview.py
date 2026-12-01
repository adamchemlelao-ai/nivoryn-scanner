"""GitHub social preview image for nivoryn-scanner, exact recommended size 1280x640.
Brand tokens match apps/web/src/app/globals.css (same source as the X banner)."""
from PIL import Image, ImageDraw, ImageFont
I = "/usr/share/fonts/opentype/inter/Inter-{}.otf"; M = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
f = lambda s, w="Bold": ImageFont.truetype(M if w == "mono" else I.format(w), s)
BG, FG, MUTED, LINE, ACCENT, DANGER, GREEN = (12, 14, 17), (236, 235, 230), (139, 145, 155), (35, 40, 48), (75, 139, 255), (239, 93, 75), (90, 220, 140)
W, H = 1280, 640
im = Image.new("RGB", (W, H), BG); d = ImageDraw.Draw(im)
for x in range(0, W, 56): d.line([(x, 0), (x, H)], fill=LINE, width=1)
for y in range(0, H, 56): d.line([(0, y), (W, y)], fill=LINE, width=1)
im = Image.blend(Image.new("RGB", (W, H), BG), im, 0.55)
d = ImageDraw.Draw(im)

# mark: [bracket] + red dot, top-left
mx, my, s = 110, 90, 90
bw = int(s * 0.17)
d.rectangle([mx - s // 2, my - s // 2, mx - s // 2 + bw, my + s // 2], fill=FG)
d.rectangle([mx - s // 2, my - s // 2, mx - s // 2 + int(s * 0.42), my - s // 2 + bw], fill=FG)
d.rectangle([mx - s // 2, my + s // 2 - bw, mx - s // 2 + int(s * 0.42), my + s // 2], fill=FG)
d.rectangle([mx + s // 2 - bw, my - s // 2, mx + s // 2, my + s // 2], fill=FG)
d.rectangle([mx + s // 2 - int(s * 0.42), my - s // 2, mx + s // 2, my - s // 2 + bw], fill=FG)
d.rectangle([mx + s // 2 - int(s * 0.42), my + s // 2 - bw, mx + s // 2, my + s // 2], fill=FG)
d.ellipse([mx - s * 0.19, my - s * 0.19, mx + s * 0.19, my + s * 0.19], fill=DANGER)
d.text((165, 65), "NIVORYN", font=f(34, "ExtraBold"), fill=FG)
d.text((165, 108), "SCANNER", font=f(22, "mono"), fill=MUTED)

# headline
d.text((80, 200), "The permission layer", font=f(56, "ExtraBold"), fill=FG)
d.text((80, 264), "for AI agents.", font=f(56, "ExtraBold"), fill=ACCENT)
d.text((80, 345), "Open-source CLI  ·  18 rules  ·  MCP, n8n, Claude Code", font=f(24, "mono"), fill=MUTED)

# terminal snippet
tx, ty, tw, th = 80, 410, 640, 150
d.rounded_rectangle([tx, ty, tx + tw, ty + th], radius=14, fill=(18, 20, 24), outline=LINE, width=2)
d.ellipse([tx + 22, ty + 20, tx + 36, ty + 34], fill=(90, 92, 98))
d.ellipse([tx + 44, ty + 20, tx + 58, ty + 34], fill=(90, 92, 98))
d.ellipse([tx + 66, ty + 20, tx + 80, ty + 34], fill=(90, 92, 98))
d.text((tx + 28, ty + 55), "$ npx nivoryn scan", font=f(26, "mono"), fill=FG)
d.text((tx + 28, ty + 95), "HIGH  MCP server runs unpinned package (npx -y)", font=f(18, "mono"), fill=DANGER)
d.text((tx + 28, ty + 122), "Apache-2.0 · 0 vulnerabilities (Snyk)", font=f(18, "mono"), fill=GREEN)

d.text((80, 600), "github.com/adamchemlelao-ai/nivoryn-scanner", font=f(22, "mono"), fill=MUTED)

im.save("/home/user/nivoryn-scanner-oss/assets/social-preview.png")
print("saved", im.size)
