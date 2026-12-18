import json, sys, html
W=sys.argv[1]; B=f"{W}/.pHive/brand"
t=json.load(open(f"{B}/tokens.json"))
L=t["color"]["light"]; D=t["color"]["dark"]
def hexof(x): return x["$value"]["hex"]
def lum(h):
  h=h.lstrip('#'); c=[int(h[i:i+2],16)/255 for i in (0,2,4)]
  c=[x/12.92 if x<=0.03928 else ((x+0.055)/1.055)**2.4 for x in c]; return 0.2126*c[0]+0.7152*c[1]+0.0722*c[2]
def ratio(a,b):
  la,lb=sorted([lum(a),lum(b)],reverse=True); return (la+0.05)/(lb+0.05)
css_vars=lambda M: ";".join(f"--{k}:{hexof(v)}" for k,v in M.items())
head=lambda title: f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{title}</title>
<style>
body{{margin:0;font:15px/1.55 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--paper);color:var(--ink)}}
.light{{{css_vars(L)}}} .dark{{{css_vars(D)}}}
main{{max-width:1040px;margin:0 auto;padding:32px 24px}} h1{{font:600 28px/1.2 Futura,'Century Gothic','Avenir Next',system-ui;letter-spacing:.04em;margin:0 0 4px}}
h2{{font:600 18px/1.3 system-ui;margin:36px 0 12px;border-bottom:1px solid var(--hair);padding-bottom:6px}}
.sw{{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:10px}}
.chip{{border:1px solid var(--hair);background:var(--paper-raised);padding:10px;font-size:12px}} .chip b{{display:block;height:44px;margin-bottom:6px;border:1px solid var(--hair)}}
code,.mono{{font-family:ui-monospace,'SF Mono',Consolas,monospace}} .muted{{color:var(--steel)}}
.pair{{display:flex;gap:12px;flex-wrap:wrap}} .pane{{flex:1;min-width:300px;background:var(--paper);padding:16px;border:1px solid var(--hair)}}
table{{border-collapse:collapse;width:100%;font-size:13px}} td,th{{text-align:left;padding:6px 8px;border-bottom:1px solid var(--hair)}}
.pill{{font:600 11px ui-monospace,monospace;text-transform:uppercase;letter-spacing:.05em;padding:3px 9px;border-radius:999px;display:inline-block;margin:2px}}
.btn{{font:12px ui-monospace,monospace;text-transform:uppercase;letter-spacing:.03em;padding:6px 12px;border:1px solid var(--brass);background:transparent;color:var(--brass)}}
.btn.solid{{background:var(--brass);color:var(--on-brass)}} a{{color:var(--brass)}}
</style></head>"""
def sample(cls):
  return f"""<div class="pane {cls}"><div class="mono muted" style="font-size:11px;text-transform:uppercase;letter-spacing:.08em">{cls} theme</div>
<p style="margin:6px 0"><span class="mono" style="font-size:14px">demo-deploy</span> <span class="muted" style="font-size:12px">Preview deployments</span></p>
<span class="pill" style="color:var(--ok);background:var(--ok-bg)">enabled</span><span class="pill" style="color:var(--request);background:var(--request-bg)">requested</span><span class="pill" style="color:var(--warn);background:var(--warn-bg)">⚠ missing metadata</span><span class="pill" style="color:var(--neutral-state);background:var(--neutral-state-bg)">🔒 gated</span><span class="pill" style="color:var(--crit);background:var(--crit-bg)">revoked</span>
<p style="margin:12px 0 0"><button class="btn solid">+ Add secret</button> <button class="btn">Fill value…</button> <a href="#">a link</a></p></div>"""
texts=["ink","ink-soft","steel","brass","verdigris","ok","warn","request","neutral-state","crit"]
surfaces=["paper","paper-raised","brass-soft","verdigris-soft","warn-bg"]
rows=""
for th,M in (("light",L),("dark",D)):
  for tx in texts:
    rs=[ratio(hexof(M[tx]),hexof(M[s])) for s in surfaces]
    rows+=f"<tr><td>{th}</td><td class=mono>--{tx}</td>"+"".join(f"<td>{r:.2f}</td>" for r in rs)+"</tr>"
swatches=lambda M,cls: f'<div class="sw {cls}" style="padding:12px;background:var(--paper)">'+"".join(f'<div class="chip"><b style="background:{hexof(v)}"></b><span class=mono>--{k}</span><br><span class=muted>{hexof(v)}</span></div>' for k,v in M.items())+"</div>"
prev=head("Portunus tokens preview")+f"""<body class="light"><main>
<h1>Portunus design tokens</h1><p class="muted">Generated from <code>tokens.json</code> (source <code>tokens.py</code>). The console reads the same values from <code>ui/app/tokens.css</code>.</p>
<h2>In use</h2><div class="pair">{sample("light")}{sample("dark")}</div>
<h2>Colour, light</h2>{swatches(L,"light")}
<h2>Colour, dark</h2>{swatches(D,"dark")}
<h2>Contrast (WCAG 2, text on surface; all must be ≥ 4.5)</h2>
<table><tr><th>theme</th><th>text</th>{"".join(f"<th>on --{s}</th>" for s in surfaces)}</tr>{rows}</table>
<h2>Type, space, radius, motion</h2>
<p><span style="font:600 22px Futura,'Century Gothic',system-ui;letter-spacing:.04em">PORTUNUS display</span> · <span>system-ui body</span> · <span class=mono>ui-monospace identifiers</span></p>
<p class=mono style="font-size:13px">fontSize xs .6875 · sm .78125 · md .875 · base .9375 · lg 1.125 · xl 1.375 (rem)<br>space 4 8 12 16 24 32 48 (px) · radius sm 4 · md 6 · lg 10 · pill 999<br>motion fast 120ms · base 180ms · slow 260ms · ease cubic-bezier(.2,.8,.2,1); none under prefers-reduced-motion</p>
</main></body></html>"""
open(f"{B}/tokens-preview.html","w").write(prev)
guide=head("Portunus brand guide")+f"""<body class="light"><main>
<div style="display:flex;gap:16px;align-items:center"><img src="../../ui/app/icon.png" width="64" height="64" alt="Portunus key mark" style="border-radius:14px"><div><h1>PORTUNUS</h1><div class="muted">A calm, precise custodian of the boundary between an agent and a vault.</div></div></div>
<h2>1. Personality and voice</h2><p>Plainspoken, accountable, quiet. Say what happened to the value (“No value was released”). Name references, never secrets, and use fictional examples such as <code>demo-deploy</code>. Call a stub a stub. Pair every status colour with a word.</p>
<h2>2. Colour</h2><p>Brass is the brand accent (links, active tab, focus, primary action); verdigris marks selection; ink and porcelain carry the text and surfaces. Status colours are always paired with a label.</p>{swatches(L,"light")}{swatches(D,"dark")}
<h2>3. Typography</h2><p>Console: Futura stack for the wordmark and small headings, system-ui for prose, ui-monospace for reference names, commands and counts (tabular numerals). No web fonts in the console: it runs offline and inside the desktop app. Pages: Cinzel for display, Inter for body, IBM Plex Mono for code.</p>
<h2>4. Spacing and shape</h2><p class=mono>4 · 8 · 12 · 16 · 24 · 32 · 48 px; radius 4 / 6 / 10 / pill. Hairline dividers, no heavy shadows in the console.</p>
<h2>5. Components</h2><div class="pair">{sample("light")}{sample("dark")}</div>
<h2>6. Logo</h2><p>The shipped mark is the brass key on a near-black rounded square (<code>ui/app/icon.png</code>, the desktop icons, and <code>assets/hero-key.png</code> on the Pages site). Keep it. Clear space: one bow width on every side; never recolour the key.</p>
<section class="logos"><p>Optional image-model explorations, offered as ideas only: <a href="logo-explorations/">logo-explorations/</a> (open the newest folder's <code>contact-sheet.html</code>). Nothing there replaces the shipped key; record a pick in that folder's <code>selected.yaml</code> if you want one refined.</p></section>
</main></body></html>"""
open(f"{B}/brand-guide.html","w").write(guide)
print("ok")
