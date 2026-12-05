#!/usr/bin/env python3
"""Render every page in build/templates/pages/ with Jinja2 -> site/."""
import hashlib
import os
from jinja2 import Environment, FileSystemLoader

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATES_DIR = os.path.join(HERE, "templates")
PAGES_DIR = os.path.join(TEMPLATES_DIR, "pages")
SITE_DIR = os.path.normpath(os.path.join(HERE, "..", "site"))

# Compute short cache-busting hash from styles.css + JS files
hasher = hashlib.md5()
for rel_asset in ["assets/css/styles.css", "assets/js/main.js", "assets/js/orion-3d.js"]:
    ap = os.path.join(SITE_DIR, rel_asset)
    if os.path.exists(ap):
        with open(ap, "rb") as af:
            hasher.update(af.read())
ASSET_V = hasher.hexdigest()[:10]

env = Environment(loader=FileSystemLoader(TEMPLATES_DIR), autoescape=False)

count = 0
for root, dirs, files in os.walk(PAGES_DIR):
    for fname in files:
        if not fname.endswith(".html"):
            continue
        abs_src = os.path.join(root, fname)
        rel = os.path.relpath(abs_src, PAGES_DIR)          # e.g. "blog/index.html"
        rel_posix = rel.replace(os.sep, "/")
        tpl = env.get_template(f"pages/{rel_posix}")

        if fname == "index.html":
            page_path = "/" + os.path.dirname(rel_posix)
            if page_path != "/":
                page_path += "/"
        else:
            page_path = "/" + rel_posix

        # Relative prefix back to the site root, so every internal link/asset
        # works whether the site is hosted at a domain root (e.g. web.orion.ai/)
        # or under a sub-path (e.g. username.github.io/web.orion.ai/).
        dirname = os.path.dirname(rel_posix)
        depth = 0 if dirname == "" else dirname.count("/") + 1
        base = "../" * depth if depth else "./"

        html = tpl.render(page_path=page_path, base=base, asset_v=ASSET_V)

        out_path = os.path.join(SITE_DIR, rel)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(html)
        count += 1
        print(f"  {rel_posix:40s} -> site/{rel}")

print(f"\nBuilt {count} pages into {SITE_DIR}")
