# Hosting the Orion marketing site

This is a fully static site (HTML/CSS/JS, no backend, no build step required
at deploy time — it's already built). Every "Buy & Download" / "Get Orion"
button opens a "coming soon" modal instead of doing anything real, by design.

All internal links and asset paths (CSS/JS/images/pages) are
relative, so the site works correctly both at a domain root (e.g.
`https://web.orion.ai/`) and under a sub-path (e.g.
`https://username.github.io/web.orion.ai/`) — no custom domain required
for any option below, GitHub Pages included.

---

## Option A — Netlify (recommended: fastest, no domain required)

Netlify serves whatever you give it at the root of a free `*.netlify.app`
subdomain, so the root-relative paths above just work with zero config.

1. Create a free account at https://app.netlify.com (GitHub login is fine).
2. Click **Add new site → Deploy manually**.
3. Drag the unzipped `site/` folder (the folder itself, not a zip) onto the
   upload area.
4. Netlify deploys it instantly and gives you a URL like
   `https://random-name-123.netlify.app`. You can rename the subdomain for
   free in **Site settings → Domain management → Options → Edit site name**.
5. Later, if you buy `orion.ai`, you can attach it in the same **Domain
   management** screen and Netlify issues a free HTTPS certificate for it
   automatically.

To get auto-redeploys when you push to GitHub instead of drag-and-drop:
**Add new site → Import an existing project**, pick
`badsectors4u-arch/web.orion.ai`, leave the build command empty, and set
**Publish directory** to the repo path that contains this `index.html`
(e.g. `site` if you keep this folder name, or `.` if you push its contents
to the repo root).

---

## Option B — Vercel (same idea as Netlify)

1. Create a free account at https://vercel.com.
2. **Add New → Project**, import `badsectors4u-arch/web.orion.ai`.
3. Framework preset: **Other**. Build command: leave blank. Output
   directory: the folder containing this `index.html`.
4. Deploy. You get a free `*.vercel.app` URL immediately, with a custom
   domain attachable later the same way as Netlify.

---

## Option C — GitHub Pages (works out of the box, no domain needed)

1. Push this site's contents to the `badsectors4u-arch/web.orion.ai` repo
   (see "Pushing to your repo" below). If this account's Pages is already
   serving a portfolio from a `username.github.io` repo, that stays
   completely separate — this repo gets its own URL at a sub-path, it does
   not replace or conflict with the portfolio.
2. In the repo: **Settings → Pages**.
3. Under **Build and deployment → Source**, choose **Deploy from a
   branch**, branch `main`, folder `/ (root)`. Save.
4. GitHub Pages builds and gives you a working URL at
   `https://badsectors4u-arch.github.io/web.orion.ai/` — this works
   correctly as-is, nav/CSS/images/links included.
5. Optional later: if you buy a domain, add a `CNAME` file at the repo
   root containing that domain, point its DNS at GitHub Pages (a `CNAME`
   record to `badsectors4u-arch.github.io` for a subdomain, or 4 `A`
   records to GitHub's IPs for an apex domain — see
   https://docs.github.com/pages/configuring-a-custom-domain-for-your-github-pages-site),
   then set it under **Custom domain** in the same Settings → Pages screen.

### Pushing to your repo (for Option C, or if you just want the code on GitHub regardless of host)

From the unzipped folder:

```bash
cd site          # the folder you unzipped
git init
git remote add origin https://github.com/badsectors4u-arch/web.orion.ai.git
git add .
git commit -m "Orion marketing site"
git branch -M main
git push -u origin main
```

(If the repo already has commits/a README from creating it on GitHub's
website, pull first: `git pull origin main --allow-unrelated-histories`,
resolve any conflict, then push.)

---

## What's "coming soon" and what isn't

- Every pricing/download CTA (`data-coming-soon` in the HTML) opens a
  modal that offers only "Star on GitHub" — no fake email capture, no
  payment form. That's intentional per the current product stage.
- The blog, docs, features, pricing, and legal pages are real written
  content, not placeholders.
- `legal/terms.html`, `legal/privacy.html`, and
  `legal/acceptable-use.html` are drafts and say so on the page — have an
  actual lawyer review them before this goes live for real payments.

## Updating content later

Nothing here requires a build step to host — `site/` (this folder) is the
deployable output, ready to push or drag-and-drop as-is.

The zip also includes a sibling `build/` folder with the Jinja2 page
templates and the `build.py` script that generated everything in `site/`.
Editing templates instead of the raw HTML keeps the header, footer, nav,
and "coming soon" modal consistent across every page automatically. To
regenerate `site/` after editing a template:

```bash
cd build
pip install jinja2 --break-system-packages   # one-time, if not installed
python3 build.py
```

This only rewrites the `.html` pages in `site/` from `build/templates/`;
it doesn't touch `site/assets/` (CSS, JS, images), which you edit directly.
