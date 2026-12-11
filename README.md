# Folsom Cyber Shield

Unlisted draft of a one-page site for Folsom Cyber Shield, a local cybersecurity service for small businesses and homes in Sacramento and Folsom, California.

Search engines are asked to stay away until launch: every page has `noindex, nofollow`, and `robots.txt` disallows all crawlers. A banner on the page reads “Draft preview - not yet public”.

Expected GitHub Pages URL, after Pages is enabled and `main` has been deployed:

https://njulrich.github.io/cyber-shield-site/

## Files

| File | Purpose |
| --- | --- |
| `index.html` | Page structure and landing copy |
| `styles.css` | All styling. System fonts only |
| `thanks.html` | Page the form sends people to after a successful submit |
| `shield.svg` | Mark, also used as the favicon |
| `robots.txt` | Disallows every crawler |
| `.github/workflows/pages.yml` | Deploys the site from `main` with GitHub Actions |

There is no build step. Open `index.html` in a browser, or from this folder run:

```bash
python3 -m http.server 8765
```

Then visit `http://127.0.0.1:8765/`.

## Edit the copy

The visible wording in `index.html` is the landing copy. Each block is marked with an HTML comment such as `SECTION: hero`. Change the words inside that section and leave the tags and `id`s in place so links keep working.

The business name is the phrase `Folsom Cyber Shield`. It appears in the `<title>`, the header, the footer, and the form’s email subject. The same name is in `thanks.html`. Search for that phrase to rename the business.

Do not add prices. The ask stays a free quote.

`thanks.html` repeats the header, the draft banner, and the footer. If you change those, update both files.

## Set the form email

The contact form posts to [FormSubmit](https://formsubmit.co/). The endpoint is only in the form’s `action` in `index.html`:

```html
<form action="https://formsubmit.co/REPLACE_WITH_EMAIL" method="POST">
```

Replace `REPLACE_WITH_EMAIL` with the inbox that should receive quote requests. Do not commit a personal address if this repo should stay free of real emails. After the first real submit, FormSubmit emails that inbox a confirmation link. Until that link is opened, messages are not delivered.

The form asks for name, email, phone (optional), home or business, roughly how many people and devices, what’s worrying them, and the best time to reach them. The line under the button says the info is used only to reply.

The hidden `_honey` field is a honeypot. Leave it empty and in the form. Visitors are sent to `thanks.html` on the published site (`_next`). That address is not the form endpoint.

## Publish

Merging to `main` runs **Deploy GitHub Pages**. The workflow uses `actions/configure-pages` with `enablement: true`, then `upload-pages-artifact` and `deploy-pages`.

`enablement: true` cannot turn Pages on by itself. The Actions `GITHUB_TOKEN` is not allowed to create a Pages site. Someone with admin access on the repo has to do this once:

1. Merge the site onto `main` so `.github/workflows/pages.yml` is on the default branch.
2. Open **Settings → Pages → Build and deployment** and set **Source** to **GitHub Actions**.
3. If the first Actions run failed because Pages was still off, open the **Actions** tab and re-run **Deploy GitHub Pages**.

The workflow copies only the public site into `_site` and uploads that folder: `index.html`, `styles.css`, `thanks.html`, `robots.txt`, and image assets in the repo root (such as `shield.svg`). `checks/` and the rest of the repo are not published. No framework and no analytics.
