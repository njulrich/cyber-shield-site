# Folsom Cyber Shield

Unlisted draft of a one-page site for Folsom Cyber Shield, a local cybersecurity service for small businesses and homes in Sacramento and Folsom, California.

Search engines are asked to stay away until launch: every page has `noindex, nofollow`, and `robots.txt` disallows all crawlers. A banner on the page reads “Draft - placeholder copy”.

Expected GitHub Pages URL, after Pages is enabled and `main` has been deployed:

https://njulrich.github.io/cyber-shield-site/

## Files

| File | Purpose |
| --- | --- |
| `index.html` | Page structure and placeholder copy |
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

Placeholder text is meant to be replaced. A later pass will supply the final wording.

In `index.html`, each block is marked with an HTML comment such as `SECTION: hero`. Replace the words inside that section. Leave the tags, `id`s, and the form fields where they are, so links and the layout keep working.

The business name is the phrase `Folsom Cyber Shield`. It appears in the `<title>`, the header, the footer, and the form’s email subject. The same name is in `thanks.html`. Search for that phrase to rename the business.

Do not add prices. Quote requests stay “free quote” until real pricing exists.

`thanks.html` repeats the header and footer. If you change those, update both files.

## Set the form email

The contact form posts to [FormSubmit](https://formsubmit.co/). The endpoint is only in the form’s `action` in `index.html`:

```html
<form action="https://formsubmit.co/REPLACE_WITH_EMAIL" method="POST">
```

Replace `REPLACE_WITH_EMAIL` with the inbox that should receive quote requests. Do not commit a personal address if this repo should stay free of real emails. After the first real submit, FormSubmit emails that inbox a confirmation link. Until that link is opened, messages are not delivered.

Then delete the paragraph with `id="form-note"` (the line that says messages are not delivered yet).

The hidden `_honey` field is a honeypot. Leave it empty and in the form. Visitors are sent to `thanks.html` on the published site (`_next`). That address is not the form endpoint.

## Publish

Merging to `main` runs **Deploy GitHub Pages**. The workflow uses `actions/configure-pages` with `enablement: true`, then `upload-pages-artifact` and `deploy-pages`.

`enablement: true` cannot turn Pages on by itself. The Actions `GITHUB_TOKEN` is not allowed to create a Pages site. Someone with admin access on the repo has to do this once:

1. Merge the site onto `main` so `.github/workflows/pages.yml` is on the default branch.
2. Open **Settings → Pages → Build and deployment** and set **Source** to **GitHub Actions**.
3. If the first Actions run failed because Pages was still off, open the **Actions** tab and re-run **Deploy GitHub Pages**.

The site is served from the repository root (`index.html`, `styles.css`, and the other files). No framework and no analytics.
