# cyber-shield-site

Read-only assessment scripts for client visits are in `checks/`. They are run from a USB drive on the client's computer. They are not part of the public site.

`main` does not have a GitHub Pages workflow yet. The draft site workflow (pull request #1) uploads the whole repository (`path: "."`). Before that workflow deploys, the Pages artifact must exclude `checks/` so the assessment scripts are not published. See `checks/README.md`.
