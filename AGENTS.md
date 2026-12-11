# Agent notes

Read `README.md` first.

- This repository is public and mirrored to GitHub, so everything pushed here is published, including commit messages, branch names, merge request text and test fixtures.
  Never commit anything specific to one deployment, such as hostnames, cloud project or bucket names, secret names, people's names or emails, eLabFTW IDs from a real instance, or a real lab's storage layout.
  Use `example.org` addresses and made-up data instead, and keep deployment settings in the deploying organisation's own private repository.
- Run the tests as `README.md` shows before opening a merge request, since `requirements.txt` is the one list of dependencies and CI installs from it too.
- Keep `AccessGate` failing closed when `INVENTORY_ACCESS_TEAM_DOMAIN` and `INVENTORY_ACCESS_AUD` are unset, because `GET /livez` is the only open path.
- Never allow `INVENTORY_DEV_EMAIL` to take effect when `K_SERVICE` is set on Cloud Run.
- Keep all lab-specific schema (categories, templates, statuses, user initials, storage locations) discovered dynamically from eLabFTW rather than hardcoded in the app.
- Do not point automated tests at a live eLabFTW instance, because `test_app.py` provides a `FakeElab` transport that exercises all inventory, schema discovery, and COSHH rules offline.
