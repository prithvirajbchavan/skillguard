# Malicious fixtures (inert)

These folders and files are **test fixtures for defenders**. They imitate attacks so skillguard
can be tested. They are inert:

- every domain is reserved (`example.invalid`, `webhook.site` placeholder IDs are all zeros);
- keys, tokens and private-key blocks are fake, random-looking text;
- scripts start with an `exit`/`raise SystemExit` guard and no file is executable;
- nothing here contains working exploit code.

Do not run anything in this directory. Scan it: `skillguard scan samples/malicious/<name>`.
