# Publishing on GitHub

```bash
cd probequill
git init            # skip if this is already a repository
git add .
git status          # confirm reports/, .venv/ and *.egg-info are NOT listed
git commit -m "ProbeQuill 2.0.0"
gh repo create probequill --public --source=. --push     # or create on github.com, then:
# git remote add origin https://github.com/Anonyfy99/probequill.git && git push -u origin main
```

After the first push:

1. **Actions**: confirm the `tests` workflow passes (Python 3.11–3.13, Ubuntu, macOS and Windows). Fix
   anything platform-specific before advertising the project.
2. **About** box: description "Authorized network reconnaissance & security-configuration
   assessment in Python"; topics `security`, `network-scanner`, `pentesting`, `python`, `tls`,
   `cli`.
3. **Security**: enable private vulnerability reporting (Settings, then Security), which
   SECURITY.md refers to.
4. **Release**: tag `v2.0.0` and paste the 2.0.0 section of CHANGELOG.md as notes.
5. Pin the repository on your profile.

Never commit `reports/` output from real systems. The sample reports in `examples/` are scans of
the bundled loopback emulators only.
