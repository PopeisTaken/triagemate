# Troubleshooting Log

Real problems I hit while building TriageMate, how I diagnosed them and how I fixed them.
Format: **Symptom → Cause → Fix → Lesson.**

---

## T1. `cd ~/TriageMate-`: No such file or directory
*2026-11-09*

- **Symptom:** Couldn't enter the project folder in WSL.
- **Cause:** The repo existed on GitHub/Windows but had never been cloned into the WSL Linux home directory. WSL had also opened in `/mnt/c/WINDOWS/system32` because it was launched from an admin terminal.
- **Fix:** Cloned the repo into `~` and renamed it on GitHub from `TriageMate-` to `triagemate`. Updated the local remote with `git remote set-url` and renamed the folder with `mv`.
- **Lesson:** `git remote set-url` prints nothing on success and only changes the *local* pointer to GitHub. Renaming on GitHub, the remote URL and the local folder are three separate steps.

## T2. Suricata: "pcap file … No such file or directory"

- **Symptom:** Suricata couldn't find the PCAP, and `find ~ -name "*.pcap*"` returned nothing.
- **Causes (several at once):**
  1. I ran `find` while logged in as **root**, so `~` meant `/root`, not `/home/ojosa`.
  2. Extracting the zip had created a **folder** called `2026-09-11-traffic-analysis-exercise.pcap` with the real PCAP *inside* it.
  3. The `data/pcaps/` and `data/output/` folders had never been created.
  4. A typo in the filename (missing `-exercise`).
- **Fix:** Created the folders with `mkdir -p`, moved the real PCAP into `data/pcaps/`, deleted the empty folder and the zip.
- **Lesson:** A name ending in `.pcap` isn't necessarily a file. Use `ls -l` (the first character is `d` for a directory) and Tab completion to avoid typos.

## T3. Files owned by root / "Permission denied" in Explorer


- **Symptom:** Windows Explorer couldn't open the project folder in WSL.
- **Cause:** Files created while working as root, or by `sudo` commands, were owned by root. Explorer accesses WSL as my normal user.
- **Fix:** `sudo chown -R ojosa:ojosa ~/triagemate`
- **Lesson:** Work as a normal user and use `sudo` per command, not a root shell.

## T4. Forgotten sudo password


- **Fix (not needed in the end, but documented):** From PowerShell, `wsl -u root`, then `passwd ojosa`.
- **Lesson:** The sudo password is the Linux user's password, separate from the Windows account.

## T5. Zero alerts on first run


- **Symptom:** Suricata processed the PCAP (1,272 events in `eve.json`) but produced **no alerts**.
- **Diagnosis:** `grep -i -E "rule|signature" data/output/suricata.log` showed:
  - `No rule files match the pattern /var/lib/suricata/rules/suricata.rules`
  - `0 signatures processed`
- **Cause:** The ET Open ruleset had never been downloaded.
- **Fix:** `sudo suricata-update` (downloaded 45 MB of rules).
- **Lesson:** **An IDS that runs without errors isn't necessarily detecting anything.** Always check the rule count in the engine log. A sensor silently running with no rules is a real-world failure mode.

## T6. `--user` caused permission errors and 0 rules loaded


- **Symptom:** After downloading rules, Suricata still loaded 0 rules and showed `Permission denied` for `/etc/suricata/classification.config`, `reference.config` and `threshold.config`.
- **Cause:** `--user ojosa` makes Suricata drop root privileges *before* reading its config and rules, which are in root-only directories.
- **Fix:** Removed `--user`. Suricata now runs as root, and I `chown` the output afterwards. (See decision D5.)
- **Result:** `53,645 rules successfully loaded`.

## T7. "bpf compilation error … syntax error"


- **Symptom:** Suricata skipped the PCAP with a BPF filter error.
- **Cause:** I typed a multi-line command on a single line, including the `\`. A backslash mid-line escapes the following space, so ` -S /var/lib/...` became one argument. Suricata treats leftover arguments as a **BPF packet filter**, and this one couldn't be parsed.
- **Fix:** Removed the `\` when typing on one line.
- **Lesson:** `\` only means "continued on next line" when it's the very last character on a line.

## T8. Small command typos


- `jq -r '.even_type'` returned `null` 1,272 times. **jq doesn't error on fields that don't exist. It silently returns `null`.** Correct field: `.event_type`.
- `head -l` (lowercase L) instead of `head -1` (the number one) gave "unexpected argument".
- Windows left `*.Zone.Identifier` files beside files moved through Explorer. These are harmless "downloaded from the internet" tags, deleted with `rm -f *Zone.Identifier`.

---

## Results after fixes (2026-12-03)

| Metric | Value |
|---|---|
| PCAP | `2026-09-11-traffic-analysis-exercise.pcap` (58 MB) |
| Packets read | 73,779 |
| Rules loaded | 53,645 (ET Open) |
| Total events in `eve.json` | 1,272 |
| Alerts | 16 |
| Unique signatures | 4 |

Top signatures:

| Count | Signature |
|---|---|
| 10 | SURICATA HTTP Response excessive header repetition |
| 2 | SURICATA STREAM excessive retransmissions |
| 2 | ET INFO Observed DNS Query to .cfd TLD |
| 2 | ET EXPLOIT_KIT LandUpdate808 Domain in DNS Lookup (aatthews .cfd) |

**Observation:** The noisiest alert (engine anomaly, 10 hits) is probably the least important. The LandUpdate808 hits (2) show a workstation (`10.9.11.135`) looking up a domain tied to a fake-browser-update campaign. *The loudest alert isn't the most dangerous one.* This is the core problem TriageMate is meant to address.

## T9. `data/` showed up in `git status`
*2026-12-03*

- **Symptom:** `git status` listed `data/` as untracked, so the malware PCAP could have been committed.
- **Cause:** `.gitignore` had never actually been created.
- **Fix:** Created `.gitignore` covering `data/pcaps/`, `data/output/`, `.env` and Python clutter.
- **Lesson:** Always run `git status` before `git add`. Caught before anything reached the public repo.

## T10. "Divergent branches" on `git pull`
*2026-12-07*

- **Symptom:** `fatal: Need to specify how to reconcile divergent branches.`
- **Cause:** Files had been uploaded through the GitHub website while a separate local commit existed, so each side had commits the other didn't.
- **Fix:** `git pull --no-rebase` (merge), then `git rm` to remove the duplicate docs uploaded to the repo root, keeping the `docs/` folder. Set `git config --global pull.rebase false` as the default.

## T11. README links broken after the merge
*2026-12-07*

- **Symptom:** The README's documentation links returned 404.
- **Cause:** The README version kept from the merge linked to root paths (`/blob/main/decisions.md`), but the docs live in `docs/`.
- **Fix:** Switched to relative links (`docs/decisions.md`), which also survive repo renames.

## T12. `NameError` when importing the parser
*2026-12-07*

- **Symptom:** `python3 -m triagemate.grouping` crashed with `NameError: name 'alerts' is not defined` in `parser.py`.
- **Cause:** **Importing a module runs all of its top-level code.** A loop at the bottom of `parser.py` sat outside `if __name__ == "__main__":`, so it ran during the import, before `alerts` existed.
- **Fix:** I indented the code properly 
- 
