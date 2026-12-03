# Command Reference

Every command I used in TriageMate, what it does, and what each flag means.

---

## Running Suricata

```bash
rm -f data/output/*
sudo suricata -r data/pcaps/<file>.pcap -l data/output/ -k none -S /var/lib/suricata/rules/suricata.rules
sudo chown -R ojosa:ojosa data/output
```

| Part | Meaning |
|---|---|
| `rm -f data/output/*` | Delete the previous run's output. `-f` = force (no complaint if empty). Needed because Suricata **appends** to `eve.json`. |
| `sudo` | Run with admin rights. Suricata needs them to read its config and rules. |
| `-r <file>` | **R**ead a recorded PCAP (offline mode) instead of a live network interface |
| `-l <dir>` | **L**og directory for output (`eve.json`, `suricata.log`, `stats.log`, `fast.log`) |
| `-k none` | Disable checksum validation. Captured packets often have "bad" checksums because of NIC offloading, and would otherwise be ignored. |
| `-S <file>` | Use exactly this rules file, ignoring the config file's rule settings |
| `chown -R ojosa:ojosa` | **Ch**ange **own**er (user:group) **R**ecursively, so the output files are mine rather than root's |

 Don't use `--user` (see troubleshooting T6). Don't put `\` in the middle of a one-line command (T7).

## Managing rules

```bash
sudo suricata-update
sudo ls -lh /var/lib/suricata/rules/
```

| Command | Meaning |
|---|---|
| `suricata-update` | Downloads the ET Open ruleset and writes it to `/var/lib/suricata/rules/suricata.rules` |
| `ls -lh` | List files in **l**ong format with **h**uman-readable sizes. Needs `sudo` here because the rules folder is root-only. |

## Checking the engine log

```bash
grep -i -E "rule|signature" data/output/suricata.log
```

| Part | Meaning |
|---|---|
| `grep` | Search a file for matching text |
| `-i` | Makes it Case insensitive |
| `-E` | Extended regex, so `rule\|signature` means "rule OR signature" |

Healthy run: `53645 rules successfully loaded`.  Broken run: `0 signatures processed`.

## Querying eve.json with jq

`eve.json` is **JSON Lines**: one JSON object per line, one line per event. `jq` is a command-line JSON query tool.

```bash
# Count alerts
jq -c 'select(.event_type=="alert")' data/output/eve.json | wc -l
```

| Part | Meaning |
|---|---|
| `-c` | **C**ompact output (one object per line) |
| `select(cond)` | Keep only objects where the condition is true |
| `.event_type` | The `event_type` field. `.` = the current object. |
| `\|` (outside quotes) | Shell pipe: send output to the next command |
| `wc -l` | Count lines (= number of alerts) |

```bash
# Breakdown of all event types
jq -r '.event_type' data/output/eve.json | sort | uniq -c | sort -rn
```

| Part | Meaning |
|---|---|
| `-r` | **R**aw output, without quotes around strings |
| `sort` | Put identical lines next to each other (needed by `uniq`) |
| `uniq -c` | Collapse repeated lines and **c**ount them |
| `sort -rn` | Sort **n**umerically in **r**everse (biggest first) |

```bash
# Most frequent alert signatures
jq -r 'select(.event_type=="alert") | .alert.signature' data/output/eve.json | sort | uniq -c | sort -rn | head -15
```

| Part | Meaning |
|---|---|
| `\|` (inside the jq quotes) | jq's own pipe: filter alerts, *then* extract a field |
| `.alert.signature` | Nested field: `signature` inside the `alert` object |
| `head -15` | Show only the first 15 lines |

```bash
# Show one alert, pretty-printed
jq -c 'select(.event_type=="alert")' data/output/eve.json | head -1 | jq .
```

| Part | Meaning |
|---|---|
| `head -1` | First line only (the number **one**, I often mistook it as a lowercase L) |
| `jq .` | Re-print the whole object with indentation |

Note: jq returns `null` for fields that don't exist instead of erroring, so a typo like `.even_type` fails.

## Files and folders

| Command | Meaning |
|---|---|
| `mkdir -p data/pcaps data/output` | Make directories. `-p` creates parent folders too, with no error if they already exist. |
| `mv <src> <dest>` | Move or rename a file or folder |
| `rm -r <folder>` | Remove a folder and everything in it (**r**ecursive) |
| `find ~ -name "*.pcap"` | Search the home folder for files matching a pattern |
| `sudo find / -iname "*x*" -not -path "/mnt/*" 2>/dev/null` | Search the whole Linux filesystem, case-insensitive, skipping Windows drives. `2>/dev/null` hides permission errors. |
| `ls -a` | List all files, including hidden ones starting with `.` (e.g. `.gitignore`) |
| `pwd` | **P**rint **w**orking **d**irectory (where am I?) |
| `7z x <file>.zip` | E**x**tract a zip, including AES-encrypted ones that `unzip` can't handle |

## WSL and users

| Command | Meaning |
|---|---|
| `wsl -u root` (PowerShell) | Open WSL as root without a password |
| `passwd ojosa` | Set a new password for user `ojosa` |
| `exit` / Ctrl+D | Leave the current shell (e.g. get out of a root shell) |
| `sudo whoami` | Check sudo works. Prints `root`. |

## Git

| Command | Meaning |
|---|---|
| `git status` | Show changed, staged and untracked files. Used to confirm PCAPs are ignored. |
| `git remote -v` | Show the GitHub URL the repo pushes to |
| `git remote set-url origin <url>` | Change that URL (silent on success) |
| `git rm -r --cached <path>` | Stop tracking a file **without** deleting it from disk |
| `git add <path>` | Stage changes for the next commit |
| `git commit -m "msg"` | Save a snapshot with a message |
| `git push` | Upload commits to GitHub |
