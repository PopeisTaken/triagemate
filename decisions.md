# Design Decisions

A log of every significant choice in TriageMate, what I considered, and why I chose what I did.
Format: **Decision → Alternatives → Reason → Trade-off.**

---

## D1. Suricata as the IDS
*Date: 2026-11-09*

- **Decision:** Use Suricata to generate alerts.
- **Alternatives considered:**
  - **Snort 3:** capable signature IDS, but its JSON output and free rule access are less convenient for a Python pipeline.
  - **Zeek:** excellent network metadata logging, but it produces behaviour logs, not "this is malicious" alerts to triage.
  - **Wazuh / OSSEC:** host-based (endpoint) detection, which would be a different project.
  - **Security Onion:** a full platform (bundles Suricata + Zeek + Elastic). Too heavy for a laptop-based project.
- **Reason:**
  1. Native structured JSON output (`eve.json`), so it's easy to parse and pass to an LLM.
  2. Offline PCAP mode (`-r`), so results are reproducible without a live lab.
  3. Free production-grade ruleset (ET Open).
  4. Used in real SOCs and builds on my earlier Splunk + Suricata project.
- **Trade-off:** Signature-based only. It misses behaviour that no rule describes. Zeek context is planned as future work.

## D2. WSL2 instead of a full virtual machine
*Date: 2026-11-09*

- **Decision:** Run Suricata and the pipeline in WSL2 (Ubuntu).
- **Alternatives:** VirtualBox / VMware / Hyper-V VM.
- **Reason:** The pipeline only *reads recorded traffic*. Nothing executes and nothing touches a live network, so full VM isolation isn't needed. WSL is lighter on my laptop and integrates directly with VS Code.
- **Trade-off / mitigation:** WSL can see Windows drives (`/mnt/c`). All project data is kept inside the Linux filesystem (`~/triagemate`), never under `/mnt/c`.
- **Would switch to a VM if:** capturing live lab traffic or detonating malware samples.

## D3. Public malware PCAPs as the data source
*Date: 2026-11-09*

- **Decision:** Use exercise PCAPs from malware-traffic-analysis.net, replayed offline through Suricata.
- **Reason:** Realistic infection traffic, freely available and reproducible. Anyone can re-run my pipeline on the same input.
- **Safety:** Only PCAP zips are downloaded (no malware sample zips). They're extracted inside WSL, never in Windows Explorer.

## D4. Keep data and secrets out of Git
*Date: 2026-11-09*

- **Decision:** `.gitignore` excludes `data/pcaps/`, `data/output/` and `.env`.
- **Reason:** Malware captures don't belong on GitHub, Suricata output is regenerated on every run, and `.env` will hold an API key in week 2.

## D5. Run Suricata as root, then change output ownership
*Date: 2026-12-03*

- **Decision:** Run `sudo suricata ...` **without** `--user`, then `sudo chown -R ojosa:ojosa data/output`.
- **Alternative tried:** `--user ojosa` (drop privileges to my user).
- **Reason:** `--user` dropped privileges *before* Suricata loaded its config and rules, which live in root-only folders. Result: permission errors and **0 rules loaded** (see troubleshooting T6).
- **Trade-off:** Suricata runs with full privileges. Acceptable for offline analysis of a file. For a production sensor I'd give the `suricata` user/group read access to config and rules instead.

## D6. Pass the rules file explicitly with `-S`
*Date: 2026-12-03*

- **Decision:** Always run with `-S /var/lib/suricata/rules/suricata.rules`.
- **Reason:** Explicit beats implicit. The run doesn't depend on whatever rule path is set in `suricata.yaml`.

## D7. Clear output before every run
*Date: 2026-12-03*

- **Decision:** `rm -f data/output/*` before each Suricata run.
- **Reason:** Suricata **appends** to `eve.json` rather than overwriting it. Without clearing, results from different runs mix together and alert counts become wrong without any warning.

## D8. Use ET rule metadata as ground truth for ATT&CK mapping
*Date: 2026-12-03*

- **Decision:** Extract `alert.metadata.mitre_technique_id` from ET rules and use it to automatically check the LLM's ATT&CK mapping.
- **Reason:** ET rule authors already tag many rules (e.g. `T1189` Drive-by Compromise). This gives an independent, expert-labelled reference, which is stronger than only grading against my own labels.
- **Caveat:** The field is a **list** and is **missing** on `SURICATA ...` engine/anomaly rules. The parser has to handle both cases.

## D9. Extract the real indicator, not just IPs
*Date: 2026-12-03*

- **Decision:** The parser extracts an `indicator` field from `dns.queries[0].rrname`, `http.hostname` or `tls.sni` depending on `app_proto`.
- **Reason:** In the first real alert, the IPs were an internal workstation and the internal DNS server. The actual malicious indicator was the **domain** (`aatthews.cfd`). Triage based only on IPs would miss the point.

---

## Open decisions (to settle in week 2)
- **LLM backend:** API (Claude/OpenAI) vs. local (Ollama) vs. API first with local as an option.
- **Interface:** CLI vs. Streamlit.
