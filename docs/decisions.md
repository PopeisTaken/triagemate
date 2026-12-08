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


## D10. Report skipped lines instead of dropping them silently
*Date: 2026-12-07*

- **Decision:** The parser counts malformed JSON lines and prints one warning after reading the file.
- **Reason:** A security tool should never lose data without saying so. If a corrupted log caused hundreds of lines to be skipped, silently ignoring them would hide the problem. It's the same lesson as the zero-rules bug (T5): "running" isn't the same as "working".

## D11. Group alerts by `signature_id`
*Date: 2026-12-07*

- **Decision:** Group alerts into summaries keyed by `signature_id`.
- **Alternatives considered:**
  - **`src_ip`:** matches how analysts investigate ("what else did this host do?"), but as the only grouping it mixes noise with real threats in one group, depends on traffic direction (a victim can be the source *or* the destination), has no time limit, and merges users behind NAT/proxies.
  - **`indicator` (domain):** links different rules about the same threat, but many alerts have no indicator, and shared domains (CDNs) would merge unrelated activity.
- **Reason:** Simple, predictable, and the standard way to deduplicate alerts. Rule IDs stay stable even when rule text is updated.
- **Result:** 16 alerts → 4 groups. The real threat (LandUpdate808, 2 alerts, severity 1) sorts to the top, and the loudest group (HTTP header repetition, 10 alerts, severity 3) sorts to the bottom.
- **Trade-off:** One packet that triggers two rules (e.g. the LandUpdate808 rule and the generic `.cfd` rule) ends up in two separate groups.
- **Planned (v2):** An incident layer above the groups that links them by **internal host** (whichever IP is private, regardless of direction) or shared indicator, within a time window.

## Known limitations
- **Timestamps are compared as text.** `first_seen` / `last_seen` use `min`/`max` on timestamp strings, which is correct only when all events share one UTC offset (true for a single PCAP). Combining sensors in different timezones would need proper parsing with `datetime.fromisoformat()`.
- **Severity ties keep first-seen order.** Groups with equal severity aren't sorted further. A possible tiebreak is alert count, descending

## D12. Claude API as the LLM backend
*Date: 2026-12-08*

- **Decision:** Use the Claude API (Haiku for development) rather than a local model via Ollama.
- **Reason:** Much stronger reasoning and more reliable structured output than the small models my laptop can run locally, at a low cost for the whole project.
- **Security controls:** dedicated project-only key stored in `.env` (gitignored, `chmod 600`), `.env.example` committed as a template, prepaid credit with auto-reload off and a spending limit.
- **Trade-off:** Alert data isnt only stored in my machine. Ollama is planned as an optional "local/private mode" later on in the project.

## D13. Mask internal IPs before sending data to the API
*Date: 2026-12-08*

- **Decision:** Replace internal (private) IPs in `src_ips`, `dest_ips` and `indicators` with consistent placeholders (`<INTERNAL_HOST_n>`) before any API call. The real-IP mapping stays local and is used to restore IPs in the results.
- **Reason:** Internal network details shouldn't be sent to a third party. External IPs and domains are public and kept, because the model needs them as context.
- **Why `indicators` too:** HTTP `Host` headers can contain a raw IP, so an internal IP could leak through that field.
- **Why `<...>` placeholders:** without an end marker, `INTERNAL_HOST_1` is the start of `INTERNAL_HOST_10`, so unmasking would silently corrupt IPs once there are 10+ hosts. Verified with a test case.
- **Known limitation:** internal *hostnames* (e.g. `dc01.corp.local`) aren't masked. Planned: mask configured internal domains.
