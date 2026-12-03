# AegisGuard: hand-over summary for the documentation conversation

Written 24 Nov 2026 from the development conversation. Paste or attach this file in the new conversation. Facts here come from what was built and tested; anything not tested is marked **not tested**. More detail for the report is in `company/docs/detection-report-material.md` (sections 1-12).

## 1. Project

AegisGuard is an Asia Pacific University final-year project: a security monitoring system for small companies. Stack: PostgreSQL, Python/FastAPI backend, plain HTML/JS/CSS frontend, Wazuh Manager (Ubuntu VM) with Wazuh agents on Windows endpoints. The report is written in English. The Initial Report (IR) is the authoritative reference for scope; IR objective 4 is "use ML to improve detection of malicious files, phishing websites and abnormal endpoint activity".

Repository folder: `system_2.0\AegisGuard\` (company portal under `company\backend`, `company\frontend`, `company\deploy`, `company\docs`). Public datasets live outside the repository in `Final Year Project\datasets\`.

## 2. What the system does

**Endpoint side.** A one-click Windows installer (.cmd) installs the Wazuh agent and a PowerShell scan agent (runs as a SYSTEM scheduled task). The scan agent watches the Downloads folder (every 5 s, file must be at least 10 s old) and new USB drives (every 3 s), hashes files, reads PE headers (32-bit programs), reads the download source URL (Windows Zone.Identifier) and uploads to `/api/agent/scan`.

**Backend side.**
- Threat-intel lookup: exact match of file hashes, URLs and domains against imported feeds (MalwareBazaar hashes, OpenPhish, Phishing Army, URLhaus-type lists). 993 MalwareBazaar hashes were imported into the real database.
- CVSS v3.1 scoring: one fixed vector per detection kind (`services/cvss.py`), risk score = CVSS x 10. Examples: malicious file 7.8, phishing URL 7.1, malicious command 7.8, password guessing 9.1, BadUSB 6.6. Auto-lock when CVSS >= 7.0 (setting `cvss_lock_from`). Cited basis: Duraz et al. 2024, J.UCS 30(9) (abstract only read; marked [verify] in the report material).
- Behaviour model: Isolation Forest + UEBA-style risk scoring over security events, per-endpoint baselines.
- Auto-lock: every Critical event soft-locks the computer; unlock only from the portal.
- Containment: after a lock, the agent ends the offending process (exact path match plus its child processes, with a protected-process list) and reports back; a Containment event (Info) appears in Security Logs.
- Portal: Dashboard, endpoints with "Recent Problems", Security Logs, PDF reports, per-company login URLs.

## 3. Confirmed versus weak signals (key design idea)

- **Confirmed**: exact threat-list hit (hash / URL / domain) or a precise rule (LOLBAS rules plus own rules). Only confirmed detections may lock the computer.
- **Weak**: a machine-learning guess. Severity capped at Warning, never locks, no pop-up, but it is recorded in the logs.
- Reason: public datasets give optimistic accuracy, and false locks (a Chrome install once locked the PC) are costly for users.

## 4. Machine-learning models (all trained locally, saved, loaded by the backend at start-up)

Saved models in `company/backend/ml_models/`: `command_model.joblib`, `file_model.joblib`, `url_model.joblib`. Charts in `company/backend/ml_reports/{commands,urls,files}` (8 charts each) plus `dataset`. Training scripts: `app/services/ml/commands.py`, `urls.py`, `files.py`; loaders in `ml/runtime.py` (`load_saved_models()`).

### 4.1 Command model (malicious command lines)
- Method: LOLBAS rules (864 exact rules) + own rules (PowerShell IEX with Download*, hidden window with encoded command, bitsadmin /transfer http) + TF-IDF (char 2-5, word 1-2) + logistic regression (C=3, balanced).
- Data: 11,654 commands: LOLBAS examples, Atomic Red Team commands (script scaffolding lines removed, 591), real benign commands from the endpoints (system commands and a capture), plus synthetic benign.
- Wazuh JSON-escapes command lines, so `unescape()` is applied before matching.
- Results (honest, by test type):

| Test | Accuracy | Attacks caught | False positives | AUC |
|---|---|---|---|---|
| T1 random split | 96.1% | 97.3% | 4.6% | 0.994 |
| T2 train LOLBAS, test Atomic | 77.3% | 58.9% | 3.1% | 0.952 |
| T2b train Atomic, test LOLBAS | 91.7% | 83.8% | 4.6% | 0.964 |
| T4 unseen ATT&CK techniques (GroupKFold) | 91.1% | 94.2% | 10.4% | 0.980 |
| T3 real system commands (false alarms) | 18.2% | | | |

- Caveats: T2 is limited by having only two attack sources; some installers still score about 0.5-0.6; `powershell -File` about 0.76. These only produce a Warning.

### 4.2 URL / phishing model
- Method: host-only 21 features, MLP (64,32), epoch loop with early stopping, Tranco top sites added as legitimate hosts; trusted popular domains (Tranco top 1000, excluding hosting domains and domains with at least one phishing host in training) are never flagged. Alert threshold 0.8.
- Result: 84.67% accuracy, AUC 0.8275 on a domain-separated test; about 39% of phishing hosts caught at the alert threshold with about 0.4% of legitimate flagged.
- Why only host features: in PhiUSIIL every legitimate URL is `https://www.<site>` with no path, so a full-URL model reaches 99.8% by learning that shortcut and then flags real links.
- Negative results kept for the report: Kaggle full-URL stack (91.8% by domain, flags download.microsoft.com), merged stacked model (87.6-90.3%, flagged a Microsoft host at 0.997), a pretrained ONNX model (pirocheto, MIT; flags 43% of Tranco domains written without "www." so rejected), CodeBERT (Kaggle-trained, rejected), page-content features (99.75% by domain but 7 of 18 real legitimate pages called phishing; the LineOfCode feature is a shortcut). Kept as `urls_full.py` and `pages.py` for the comparison, not wired in.
- Use in the system: weak signal on a download's source URL; a blocklist hit is confirmed.

### 4.3 File model (malware, PE headers)
- Method: ClaMP Raw 55 PE-header fields, HistGradientBoosting trained 5 trees per epoch (best epoch 39 = 195 trees); refit on all 4,560 deduplicated programs. 98.4% random split, 93.3% time split; an MLP fell to 75.7% on the time split. Alert threshold 0.99.
- Only 32-bit programs are judged (ClaMP has almost no 64-bit). 0 of 222 real programs flagged. The PowerShell header reader was verified identical to `pefile` on those 222 programs.
- Use: weak signal (Warning, no lock).

### 4.4 Behaviour model
- Isolation Forest on per-employee event features, with per-endpoint baseline files. A pop-up needs risk >= critical risk AND severity Critical, so weak signals never pop up.

### 4.5 Main methodological finding for the report
Accuracy on public datasets depends strongly on how the data is split: random splits give 96-98%, while domain, time or technique splits give about 85-93%. The user asked for at least 96%; the answer, with evidence, is that 96% only holds on random splits because of dataset shortcuts and drift. Numbers were never inflated.

## 5. Other detections

- **USB drive scan** (`services/usb_scan.py`): hash lookup, autorun.inf (judged by whether its targets are validly signed, since Windows install media has one), double extension, hidden program, shortcut virus. Verified on one real drive (Windows install USB) on the development PC with no false positive. **Not tested on a real endpoint VM.**
- **BadUSB** (`services/badusb.py`): rule = USB keyboard event 6416 followed by a shell within 10 s; scores 6.6 Medium, so it does not lock (the user has not decided whether to raise scope to Changed, 7.6). Event 6416 field names are unverified on a real event. **Not tested on a real endpoint.**

## 6. Verified on the real VM (day_shift_user endpoint, Ubuntu Wazuh manager)

- Downloading normal software (7-Zip): no alert.
- A blacklisted test hash: Critical, CVSS 7.8, auto-lock, lock-screen overlay shown, mouse and keyboard blocked, unlocked from the portal.
- Containment: a copy of cmd.exe running `ping -t` from Downloads with its hash blacklisted: process and child ended within 1 s, Containment event visible in Security Logs.
- Wazuh Manager restart policy added (systemd drop-in) after it failed to start once following a VM reboot (cause unproven, not out-of-memory).
- The Nov 11 changes (retrained models, unescape fix, saved models loaded at start-up) were deployed to the VM by the user on Nov 12 (the log check that all three models load was requested; the result was not shown in the conversation).
- No real malware was ever used; the demo uses harmless files whose hashes were put on the blacklist.

## 7. Bugs found and fixed during testing (useful for the "testing and evaluation" section)

- Empty finding list caused an HTTP 500 and endless agent retries (early return added).
- A classifier-only verdict locked the PC during a Chrome install (now weak, plus precise rules).
- The scan agent exceeded the Windows environment-block limit in the installer (now gzip + base64).
- A popular download CDN (release-assets.githubusercontent.com) was flagged at 97% (trusted-domain list added; cost about 1.3% of phishing alerts).
- A weak finding hid a confirmed one for the same file (confirmed now ranked first).
- Wazuh command lines arrive JSON-escaped, which broke rule matching (`unescape` added).
- Mislabelled Atomic scaffolding lines lowered Test 2 accuracy (cleaned).
- The endpoint appeared Offline after reinstall because it auto-enrolled as a new Wazuh agent (cause not proven; re-running the fresh installer fixed it).

## 8. Check scripts

`company/backend/tests/` holds 11 check scripts and a runner: `python tests/run_all.py` (from `company/backend`, with the project's virtual environment); last run: all checks passed. They are scripts that run parts of the system on an in-memory database and the saved models, not strict unit tests.

## 9. Known limitations (state them honestly in the report)

- 64-bit programs get no file-model judgement; only hash lookup.
- Command model cross-source accuracy is 77.3%; a third attack corpus would help.
- The URL model is a weak signal at 84.7%; the benign command and URL data are partly synthetic.
- USB scan and BadUSB are implemented but not tested on a real endpoint.
- Wazuh boot-failure and Offline/auto-enroll root causes are not proven.
- Dashboard "Behavior Anomalies" list still includes weak signals (no pop-up).
- Demo passwords are 1234 on purpose (final-year demo only).

## 10. Presentation scenario (proposed, awaiting the teacher's/the user's confirmation)

"One employee, one morning, one attack chain" (about 10 minutes):
1. Normal day: dashboard, normal download, no alert.
2. Malicious download (harmless test file with a blacklisted hash): detection, CVSS 7.8, auto-lock, containment, Security Logs, admin unlock.
3. Weak signals do not lock: show the ML Warning and the split-based accuracy charts.
4. Behaviour anomaly: password guessing (CVSS 9.1), Isolation Forest risk score.
5. Close: PDF report and mapping to the four IR objectives.
Prepare a recorded fallback video; confirm Wazuh is Operational before the demo; do not restart the VM before the demo; never run the lock screen on the development PC. Open questions for the user: duration, audience, whether to include USB (only after a real test).

## 11. Working preferences of the user (for the documentation writer)

- The user commits to git themselves; no automatic commits.
- Honest numbers only; show the split-by-split evidence rather than a single headline accuracy.
- Plain wording and plain UI; step-by-step explanations; no over-strict alerting.
- Anything cited from the literature stays marked [verify] until the user checks it.
- Secrets (API keys, passwords) never go into code, chat or documents.
