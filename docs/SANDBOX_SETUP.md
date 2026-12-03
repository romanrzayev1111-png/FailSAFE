# Sandbox setup (T22): an isolated CAPEv2 sandbox for dynamic attachment analysis

FailSafe can send an attachment to a **sandbox**: a separate, disposable virtual machine where the file is opened
and watched (which processes it starts, which addresses it contacts, which files it writes). FailSafe never opens or
runs the file itself. It only talks to the sandbox's REST API and reads the finished report.

The team uses **CAPEv2** (self-hosted). Official documentation: <https://capev2.readthedocs.io/>. This page lists
what FailSafe needs from that installation. It does not replace the CAPE installation guide.

> **Never install the sandbox on a developer laptop or on the machine that runs FailSafe.** A sandbox runs real
> attachments, and any of them may be harmful. It needs its own isolated host.

## 1. Where it runs

```
 ┌──────────── FailSafe host ────────────┐        ┌────────── sandbox host (dedicated) ──────────┐
 │ FailSafe app                          │ HTTPS  │ CAPE web API  ◄── only this port is reachable │
 │  app/automation/sandbox.py ───────────┼───────►│ CAPE scheduler                                │
 │  (sends file, polls, reads report)    │        │   └─ guest VM (Windows), reverted after       │
 └───────────────────────────────────────┘        │      every run from a clean snapshot          │
                                                  │      network: none, or a sinkhole only         │
                                                  └───────────────────────────────────────────────┘
```

- **Dedicated host.** A physical server or a virtual machine used for nothing else, owned by the team lead or the
  organisation's security team. Not a laptop, not the FailSafe host, not a shared CI runner.
- **Guest VMs with snapshots.** CAPE runs each file inside a guest VM (usually Windows, because most harmful
  attachments target Windows). Take a clean snapshot once the guest is set up. CAPE reverts the guest to that
  snapshot **after every analysis**, so nothing left behind by one file affects the next.
- **Keep the host patched**, and keep the guest images free of real accounts, real documents and saved passwords.

## 2. Network isolation

| Path | Rule |
|---|---|
| FailSafe host → sandbox API | **Allowed**, one port only (the CAPE web API), from the FailSafe host's address only |
| Sandbox → FailSafe host or company network | **Blocked**. The sandbox must not reach FailSafe, mail servers, file shares or any internal system |
| Guest VM → internet | **None** by default. If the team wants to see what a file downloads, route guest traffic only through a controlled path (a sinkhole such as INetSim, or a dedicated VPN exit used for nothing else), never through the company's normal internet connection |
| Guest VM → sandbox host | Only what CAPE itself needs (result collection) |

- Put the sandbox in its own network segment or VLAN with firewall rules that enforce the table above.
- Prefer HTTPS for the API. If the API is plain HTTP, it must travel only on the isolated segment.
- FailSafe reads the sandbox address only from the environment (`FAILSAFE_SANDBOX_URL`). No user can type an address
  into the web UI, so the server cannot be pointed at other systems.

## 3. Who may submit files

- In FailSafe, sending a file to the sandbox needs the permission **`sandbox.submit`** (plus `analysis.submit` for the
  *Attachment sandbox* tab). By default only **Owner** and **Security engineer** have it. An Owner can grant or remove
  it under *Settings → Roles*.
- Every file sent is written to the **audit log** (`sandbox.submit`) with the file's SHA-256, its size and the
  sandbox task id. The file name and the content are not logged.
- A file the sandbox has analysed before is found by its SHA-256 and **not sent again**.
- Direct access to the CAPE web interface should be limited to the people who run the sandbox. Do not share the API
  token, and create one token for FailSafe only.

## 4. Retention and privacy

Attachments are company data. They can contain personal data or confidential documents.

- Agree on a retention period with the organisation before the sandbox is used on real mail. Configure CAPE to delete
  submitted files and reports after that period, and document it.
- Only send company mail to a sandbox the organisation controls. Never use a public or community sandbox for company
  attachments: uploads there can become visible to others.
- FailSafe keeps no copy of the file because of the sandbox: the standalone tab stores nothing, and the audit log
  holds the hash only.

## 5. Connecting FailSafe

1. Create an API token in CAPE for FailSafe (see the CAPE documentation on API authentication).
2. On the FailSafe host, set these variables in the local, git-ignored `.env` (names and defaults are in
   `.env.example`):

   | Variable | Meaning | Default |
   |---|---|---|
   | `FAILSAFE_SANDBOX_URL` | base URL of the CAPE web API, `http(s)://host:port`, no credentials in it | empty = off |
   | `FAILSAFE_SANDBOX_TOKEN` | the CAPE API token | empty |
   | `FAILSAFE_SANDBOX_WAIT_SECONDS` | how long one analysis waits for reports (1–110) | 15 |
   | `FAILSAFE_SANDBOX_HTTP_TIMEOUT` | seconds per API request (1–60) | 10 |
   | `FAILSAFE_SANDBOX_MAX_MB` | largest file sent (1–100) | 10 |
   | `FAILSAFE_SANDBOX_MAX_FILES` | most attachments sent per message (1–20) | 5 |

3. Restart FailSafe. Open **Automation → Attachment sandbox** as a user with `sandbox.submit`.
4. Run the checks in section 6.

FailSafe uses these CAPEv2 API calls. Check them against the API documentation of your CAPE version before the first
run, because CAPE has changed its API between releases:

| Call | Purpose |
|---|---|
| `GET /apiv2/tasks/search/sha256/<sha256>/` | find an earlier finished analysis of the same file |
| `POST /apiv2/tasks/create/file/` (multipart field `file`) | submit a file, returns `data.task_ids` |
| `GET /apiv2/tasks/status/<id>/` | poll until `reported` (or a `failed_*` state) |
| `GET /apiv2/tasks/get/report/<id>/json/` | the JSON report: `malscore`, `signatures`, `behavior.processes`, `network`, `dropped` |

## 6. Checks before use

- [ ] The sandbox runs on its own host; the FailSafe host and laptops have no CAPE installed.
- [ ] From the FailSafe host, the CAPE API answers on its one allowed port; every other port is closed.
- [ ] From inside a guest VM, the FailSafe host and the company network cannot be reached.
- [ ] The guest has no internet access, or only through the agreed sinkhole or dedicated exit.
- [ ] The guest is reverted to its clean snapshot after a run (check the CAPE machinery settings).
- [ ] Upload a harmless text file in *Attachment sandbox*: the result shows "no harmful behaviour".
- [ ] Upload a message carrying the **EICAR anti-virus test file** (the only test sample allowed; never real malware):
      the result is critical, and the audit log shows one `sandbox.submit` entry with its hash.
- [ ] Stop the CAPE API for a moment: the tab shows "not checked: the sandbox could not be reached".
- [ ] The retention period is configured in CAPE and written down.

## 7. How results are scored

| Sandbox outcome | FailSafe signal | Points |
|---|---|---|
| score ≥ 8 of 10 | `sandbox_malicious`, critical: the playbook blocks the message | +60 |
| score ≥ 5 | `sandbox_suspicious`, high | +35 |
| score ≥ 2 | `sandbox_suspicious`, medium | +15 |
| below 2 | `sandbox_no_detections`: "no harmful behaviour observed", which is not proof of safety | 0 |
| processes, network contacts (defanged), dropped files | context for the analyst | 0 |
| sandbox off, misconfigured or unreachable | `not_checked` | 0 |
| report not ready in time, failed task, error or unreadable answer | `not_analysed`: never released automatically | 0 |

The evidence of the score signal lists the CAPE signatures (severity 2 and above) that drove the score.

**Timing.** A CAPE analysis usually takes minutes, while one analyser run waits `FAILSAFE_SANDBOX_WAIT_SECONDS`. If
the report is not ready, the result is `not_analysed` (the message goes to review). Running the analysis again later
finds the finished report by the file's hash. Waiting in the background for slow reports is planned for Phase 2,
when the playbook engine calls the sandbox.
