# TwinSight User Guide
### Analyse a network, find what breaks a rule, test a fix safely, and keep a history of every version

## 1. What TwinSight does

TwinSight builds a **digital twin** of a network from its device configurations and cabling. It then:

- tests whether the network does what it is supposed to (every access, service and interface rule you gave it),
- explains each failure in plain language — which device, which rule, which line,
- lets you try a configuration change **on a copy** and see whether it fixes the problem without creating a new one,
- keeps every change as a numbered **version**, so you can compare, roll back and export the exact diff to apply on the real device.

Nothing TwinSight does touches your real network. It reads a package you upload; it never connects to devices.

## 2. Signing in

**Email and password.** Enter the address and password your administrator gave you.

**Sign in with Google.** Works for accounts your administrator created with the same email. The first time, sign in with your password, open the account menu (top right) and choose **Connect Google**; after that, the Google button signs you straight in. If your organisation has not enabled automatic account creation, a Google account that is not already a TwinSight user is refused — ask your administrator.

**Roles.** *Analysts* can do everything described in sections 3–10. *Administrators* can also manage users (section 11).

If your session expires you are returned to the sign-in page; anything you had selected is cleared, and the next person to sign in on the same browser starts fresh.

## 3. The first ten minutes

1. **Upload a package.** On *Overview*, drop the `.zip` network package onto the upload area or click to choose it. (How to build one: see the *Network Package Guide*.)
2. **Watch the four steps** — *Upload → Check → Analyse → Review*. The *Check* step reads the package and lists every problem at once. Errors block the analysis until the package is fixed; warnings let it run with less complete results.
3. **Read the Overview.** When the analysis finishes, the Overview becomes a results dashboard: how many requirements pass and fail, which devices are involved, what the alerts are.
4. **Open Alerts** to see each failing rule, then **Network map** to see where it fails, then **Simulation Lab** to try a fix.

The **snapshot selector** at the top of every page chooses which uploaded network you are looking at. The **version badge** next to it shows which twin version is active, and the **bell** shows open alerts.

## 4. Overview

- **Empty state:** the upload area and the three things TwinSight can do.
- **After analysis:** requirement results, device summary, latest alerts, and the analysis history for this snapshot. Upload a new package from here at any time; it becomes a new snapshot and does not replace the old one.

## 5. Network map

The map is the twin: every device from the package, drawn with its cables.

- **Find device…** jumps to a device. **Fit map**, **+** and **−** control the view.
- **Test path:** choose a *Source*, a *Destination*, a *Protocol* (TCP/UDP/ICMP) and a *Port*, then click **Test path**. TwinSight traces the packet through the twin and shows every hop, where it was allowed or denied, and the exact rule that decided it. A denied path highlights the device that blocked it.
- **Path tests** run against the analysis run shown (`run #N`), so results are reproducible.
- Results of a path test can be sent to TwinSight AI for an explanation.

Device icons are drawn by role (firewall, router, switch, server, PC). Interfaces that are shut down or uncabled are visible on the device's detail.

## 6. Alerts

Each **alert** is one rule the network breaks, or one thing TwinSight could not determine.

- The table lists alert name, device, requirement IDs, current result and status. **Filter by status** or by kind.
- Click an alert for the **detail page**: the requirement text, what was expected, what was found, the **evidence** (the configuration lines or the recorded observation that led to the verdict), and — if a candidate fix has been simulated — a **projected pass**.
- *Mixed* means a rule has several sources/destinations and only some fail. *Reopened* means a rule that passed in an earlier version fails again.
- **Analysis history** shows the same alert across runs, so you can see when it first appeared.

A result of *Unknown* is not a failure: it means the package lacked the evidence or the configuration lines needed to decide (for example no service evidence, or a configuration declared as a partial reconstruction).

## 7. Inventory

The device list from the package: name, role, zone, addresses, interfaces, and which configuration file backs each device. Use it to confirm the package described the network the way you meant.

## 8. Compliance

Assesses device configurations against a **benchmark** (for example a hardening baseline) at a chosen **level**.

- Pick the **assessment profile**; TwinSight remembers it per snapshot.
- The results table shows each check, the devices it applies to, the result and the **assessment method** (what was checked and where in the configuration). Open a row for the **configuration evidence** — the actual lines.
- **Not assessed devices** lists devices the benchmark does not cover or whose configuration is a scoped reconstruction (then the result is *Unknown*, deliberately — a reconstructed file cannot prove a setting is absent).
- **Historical assessment** lets you look at a previous run while a new one is in progress; **Open reference source** links to the benchmark text.

## 9. TwinSight AI

Ask questions about the selected snapshot in ordinary language: *"What's wrong with this network?"*, *"Which requirements fail, and why?"*, *"What does DENIED_OUT mean?"*, *"Did any simulated fix work?"*

- Answers are grounded in the analysis run shown in the header (**Using run #N**): TwinSight sends the facts of that run to the model, not your raw configurations.
- When the facts are larger than the AI service accepts, TwinSight trims them and **tells you what was left out** in a note under the answer. Ask about one finding to send less.
- **Conversations** keeps earlier chats per snapshot; **New conversation** starts over.
- If the AI service is not configured or unavailable, you get a short message saying so; everything else in TwinSight keeps working without it.

## 10. Simulation Lab — test a fix before touching the real device

1. **Choose a finding** (the failing rule) from the list.
2. **Create a candidate** — a proposed change — in one of two ways:
   - **Propose with TwinSight AI**: the AI suggests a narrow change for this finding and explains it in one sentence. Proposals are validated before you see them; a proposal that would do more than the finding needs is rejected and tells you why.
   - **Write a change manually**: pick the device and the operation — *insert a narrow entry*, *move an entry above another*, *remove an entry*, *set the action*, *narrow the source*, *delete the policy* — and the position relative to an existing entry. **Preview** shows the configuration before/after.
3. **Run simulation.** TwinSight applies the candidate to a copy of the twin and re-runs the analysis. **Simulation results** show the finding's rule and **every other rule**, *Before* and *After* — so a fix that silently breaks something else is caught here. **Show on map** draws the simulated path. **Run simulation again** re-checks after you edit the candidate.
4. **Apply to twin** when you're satisfied. This creates a new **version** (see 11) and makes it active. The real device is untouched.
5. **Export configuration diff** gives you the exact lines to apply on the real device; **Export validation report** documents what was tested and the before/after results.

Supported devices for candidates: Cisco IOS access lists, Cisco ASA access lists and FortiOS firewall policies. Operations are deliberately limited to ordering, narrowing and action changes so a candidate can always be explained and reversed.

## 11. Versions

Every applied candidate becomes a numbered version of the twin.

- **History** lists versions with when they were created, the applied candidate and the analysis result.
- **Active** marks the version the rest of the app shows; you can switch back to an earlier one.
- **Compare versions** shows the **requirement comparison** (which rules changed result) and the configuration **change** between two versions.
- **Download** exports a version's configurations.

## 12. Manage Users (administrators)

Account menu → **Manage Users**. Create users (email, role, initial password), change roles, deactivate and reactivate accounts, see whether a user signs in with a password, Google or both, and when they last signed in. You cannot deactivate yourself. Changes take effect immediately; a deactivated user's open session ends at the next request.

## 13. Account menu

Top right: your name and role, **Connect Google** / Google status, **Manage Users** (admins), **Sign out**. Signing out clears everything remembered for the session in this browser (selected filters, path tests, snapshot).

## 14. When something looks wrong

| You see | What it means | What to do |
|---|---|---|
| *Check* step shows errors | The package is incomplete or inconsistent | Fix the listed items (the Package Guide, section 6, explains each code), re-zip, upload again |
| A device is missing from the map | Its `.cfg` has no entry in `assets.json`, or the hostname doesn't match | Add/fix the asset entry |
| Result *Unknown* | Missing evidence or a reconstructed configuration | Add evidence to the package, or accept *Unknown* as "not provable from this capture" |
| "The AI service is not configured" | No AI key on the server | Ask the administrator; everything else works |
| "Some evidence was left out" under an AI answer | The run's facts exceeded the service's size limit | Ask about one finding instead of the whole network |
| Path test says a cable exists but traffic stops | The port is shut down or the VLAN is missing | Open the alert for that device; try a candidate in Simulation Lab |
| A rule that passed now fails (*Reopened*) | A later version or package changed behaviour | Compare versions |

## 15. Glossary

- **Package** — the `.zip` you upload: configs, cabling, inventory, requirements, evidence.
- **Snapshot** — one uploaded package; the selector at the top switches between them.
- **Run** — one analysis of a snapshot/version (`run #N`); results and AI answers refer to a run.
- **Requirement** — a rule: *allow/deny this traffic*, *this service must run*, *this interface must be up*.
- **Finding / Alert** — a requirement the twin breaks, or cannot prove.
- **Candidate** — a proposed configuration change, tested in Simulation Lab.
- **Version** — the twin after a candidate is applied; numbered, comparable, exportable.
- **Evidence** — recorded observations (services, interfaces) or the configuration lines behind a verdict.
