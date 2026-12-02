# PROVBIND live demo: the complete guide

Open this page on the VM with `less docs/LIVE-DEMO-CHEATSHEET.md` (q to quit). The background and likely
questions are in `docs/LIVE-DEMO-BRIEFING.md`; the full runbook is `docs/LIVE-DEMO.md`.

- Part 1: step by step
- Part 2: how to adjust the parameters (a tutorial, then every parameter)
- Part 3: what the demo covers

---

## Part 1: Step by step

### Step 1: start and check (terminal 1)
1. Start the VM in VirtualBox, log in, and open a terminal with **Ctrl+Alt+T**. This is **terminal 1**.
2. Type:
   ```bash
   cd ~/Provbind
   source .venv/bin/activate
   git pull origin claude/zen-hypatia-pyrg25
   make live-demo-check
   ```
3. **You should see:** `(.venv)` at the start of the line, and ✓ on every check line. Just after a
   power-on, the Falco line may show `-` for a minute, which is fine.
4. **If a line shows `!`:**
   - "the cluster answers" or "Tetragon is running": wait 2 minutes and run `make live-demo-check` again.
     If it is still `!`, run `docker start kind-control-plane`, wait a minute, and check again.
   - "the local registry answers": run `docker start kind-registry`.
   - "a signed image is known": run `export COSIGN_PASSWORD='…'`, then `make demo-app`.
   - **Never run `make up`**: it fails while the cluster exists.

### Step 2: the audience board (terminal 2)
1. Open a second terminal with **Ctrl+Alt+T**. This is **terminal 2**, the one the audience sees.
2. Type:
   ```bash
   cd ~/Provbind && source .venv/bin/activate && make live-demo-board
   ```
3. **You should see:** `PROVBIND · live demo` at the top, then **WHAT WE HAVE**, **STEPS** and **LOG**
   (from the last run, or `Waiting for the run folder`). Leave it open the whole time and do not type in it.
   It starts over by itself at every run.
4. Maximise this window: the board needs about 100 columns and 40 rows. Press **Ctrl and +** to enlarge
   the font while everything still fits.
5. Only the alert cards, as in the first demo: `make live-demo-view` instead.

### Step 3: practice once (terminal 1, before the audience arrives)
1. Type the command you will use in the demo (Step 4), for example:
   ```bash
   make live-demo PAUSE=enter CAPTIONS=long
   ```
2. **You should see:** `[1/5] envelope` through `[5/5] log`, then `done in N s`. In terminal 2 the board
   lists the five steps at once, ticks them off one by one, and the log fills up.
3. The first run after a power-on may say `restarting the app (about 20 s)`. That is normal, and it is why
   you practise first.
4. You should not see a line starting with `!`. If you do, see the problems table below.
5. Put terminal 2 (the board) on the projector and keep terminal 1 on your laptop screen.

### Step 4a: the data we used (terminal 2, before the demo)
1. In terminal 2 (the board), press **Ctrl+C**, then type:
   ```bash
   make live-demo-data
   ```
2. **You should see:** page 1 of 5, the dataset folders: each file with its size and rows. Press **Enter**
   for each next page: the evaluation's 19 scenarios with PROVBIND's result for each, the 22 ML-A images,
   the ML-B windows, and the demo image's SBOM packages.
3. **Say:** *"95 runs over 19 scenarios: 40 runtime attacks, 25 trust problems, 30 benign runs, all with
   harmless test code. PROVBIND caught 50 of the 65 attack runs and flagged none of the benign ones."*
4. After the last page, type `make live-demo-board` again in terminal 2.

### Step 4: the demo (terminal 1)
1. Say the opening line: *"PROVBIND builds a rulebook from the image's signed evidence before anything
   runs, then checks every action in the container against it."*
2. Type one of these:

   | Style | Command |
   |---|---|
   | You press Enter before each act, with talking points on screen | `make live-demo PAUSE=enter CAPTIONS=long` |
   | Hands-free, with talking points on screen | `make live-demo CAPTIONS=long PAUSE=15` |
   | Hands-free, about 1 minute | `make live-demo` |

3. Follow the acts:

   | Act | You will see | Say |
   |---|---|---|
   | envelope | all checks `ok`, then `envelope compiled in N s` | "From the signed evidence alone, before anything happens." |
   | shell | `PROVBIND: 0 alerts; 3 Low records`, then a Falco alert | "Inside the container: allowed, so no alarm. Falco raises a false alarm." |
   | trust | `trust withdrawn`, the pod still `CONFORMING` | "Nothing changed in the container, but trust is gone." |
   | attack | `CRITICAL 84`, `CRITICAL 90`, `HIGH 72`, `(same incident)` | "Caught, traced to the image layer, one incident." |
   | log | `OK: N records`, then `BROKEN at record k=…` | "The evidence cannot be quietly edited." |

4. On the board, point at:
   - **WHAT WE HAVE**, before the first act: the signed image, every evidence check ✓, the envelope
     compiled in seconds, PROVBIND's services and the sensor;
   - **STEPS**, as each one ticks: the result appears under it;
   - **ALERT** in the attack act: what happened, and the layer and package it comes from;
   - **LOG** in the log act: the record changed in red, `BROKEN at record k=…`, for 6 s; then the
     original is back and the chain verifies again.
5. Close: *"The numbers are on the slides: one live run is a demonstration, not a measurement."*
6. **The demo stops by itself** after the last act. To show it again, type the same command again.
7. To abort in the middle of a run: **Ctrl+C** in terminal 1.

### Step 4b: the log (terminal 2, after the demo)
1. In terminal 2, press **Ctrl+C**, then type:
   ```bash
   make live-demo-log
   ```
2. **You should see:** everything the run wrote, one line each: `STEP` lines for the steps, `control` and
   `verify` for PROVBIND's services, `LOG` for each alert-log record with its hash next to the one before
   it, and `CHECK ✗ BROKEN at record k=…` then `CHECK ✓ the log verifies again` from the log act.
3. **Say:** *"Every alert is chained to the one before it by its hash. Change one character and the chain
   breaks at that record."*
4. It keeps waiting for new lines: run `make live-demo` again in terminal 1 and the log starts over and
   scrolls live. On a wide screen you can keep the board and the log side by side the whole time.

### Step 5: finish
1. In terminal 1: `make live-demo-stop` (stops PROVBIND's background services).
2. In terminal 2: **Ctrl+C** (closes the audience board).
3. Shut down from **Ubuntu's menu → Power Off**, or close the VM window and choose **"Save the machine
   state"**. Never choose "Power off the machine".

### Instead: a one-minute video (one terminal, recorded)
Everything above, by itself, in about 50 to 55 s: the dataset folders, the data, then the board with the
steps, the log and the services' activity. The full guide is in `docs/LIVE-DEMO.md`, Section 1, *A one-minute video*.
1. One terminal, full screen (**F11**):
   ```bash
   cd ~/Provbind && source .venv/bin/activate && make live-demo-video-check
   ```
2. **You should see:** `✓ the terminal is …: big enough for the video`. If it shows `!`, press **Ctrl and -**
   until it shows ✓; then **Ctrl and +** while it still does, for larger text. The other lines are
   `make live-demo-check`'s.
3. Practise once: `make live-demo-video`, Enter, and watch to the end. Then press any key.
4. Record: `make live-demo-video`. Start the recorder (VirtualBox: **View → Recording**), press **Enter**,
   and do not touch anything. On the last frame (`✓ All 5 steps done in N s`), stop the recorder, then
   press any key: it prints how long the video took.
5. **You should see**, in order: the dataset folders (5 s), the data we used (8 s), then the board: the
   steps tick off one by one, the alert appears, the log turns red for 4 s in the log act and then
   verifies again.
6. Over a minute: `make live-demo-video PAUSE=1`. Well under: `make live-demo-video PAUSE=3`.

### Save the signed evidence (optional, any time the cluster runs)

```bash
make live-demo-evidence
```
It pulls the demo image's SBOM and provenance from the registry, verifies them with the public key,
and saves them in a new folder `~/provbind-evidence/<date-time>/`, with:
- the signature bundles;
- the last run's verification records and envelopes;
- a `README.txt` that lists the files and gives the Rekor entry's web address.

It prints the folder's name; read the list with `cat <that folder>/README.txt`. No private key is
involved.

### Problems

| You see | Do this |
|---|---|
| A line starting with `!` during the demo | Keep going; the other acts still run. Afterwards, run `make live-demo-diagnose` |
| The demo refuses to start: `live-demo: SETTING=…` | A setting is misspelled; the message lists the allowed values |
| No `(.venv)`, or `No module named …` | Run `source .venv/bin/activate` in that terminal |
| One act needs repeating | `make live-demo-act ACT=attack` (or `envelope`, `shell`, `trust`, `log`) |
| `/proc/…/cmdline: No such file or directory` at the start | Harmless (after a hard power-off); `git pull origin claude/zen-hypatia-pyrg25` removes it |
| Nothing works in front of the audience | Backup replay: in terminal 2 press Ctrl+C, type `ls -d run-demo.2*`, then `python3 -m eval.demo_view --replay run-demo.<one of those names>/alerts.jsonl --step`, and press Enter for each act. Say it is a recording. `python3 -m eval.demo_board --run run-demo.<one of those names>` shows how that run ended: what it had, its steps and its log |

---

## Part 2: How to adjust the parameters

### 2.1 The idea

A **parameter** is one choice about the demo, such as which attack to show or how long to pause.
Each one has a **name** in capitals and a **value**, written `NAME=value`. For example, `ATTACK=egress`
means "show the egress attack".

There are two ways to set one:

| Way | You type | It lasts |
|---|---|---|
| **One run** | the setting after the command: `make live-demo ATTACK=egress` | that run only |
| **Permanent** | the setting in the file `testbed/live-demo.conf` | every run from now on |

If you use both, the command line wins for that run.

### 2.2 Tutorial A: one run

1. Start from the plain command:
   ```bash
   make live-demo
   ```
2. Add one setting after it, separated by a space. This run waits for Enter before each act:
   ```bash
   make live-demo PAUSE=enter
   ```
3. Add more settings, each separated by a space. This run also shows the talking points:
   ```bash
   make live-demo PAUSE=enter CAPTIONS=long
   ```
4. A value with spaces goes in double quotes. This run shows only three acts:
   ```bash
   make live-demo PAUSE=enter CAPTIONS=long ACTS="envelope trust attack"
   ```
5. To go back to a default, leave the setting out. The next plain `make live-demo` uses the file again.
6. To check a setting without running the demo, put it after `make live-demo-settings`:
   ```bash
   make live-demo-settings ATTACK=egress
   ```
   The `ATTACK` line shows `egress` and the words `command line`.

### 2.3 Tutorial B: permanent

1. Open the file:
   ```bash
   nano testbed/live-demo.conf
   ```
2. Lines starting with `#` are explanations. The lines without `#` are the settings, for example
   `PAUSE=10`.
3. Move to the line with the **arrow keys**.
4. Delete the old value after the `=` (Backspace) and type the new one: `PAUSE=enter`.
5. Save with **Ctrl+O**, then **Enter**. Exit with **Ctrl+X**.
   - Made a mistake? Press **Ctrl+X**, then **N**, to leave without saving.
6. Check it:
   ```bash
   make live-demo-settings
   ```
   The `PAUSE` line shows `enter` and the word `conf`.
7. From now on, plain `make live-demo` uses it.
8. To put the whole file back as it was: `git checkout testbed/live-demo.conf`.

### 2.4 Rules that prevent mistakes

| Rule | Right | Wrong |
|---|---|---|
| The name in capitals, spelled exactly | `PAUSE=enter` | `pause=enter` |
| No spaces around `=` | `PAUSE=enter` | `PAUSE = enter` |
| A value with spaces in double quotes | `ACTS="envelope attack"` | `ACTS=envelope attack` |
| The value spelled exactly as listed | `CAPTIONS=long` | `CAPTIONS=Long` |

A wrong value is safe: the demo refuses to start and lists the allowed values.

### 2.5 Every parameter

**The ones you may change**

| Parameter | Options | Default | What it changes |
|---|---|---|---|
| `ACTS` | any of `envelope` `shell` `trust` `attack` `log` `unsigned`, in quotes, in the order you want | `"envelope shell trust attack log"` | which acts run. Keep `trust` before `attack`, and `log` after an act that raises an alert |
| `ATTACK` | `update`: a dropped program runs and edits `/etc/passwd` (3 alerts). `overwrite`: `/usr/bin/ls` is overwritten. `inject`: hidden code is loaded. `egress`: a forbidden network connection | `update` | which attack is shown |
| `TRUST` | `advisory`: an advisory names a package. `key`: the signing key is revoked (simulated) | `advisory` | what happens in the trust act |
| `ADVISORY_ID` | `MAL-2026-9001` withdraws trust; `CVE-2026-0001` is only reported | `MAL-2026-9001` | whether the advisory withdraws trust |
| `PAUSE` | seconds between acts (`0` none, `3` gives about 30 s in all, `10` about 1 minute), or `enter` | `10` | the pace |
| `CAPTIONS` | `short`: one line per act. `long`: adds what to say and where to point | `short` | the text on your screen |
| `SHELL_CMD` | any short, harmless command, in quotes | `"ls /; cat /etc/hostname"` | what the operator types in the shell act |
| `REDEPLOY` | `0`: use the running app. `1`: deploy it live in the first act (about 20 s more) | `0` | whether the audience sees the app checked on arrival |
| `FALCO` | `auto`, `off` | `auto` | whether Falco's alerts are shown for comparison |
| `KEEP_RUNS` | a number | `3` | how many old runs are kept for the backup replay |

**Leave these as they are** (they work the same two ways)

| Parameter | Options | Default |
|---|---|---|
| `ADVISORY_PACKAGE` | a package in the image's SBOM | `requestz-helper` |
| `ADVISORY_VERSION` | a version; empty means every version | `0.1.0` |
| `ADVISORY_ECOSYSTEM` | `PyPI` `npm` `Debian` `Ubuntu` `Go` `crates.io` `Maven` `RubyGems` `NuGet` `Packagist` `Alpine` | `PyPI` |
| `WAIT_S` | seconds each act waits for its alert | `30` |
| `FRESH` | `1`: a clean start every run. `0`: continue on the running services | `1` |
| `NEO4J` | `off`: alerts at once. `on`: alerts wait while each run's graph loads | `off` |
| `POLICY_SET` | `opt`: the sensor setup of the final runs. `orig`: the unfiltered set | `opt` |
| `DEMO_REF` | the signed image as `ref@digest`; empty means found automatically | empty |
| `NAMESPACE` | the Kubernetes namespace | `demo` |
| `DEPLOY` | the app's deployment name | `demo-app` |

**Command line only** (not in the file)

| Parameter | What it does | Example |
|---|---|---|
| `AUTO=1` | skips every pause | `make live-demo AUTO=1` |
| `DRY_RUN=1` | prints the commands without running them | `make live-demo DRY_RUN=1` |
| `PROVBIND_OFFLINE=1` | for a venue without internet: skips the Rekor check | `make live-demo PROVBIND_OFFLINE=1` |
| `DEMO_CONF=FILE` | uses another settings file | `make live-demo DEMO_CONF=testbed/talk.conf` |
| `DEMO_RUN=DIR` | another run folder; give the same one to `make live-demo-board` | `make live-demo DEMO_RUN=./run-demo2` |
| `LOG_HOLD_S=N` | seconds the changed log stays on the board in the log act (default 6) | `make live-demo LOG_HOLD_S=10` |
| `ACT=NAME` | with `make live-demo-act`: the act to repeat | `make live-demo-act ACT=attack` |

### 2.6 Ready-made versions

| You want | Type |
|---|---|
| You set the pace, with talking points on screen | `make live-demo PAUSE=enter CAPTIONS=long` |
| Hands-free, with talking points on screen | `make live-demo CAPTIONS=long PAUSE=15` |
| Hands-free, about 1 minute | `make live-demo` |
| Hands-free and fast, about 30 s | `make live-demo PAUSE=3` |
| No pauses at all, about 20 s | `make live-demo AUTO=1` |
| A short version | `make live-demo ACTS="envelope trust attack" PAUSE=3` |
| The full show, about 2 minutes | `make live-demo ACTS="envelope shell trust attack log unsigned" REDEPLOY=1` |
| A different attack | `make live-demo ATTACK=egress` |
| A revoked key instead of an advisory | `make live-demo TRUST=key` |
| A CVE that does not withdraw trust | `make live-demo ADVISORY_ID=CVE-2026-0001` |
| A busy room: repeat until Ctrl+C | `while true; do make live-demo; sleep 15; done` |
| A video of a minute or less, in one terminal | `make live-demo-video` (see *Instead: a one-minute video*) |

---

## Part 3: What the demo covers

### 3.1 The scope in one sentence

The demo covers PROVBIND's **deterministic path end to end, on one signed app**:
1. The evidence is verified and compiled into an envelope.
2. The container's events are checked against it.
3. Alerts are traced to their layer and logged.
4. Trust is re-checked while the app runs.

Each of the four contributions appears once, live, next to Falco. Every alert comes from checking events
against the signed evidence, with no model and no training.

### 3.2 Which phases

```
Phase 1  Build and sign        ░░  done beforehand (make demo-app); its evidence is checked live
Phase 2  Verify the evidence   ██  covered (envelope act: the 5 checks)
Phase 3  Compile the envelope  ██  covered (envelope act)
Phase 4  Runtime checks        ██  covered: program starts, code loads, file writes
                               ░░  not covered: capabilities, network (only with ATTACK=egress), ML-B
Phase 5  Alerts and log        ██  covered: scoring, layer and package, one incident, tamper-evident log
Phase 6  Trust re-check        ██  covered: an advisory (a revoked key with TRUST=key)
```

### 3.3 Which contributions

| Contribution | Act | What it proves |
|---|---|---|
| **C1** Specification compilation | envelope | the rulebook comes from signed evidence in seconds, with no training |
| **C2** Runtime verification | shell + attack | legitimate activity raises no alarm (Falco raises one), and a real attack is caught |
| **C3** Attribution | attack (and trust) | the alerts name the image layer and the package, as one incident |
| **C4** Trust re-evaluation | trust | trust is withdrawn although nothing in the container changed |
| Log integrity (supporting) | log | the alert record cannot be changed without detection |

### 3.4 What is outside the scope, and why

| Not covered | Why |
|---|---|
| Building and signing (Phase 1) | standard tooling; it takes minutes and needs the internet and the private key. Done beforehand, and the envelope card shows its evidence |
| Blocking a bad image at deployment | Kyverno enforcement was out of scope for the prototype. Say "fails verification", never "blocked" |
| A real key service | out of scope; the key's status is simulated in a file |
| ML-A (capability model) | not a detector; it sits in the compiler, and no act checks capabilities |
| ML-B (behaviour model) | needs a model trained on 7 hours of traffic; its result (attack-2 caught 5 of 5) is on the slides |
| Capability checks, and the network check by default | no default act triggers them (`ATTACK=egress` shows the network check) |
| The other comparison systems (DeSFAM-E, Confine-E, Ryu-E, signature check) | they run offline on recorded traces; their results are on the slides |
| The measurements | they come from the full 95-run test |
| The three missed attacks (ru-5, rk-2, au-2) | PROVBIND does not catch them, so the screen would show nothing |

### 3.5 The samples

- **The demo uses one sample:** one signed app image, with one set of evidence (one SBOM, one provenance,
  one signature, one Rekor entry), made once by `make demo-app` and stored in the VM's local registry.
  Every run uses the same evidence. Nothing is picked at random.
- **The acts are fixed too:**
  - the shell command comes from `SHELL_CMD`;
  - the attack is your own harmless test program, built into the image;
  - the advisory is written from the `ADVISORY_…` settings;
  - the log act always edits the middle record.
- **Only timings change** between runs: the compile time, the trust delay and the record number.
- **The full test:**
  - 19 scenarios × 5 runs = 95 runs (65 attack, 30 normal), on the same app plus two image variants;
  - ML-B was trained on 7 hours of normal traffic;
  - ML-A on 24 public images.
- **No real malicious sample is ever used:** the attacks re-create reported behaviours harmlessly.
- **An honest limit:** the detection results come from one application. Testing more applications is
  future work.

### 3.6 If someone asks what the demo covers

> "Everything PROVBIND does at deployment and at run time, live, on one signed app: the evidence becomes a
> rulebook, legitimate activity stays quiet, a real attack is caught and traced to its layer, trust is
> withdrawn when an advisory appears, and the log cannot be quietly edited. Building and signing happened
> beforehand, and the numbers come from our full test."
