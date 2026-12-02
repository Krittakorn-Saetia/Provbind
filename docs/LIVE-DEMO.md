# The live demo

One command, about a minute, the same every time. It runs on the demo PC (kind, Tetragon, Falco, the
local registry), and everything the audience sees is real: the cluster, the sensor and PROVBIND's
services. The only exception is plan B, a replay of an earlier run, and the screen says so.

The audience watches one screen while you run the demo in another. Show them three things, in order:
1. **The data we used** (`make live-demo-data`): first the dataset folders, as files, then the
   evaluation's 19 scenarios with PROVBIND's result for each, the 22 images that trained the capability
   model, the behavioural model's windows, and the demo image's SBOM. Enter turns the page.
2. **The demo on the board** (`make live-demo-board`): what we have, the steps as they run, the newest
   alert and the hash-chained log.
3. **The log** (`make live-demo-log`): everything PROVBIND wrote during the run, one line each, with
   every alert-log record's hash next to the one before it.

The older alert screen (`make live-demo-view`) shows only the alert cards.

For a **video of a minute or less**, `make live-demo-video` shows all three in one full-screen terminal on
the VM, by itself, in about 50 to 55 s: Section 1, *A one-minute video, recorded on the VM*.

The one-page version, with every setting and the steps from start to finish, is
`docs/LIVE-DEMO-CHEATSHEET.md`. The briefing (the project, the demo in technical detail, the comparison,
what is left out and likely questions) is `docs/LIVE-DEMO-BRIEFING.md`.

The settings are in `testbed/live-demo.conf`. Any setting can also be given for one run on the command
line, which wins: `make live-demo ATTACK=overwrite`.

The demo was checked without a cluster (unit tests and dry runs of every act and setting). **Rehearse it on
the demo PC before the talk** (Section 4).

## 1. Step by step

### Once, on the demo PC

Do this where there is internet: `make up` downloads charts and images, and signing writes to the public
Rekor log.

1. Get the code and the Python packages:
   ```bash
   cd ~/Provbind && git checkout claude/zen-hypatia-pyrg25 && git pull origin claude/zen-hypatia-pyrg25
   source .venv/bin/activate && pip install -r requirements.txt
   ```
2. Put the team's signing key at `pipeline/keys/cosign.key`. Never commit it; `cosign.pub` is already in the
   repository. Then `export COSIGN_PASSWORD=…` (an empty string if the key has no password).
3. Start the cluster and sign the app. Skip either one if it is already done:
   ```bash
   make up          # kind with the local registry, Tetragon, Falco, Neo4j, namespace demo
   make demo-app    # builds, signs and attests the demo app, and prints its ref@digest
   ```
4. Run `make live-demo-setup`. Every required line should show ✓. It deploys the signed app.

### Every time you show it

1. Open two terminals in `~/Provbind` and run `source .venv/bin/activate` in both. Terminal 1 is the
   audience's, on the projector; terminal 2 is yours.
2. **The data:** in terminal 1, `make live-demo-data`, and Enter for each of its five pages. The last page
   reads the newest run folder, so practise once first (Section 4).
3. **The demo:** in terminal 1, `make live-demo-board`; in terminal 2, `make live-demo`. It takes about a
   minute and ends with `done in N s`.
4. **The log:** in terminal 1, Ctrl+C, then `make live-demo-log`. It prints everything the run wrote, then
   waits for more. On a wide screen, open it in a third terminal beside the board instead, and the log
   scrolls as the demo runs.
5. To show it again, run `make live-demo` again. There is nothing to reset in between; the board and the
   log start over by themselves.
6. When you are finished: `make live-demo-stop`.

Each `make live-demo`:
1. Restarts PROVBIND on a fresh run folder. The previous run is kept as `run-demo.<date-time>` for plan B.
2. Starts the audience screen over by itself: the board lists the run's steps at once and fills in as
   they run.
3. Runs five acts with 10 s between them, so the audience can read each result.

Nothing needs undoing between runs: the advisory, the key state and the log edit all stay in the old folder.

### The audience board

`make live-demo-board` fills one screen and redraws it twice a second from the run folder:

| Part | What it shows | From |
|---|---|---|
| WHAT WE HAVE | the signed image and its pod; the evidence checked for it (signature, SBOM, provenance, Rekor log, signer, manifest and config); the envelope (layers, files, packages, programs in the closure, compile time); the builder, commit and Rekor entry; PROVBIND's four services and Falco (✓ running); the sensor's events; the image's trust, the signing key and the advisories | `bindings.json`, `contexts/`, `envelopes/`, `demo.pids`, `rec.jsonl`, `trust/`, `keystatus.json`, `advisories/` |
| STEPS | each act, ✓ done, ▶ running, · next or ✗ failed, with its caption and, under it, its result: the compile time, the alerts it raised, the trust delay | `logs/demo-steps.jsonl`, written by `make live-demo` |
| ALERT | the most severe alert of the latest step that raised one, as a card: what happened, the layer and package, the process | `alerts.jsonl` |
| LOG | the newest records of the hash-chained log: k, time, the record's hash ← the hash before it, the alert; and whether the chain verifies | `log/violations.jsonl`, checked by the board itself |
| THE DATA WE USED (from 180 columns) | what PROVBIND was tested on and its result (19 scenarios, 95 runs; 50 of 65 attack and trust runs caught, 0 of 30 benign flagged, F1 0.87) and the two training sets, in three lines | the files the data screen reads |
| ACTIVITY (from 180 columns) | the newest lines of PROVBIND's services, and Falco's alerts for the app, as on the live log | `logs/*.log`, `falco.jsonl` |

The line under the title says what is happening now: the running step and how long it has run, or
`All N steps done in N s`. The header says `LIVE` while PROVBIND's services run.

In the log act the board shows `✗ BROKEN at record k=…` and that record in red, its stored hash ≠ the
hash of its record now. While the board is open, the script keeps the changed log for 6 s before it
restores it, so the audience can read it; then the chain verifies again.

Size: 100 columns and 40 rows show everything but THE DATA WE USED and ACTIVITY. On fewer rows each step
takes one line, then the alert card is left out. From 180 columns the board uses two columns and adds those
two parts. The board only reads the run folder.

What it looks like, drawn from a sample run folder (made-up values, not a recorded run):
`docs/figures/live-demo/board-preview-step3.png` (step 3 running) and
`docs/figures/live-demo/board-preview-log-act.png` (the log act, with the changed record in red).

### The data screen

`make live-demo-data` shows the dataset folders, then one page per dataset; Enter turns the page. Every
number comes from a file in the repository, so it works without the cluster.

| Page | What it shows | From |
|---|---|---|
| Files | the dataset folders, as when they are opened: each folder and what it is, its files with their size, their rows and what they hold; then the results file's header and the attack-1 row as stored, and some of the demo app's row in ML-A's corpus | `testbed/scenarios/`, `docs/figures/data/final-2026-10-09/`, `ml/data/`, `ml/data/mlb/<digest>/`, `run-demo/` |
| 1 Scenarios | the evaluation's 19 scenarios, 5 runs each (40 runtime-attack runs, 25 trust-problem runs, 30 benign runs): what each one does and how many of its runs PROVBIND caught or flagged; the three it misses | `testbed/scenarios/`, `docs/figures/data/final-2026-10-09/detection_by_scenario.csv` |
| 2 Images | ML-A's corpus: 22 images, the capabilities each used under Tetragon, the four that were learned, and one sample row of 46 features | `ml/data/dataset.jsonl` |
| 3 Windows | ML-B's benign windows of the demo image (261 to train, 113 for the threshold, 140 held out) and one sample window of 20 features | `ml/data/mlb/<digest>/` |
| 4 The demo image | what the live demo compiled its envelope from: layers, files, the SBOM's packages, with `requestz-helper` marked as the harmless stand-in | the newest `run-demo/envelopes/` |

`python3 -m eval.demo_data --page scenarios` shows one page (`files`, `scenarios`, `images`, `windows`,
`demo`); without `--step`, all of them at once. With the real numbers: the folders,
`docs/figures/live-demo/video-files-preview.png`; page 1, `docs/figures/live-demo/data-preview-scenarios.png`.

### The live log

`make live-demo-log` prints one line per entry, newest at the bottom:

| Label | What it is | From |
|---|---|---|
| `STEP` | the demo's steps: the plan, each step's start, and its end with its result | `logs/demo-steps.jsonl` |
| `control` | the admission controller: images verified, pods bound, envelopes compiled | `logs/controller.log` |
| `verify` | the runtime verifier: envelopes loaded | `logs/node.log` |
| `alerts`, `trust` | the alert engine; the trust loop withdrawing or restoring trust | `logs/alerts.log`, `logs/trust.log` |
| `LOG` | each record of the hash-chained alert log: `k`, `#hash ← #previous`, the alert, its layer and package | `log/violations.jsonl` |
| `CHECK` | the log checked after each change: `✗ BROKEN at record k=…` in the log act, then `✓ the log verifies again` | the log screen itself |
| `falco` | Falco's alerts for the demo app, for comparison | `falco.jsonl` |

The services' lines carry no time of their own: they show when they appeared, and lines from before the
screen started show none. The alert engine's own line per alert is left out, because the `LOG` line is the
same alert with its hash. `python3 -m eval.demo_log --run run-demo.<date-time>` prints an earlier run's
log and stops. What a run's log looks like, drawn from a sample run folder (made-up values):
`docs/figures/live-demo/log-preview.png`.

### A one-minute video, recorded on the VM

`make live-demo-video` runs the whole demo in one full-screen terminal, by itself, in about 50 to 55 s.
You record the VM's screen while it runs.

| Time | On the screen | Behind it |
|---|---|---|
| 0–5 s | **The dataset folders**, as when they are opened: the scenario scripts, the results of the 95 runs, ML-A's corpus and ML-B's windows, each file with its size and rows, and lines as stored | nothing yet |
| 5–13 s | **The data we used**, on one screen: the 19 scenarios with PROVBIND's result for each; beside them, ML-A's 22 images, ML-B's windows (one row per folder; the one with the demo's image and sensor settings first, though the live demo itself runs without ML-B) and the demo image's SBOM | PROVBIND restarts on a fresh run folder |
| 13 s to the end | **The board**, live: the data in three lines, what we have, the steps as they run, the newest alert, the hash-chained log, and the services' activity with Falco's alerts | the five acts, 5 s apart, time to say each one; in the log act the changed log stays on the board for 6 s |
| the end | the last frame, `✓ All 5 steps done in N s`, until you press a key | the demo has ended; PROVBIND's services keep running |

What it looks like: the folders, `docs/figures/live-demo/video-files-preview.png`, and the data,
`docs/figures/live-demo/video-data-preview.png`, with the repository's real files; the board,
`docs/figures/live-demo/video-board-preview.png`, drawn from a sample run folder (made-up values, not a
recorded run).

**Once:**
1. Set the VM's screen to 1920 × 1080 (Ubuntu: Settings → Displays). If you record with VirtualBox, check
   that its frame size is the same (the VM's Settings → Display → Recording).
2. Open one terminal: `cd ~/Provbind && source .venv/bin/activate`. Make it full screen with **F11**.
3. Run `make live-demo-video-check`. It needs a terminal of 180 columns by 45 rows or more, so that the
   board has two columns. Make the font as large as you can while it still says ✓ (**Ctrl and +**,
   **Ctrl and -**): larger text reads better in a video. It then runs `make live-demo-check`.
4. Practise once: `make live-demo-video`, press Enter, and watch it to the end. The first run after the VM
   starts may restart the app (about 20 s more, once); the practice run keeps that out of the video.

**Each recording:**
1. `make live-demo-video`. It prints the terminal's size and asks you to start the recorder.
2. Start the recorder, then press **Enter**. The screen clears and the video runs by itself.
3. On the last frame, stop the recorder, then press any key. The terminal then says how long it took:
   `video: N s from the first screen to the last frame`.
4. Cut the first and last second (the prompt, and the wait for your key) in any video editor, and check
   that the video is under a minute.

**The recorder**, one of these:
- **VirtualBox**, the simplest: in the VM's window, **View → Recording** starts it, and the same item stops
  it. It records only the VM's screen, to a `.webm` file in the VM's folder.
- **On the host**, if you also want your voice: OBS Studio (Window Capture of the VirtualBox window), the
  Windows Game Bar (**Win+Alt+R** records the window in front), or macOS (**Cmd+Shift+5**).
- **Ubuntu's own recorder** (**Ctrl+Shift+Alt+R**): it may stop by itself after 30 s, and inside a VM it
  can drop frames, so use it only if neither of the above is possible.

To cut the recording and turn it into an MP4 where `ffmpeg` is installed:
`ffmpeg -ss 1.5 -i recording.webm -t 55 -c:v libx264 -crf 18 -pix_fmt yuv420p provbind-demo.mp4` starts
1.5 s in and keeps 55 s.

**Settings.** The video runs the demo with `FRESH=1`, `PAUSE=5` and `LOG_HOLD_S=6`; every other setting
comes from `testbed/live-demo.conf`, and any can be given: `make live-demo-video ATTACK=overwrite`.

| Setting | Default | What it changes |
|---|---|---|
| `PAUSE` | `5` | seconds between acts: time to say each step. On the demo VM (2 December) the five acts took 19 s, so the video was about 50 s; over a minute, `PAUSE=3` |
| `LOG_HOLD_S` | `6` | seconds the changed log stays on the board in the log act |
| `FOLDER_S` | `5` | seconds the dataset folders show, before the demo starts; `0` leaves them out |
| `DATA_S` | `8` | seconds the data screen stays at least; it stays until the new run folder lists its steps |
| `HOLD_S` | `2` | seconds the board keeps following after the last step |
| `ACTS` | from the settings file | over a minute: leave one act out, e.g. `ACTS="envelope trust attack log"` |

The presenter terminal's output, which the video does not show, goes to `run-demo.video.log`. If the demo
stops early, the video says so and prints the end of that file; Ctrl+C stops the video and the demo.

**What to point at**, if you speak over it (the line under the board's title already says what each step
does, so the video also works without sound):

| On the screen | Point at |
|---|---|
| The folders | the dataset is these files in the repository: the 19 scenario scripts, the results of the 95 runs, the two training sets |
| The data | 95 runs over 19 scenarios; 50 of the 65 attack and trust runs caught, none of the 30 benign runs flagged |
| envelope | verified, and the envelope compiled in seconds with no training |
| shell | an operator's shell: logged as Low, no alert; Falco alerts |
| trust | the advisory for requestz-helper: trust withdrawn in under 2 s, while the pod still behaves as signed |
| attack | the payload runs: CRITICAL, with the layer and package it comes from; Falco names neither |
| log | one character changed: the chain breaks at that record, in red |

### If the venue has no internet

The signature check also checks the image's entry in the public Rekor log. If the envelope act fails there,
run `make live-demo PROVBIND_OFFLINE=1`. The signature and both attestations are still checked against
the key; only the Rekor check is skipped, and the admission line no longer lists it. An image signed with
`PROVBIND_OFFLINE=1 make demo-app` has no Rekor entry, so always run its demo with `PROVBIND_OFFLINE=1`.

### After the PC restarts

1. In a terminal: `cd ~/Provbind && source .venv/bin/activate`, then `make live-demo-check`.
2. If the cluster or Tetragon shows !, wait a minute or two, because Kubernetes is still starting, then check
   again.
3. If it still shows !, start the cluster's container with `docker start kind-control-plane`, wait a minute
   and check again. If the registry shows !, run `docker start kind-registry`.
4. Run one practice `make live-demo`. The first run after a restart checks that the sensor sees the app,
   and restarts the app if it does not (about 20 s more, once).

Do not run `make up` while the cluster exists: `kind create cluster` stops with an error. `make up` is only
for a machine with no cluster, where `kind get clusters` prints nothing.

## 2. Change the demo

Edit `testbed/live-demo.conf`, or give the setting for one run:

| Goal | Command | About |
|---|---|---|
| The default | `make live-demo` | 1 min |
| You set the pace; the script shows what to say | `make live-demo PAUSE=enter CAPTIONS=long` | as long as you talk |
| The short version | `make live-demo ACTS="envelope trust attack" PAUSE=3` | 20 s |
| Admission live: the app is deployed during the first act | `make live-demo REDEPLOY=1` | 1.5 min |
| Add an unsigned image | `make live-demo ACTS="envelope shell trust attack log unsigned"` | 1.5–2 min |
| Another attack | `make live-demo ATTACK=egress` (or `overwrite`, `inject`) | 1 min |
| Revoke the signing key instead of an advisory | `make live-demo TRUST=key` | 1 min |
| An ordinary CVE: reported, trust stays | `make live-demo ADVISORY_ID=CVE-2026-0001` | 1 min |
| See what is in use, and where it comes from | `make live-demo-settings` | |

The times come from runs on the demo VM (17 November): the five default acts took about 20 s, plus the
pauses. The script prints the real total at the end.

| Setting | Default | Values | What it changes |
|---|---|---|---|
| `ACTS` | `envelope shell trust attack log` | any of `envelope shell trust attack log unsigned`, in any order | which acts run, in that order |
| `PAUSE` | `10` | seconds, or `enter` | the gap between acts; `enter` waits for you before each act. The acts take about 20 s in all, so 10 gives about a minute and 3 about 30 s |
| `CAPTIONS` | `short` | `short`, `long` | one line per act, or also what to say and what to watch |
| `ATTACK` | `update` | `update`, `overwrite`, `inject`, `egress` | the attack act (table in Section 3) |
| `TRUST` | `advisory` | `advisory`, `key` | an advisory appears, or the signing key is revoked |
| `ADVISORY_PACKAGE` | `requestz-helper` | a package in the image's SBOM | the package the advisory names |
| `ADVISORY_VERSION` | `0.1.0` | a version; empty means every version | |
| `ADVISORY_ECOSYSTEM` | `PyPI` | PyPI, npm, Debian, Ubuntu, Go, crates.io, Maven, RubyGems, NuGet, Packagist, Alpine | |
| `ADVISORY_ID` | `MAL-2026-9001` | `MAL-…` withdraws trust; any other id (`CVE-…`) is only reported | |
| `SHELL_CMD` | `ls /; cat /etc/hostname` | a shell command | what the operator runs in the shell act |
| `FRESH` | `1` | `1`, `0` | 1: a fresh run folder and fresh services every run. 0: keep both (then `make live-demo-reset` undoes the acts) |
| `REDEPLOY` | `0` | `0`, `1` | 1: the envelope act deploys the app, so admission happens live |
| `WAIT_S` | `30` | seconds | how long an act waits for its alert |
| `KEEP_RUNS` | `3` | a number | earlier run folders kept for plan B |
| `FALCO` | `auto` | `auto`, `off` | Falco's alerts beside PROVBIND's, when Falco runs |
| `NEO4J` | `off` | `off`, `on` | off: the cards take layer and package straight from the envelope, the same answer at once. on: each run's graph is first loaded into Neo4j, and alerts wait while it loads |
| `POLICY_SET` | `opt` | `opt`, `orig` | the sensor policies: the rate-limited set of the final runs, or the unfiltered set |
| `DEMO_REF` | empty | `ref@digest` | the signed image; empty: the running deployment's image, else `demo-app:latest` in the local registry |
| `NAMESPACE`, `DEPLOY` | `demo`, `demo-app` | | where the app runs |

These are given on the command line only:

| Setting | What it does |
|---|---|
| `AUTO=1` | skips every pause (a quick rehearsal) |
| `DRY_RUN=1` | prints the commands instead of running them; needs no cluster |
| `PROVBIND_OFFLINE=1` | checks signatures without the public Rekor log (Section 1) |
| `DEMO_CONF=FILE` | reads another settings file, so you can keep variants: `cp testbed/live-demo.conf testbed/talk.conf`, edit it, then `make live-demo DEMO_CONF=testbed/talk.conf` |
| `DEMO_RUN=DIR` | another run folder (default `./run-demo`); give the same one to `make live-demo-board` or `make live-demo-view` |
| `LOG_HOLD_S=N` | seconds the changed log stays on the board in the log act (default 6) |

A setting with a value the demo cannot use stops the run before anything starts, with a message naming
the setting and its allowed values.

## 3. The acts

Each act prints one caption line on the presenter's terminal, runs, then prints what happened. With
`CAPTIONS=long` it also prints what to say and what to watch. The board shows the same caption as a step
and the act's result under it; the alert screen shows the act's alerts as cards.

| Act | The audience sees | About |
|---|---|---|
| (start) | PROVBIND restarts on a fresh folder | 5 s |
| `envelope` | the admission checks, then the envelope card | 5–10 s |
| `shell` | dim lines only on the alert screen; Falco alerts | 6 s |
| `trust` | a TRUST card within about 2 s, while the pod still behaves | 3 s |
| `attack` | the attack's alerts, with layer and package; Falco's | 8 s |
| `log` | the log verifies, one character changes, then it fails at that record; the board shows the broken record for 6 s | 2 s, 8 s with the board |
| `unsigned` | NOT VERIFIED, and a HIGH card | 30–40 s, plus about a minute once to build the image |

### envelope: the signed evidence becomes an envelope (contribution 1)

- **Say:** "Our pipeline signed this image and attested its SBOM and build provenance. PROVBIND checks
  them and compiles the envelope: every file, layer, package and program the evidence allows."
- **Presenter terminal:** the admission checks, then "envelope compiled in … s, from the signed evidence
  alone", the counts of layers, files, packages and programs in the execution closure, the builder, the
  commit and the Rekor entry.
- **Point at:** the compile time: seconds, with no training and no observation period. Say the number on
  the screen; it was about 4 s in our measurements and can be slower on the first run after a restart.
  DeSFAM needs about 30 minutes of profiling and Confine about 33 s (report, Fig. 3).
- With the default `REDEPLOY=0`, PROVBIND compiles the envelope of the app that is already running. With
  `REDEPLOY=1`, the app is deployed by its digest during the act.

### shell: an operator opens a shell (precision, contribution 2)

- **Say:** "Something legitimate but unusual: a team member opens a shell in the container."
- **Alert screen:** only dim lines such as `logged, not an alert (Low …): /usr/bin/ls …`. The programs are
  in the signed image but outside the entrypoint's closure, so PROVBIND records them and stays quiet.
- **Presenter terminal:** `PROVBIND: 0 alerts; N Low records, logged`, then Falco's alert.
- **Point at:** in our evaluation both learned detectors flagged this in all five runs, and so did Falco.
  PROVBIND flagged none of the 30 benign runs.

### trust: an advisory, while the app still behaves (contribution 4)

- **Say:** "Before anything happens in the pod, a malicious-package advisory is published for
  requestz-helper, one of the app's dependencies. Nothing in the container changes."
- **Alert screen:** a `TRUST` card, `Trust withdrawn: component advisory`, with the package, its dependency
  depth and layer, then `raised … s after the change · the pod still runs as CONFORMING`.
- **Point at:** the delay: under 2 s, because the trust loop checks every 2 s, so anything from 0.1 s to 2 s
  is normal (median 1.7 s in our runs). No runtime monitor can see this, because no behaviour changed:
  PROVBIND distrusts the image before its payload ever runs.
- `TRUST=key` revokes the signing key instead. An `ADVISORY_ID` that is not `MAL-…` is reported and trust
  stays; the terminal says so. That is the trust policy, and it is worth showing.
- Keep `trust` before `attack` in `ACTS`. After the attack, the pod is no longer CONFORMING, and the
  card says so.

### attack: the compromised dependency strikes (contributions 2 and 3)

- **Say:** "requestz-helper is signed, in the SBOM, and was admitted. Now its payload runs: one request to
  the app sets it off."

| `ATTACK` | The request | The alert screen |
|---|---|---|
| `update` | `GET /update`: requestz-helper writes `/tmp/.x9` and runs it; it appends a line to `/etc/passwd` | One incident, three cards: **CRITICAL 84** `Undeclared code loaded` and **CRITICAL 90** `Undeclared program executed` for `/tmp/.x9`, from nothing in the signed image; then **HIGH 72** `Signed image file modified` for `/etc/passwd`, with its layer |
| `overwrite` | `GET /ru4`: the app overwrites `/usr/bin/ls` with `/bin/cat`'s bytes, runs it, then restores it | `Signed image file modified` for `/usr/bin/ls` |
| `inject` | `GET /rk3`: an embedded harmless library is preloaded into `python3 -c pass` | `Undeclared code loaded` |
| `egress` | `GET /ru3`: a connection to 203.0.113.9:4444 (TEST-NET-3, never routed); nothing is sent | `Connection to an undeclared address` |

- **Point at:** the alert is a fact about the signed evidence, not a statistical guess, and it names the
  layer and package. Falco also catches the attack, but names no package or layer.
- With `POLICY_SET=opt`, the sensor reports an identical write or library load once a minute. When
  `overwrite` or `inject` runs again within a minute, the script waits out the rest of that minute and
  says so.

### log: can someone erase the evidence?

- **Say:** "Every alert goes into a hash-chained log. We change one character in one record, as someone
  covering their tracks would."
- **Presenter terminal:** `log check: OK: N records`, `one character changed in record k=…`, then
  `log check: BROKEN at record k=…`. The original log is then restored.
- The log needs an alert first, so put `log` after `shell`, `attack` or `trust` in `ACTS`.

### unsigned: an image built outside the pipeline (admission)

- **Say:** "Someone deploys a copy of the app built outside the pipeline: no signature, no attestations."
- **Presenter terminal:** `demo-app-unsigned-…: NOT VERIFIED: …` and `envelope: none`.
- **Alert screen:** `HIGH 60 Image failed verification`, once the pod's first event arrives.
- **Say it accurately:** the prototype verifies and flags; it does not stop the pod, since there is no
  admission webhook. Say "fails verification", not "is blocked".
- `make live-demo-setup` builds the unsigned copy when `ACTS` has `unsigned`; otherwise the act builds it
  the first time, which takes about a minute.

### Closing

Move to the slides for the numbers:
- **Detection:** 50 of 65 attack runs with no false alarm; F1 0.87 against 0.58.
- **Trust:** all 25 trust problems caught.
- **Cost:** within 10% of an unmonitored app.

One live run is a demonstration, not a measurement.

## 4. Before the talk

| When | What |
|---|---|
| Once on the demo PC | Section 1, *Once, on the demo PC* |
| The day before | `make live-demo-board` in one terminal, then `make live-demo` twice in the other: the second run proves it repeats. Note the `done in N s`, and try the settings you plan to use |
| 30 minutes before | `make live-demo-check`, then one `make live-demo`, which also gives plan B a fresh recording and the data screen its last page; page through `make live-demo-data` once |
| 5 minutes before | Make the board's terminal at least 100 columns by 40 rows (maximised, font about 20 pt) and put it on the projector; keep your terminal on the laptop screen; mute notifications |

`make live-demo-check` only reads. It lists what is ready (✓) and what is missing (!). Optional items (-)
only limit what an act can show, such as Falco's side of the comparison.

## 5. If something goes wrong

| Symptom | On stage | Afterwards |
|---|---|---|
| `live-demo: ATTACK=…` or another setting named | Fix it on the command line and run again | The message lists the allowed values |
| `no signed image found` | Plan B | `make demo-app`, or set `DEMO_REF` in the settings file |
| No envelope after 90 s, or the app is NOT VERIFIED | Run `make live-demo` again; if it fails twice, plan B | `run-demo/logs/controller.log`. If it names Rekor or the network: `make live-demo PROVBIND_OFFLINE=1` |
| An act shows no alert, or a wait says `… did not arrive` | Run again, or plan B for that act | `make live-demo-diagnose` before the next run: start order of the app and the sensor, the writes the sensor saw, the detections and the alerts. The script restarts the app when it started before the sensor |
| `(waiting N s: …once a minute)` | Talk over it | Normal when `overwrite` or `inject` runs twice within a minute |
| `the sensor still does not see writes in the app` | Go on: the attack act still shows its CRITICAL alert, but not the `/etc/passwd` one | Tetragon's namespace-scoped policies do not match the app's pod. Role 3 saw this on their VM; their workaround is cluster-wide copies of the policies (`node/handoff/ROLE3-VM-TO-ROLE1.md`, §5.2) |
| No Falco alert in the shell act | Say that Falco flagged it in all five recorded runs | Falco's shell rule needs a real terminal; `AUTO=1` has none |
| No trust alert | Plan B for that act | The package must be in the image's SBOM, in the right ecosystem; see `run-demo/logs/trust.log` |
| `the log is empty` | Skip it in one sentence | Put an act that alerts before `log` |
| One act needs repeating | `make live-demo-act ACT=attack` | It runs on the services that are already running |
| The cluster or the VM is gone | Plan B | `make up`, `make demo-app`, `make live-demo-setup` |

## 6. Plan B: replay an earlier run

Every run keeps the one before it as `run-demo.<date-time>`, up to `KEEP_RUNS`. On the alert screen, stop
the live view (Ctrl-C) and replay a good run, one act per Enter:

```bash
python3 -m eval.demo_view --replay run-demo.<date-time>/alerts.jsonl --step
```

The header says `REPLAY of a recorded run, not live`; tell the audience too. `--speed 2` replays with the
recorded timing instead, twice as fast.

The board shows how an earlier run ended, with its steps, its log and what it had:
`python3 -m eval.demo_board --run run-demo.<date-time>`. Its header says the services have stopped.

As a last resort, keep a video of a rehearsal on the laptop: `make live-demo-video` records well
(Section 1, *A one-minute video*).

## 7. After the talk

`make live-demo-stop` stops PROVBIND's services; they keep running between runs until then. Then shut
the VM down from Ubuntu's menu (Power Off), or close its window with "Save the machine state".
VirtualBox's "Power off the machine" is like pulling the plug: the cluster usually recovers, but if it
does not, follow Section 1, *After the PC restarts*. With `FRESH=0`,
`make live-demo-reset` undoes the acts: it removes the advisory, makes the key active, restores the log and
deletes the unsigned deployment.

The demo deployment stays. The `update` attack appends one line to `/etc/passwd` in that container on each
run. `kubectl -n demo rollout restart deploy/demo-app` gives a clean container, and the next run notices
the restart by itself.

## 8. What the demo does not show

- **Building and signing (Phase 1):** `make demo-app` did it beforehand; it takes minutes and needs the
  internet. The builder, commit and Rekor entry on the envelope card are its evidence.
- **The behavioural path (ML-B):** it needs a model trained on 7 hours of traffic. The report gives its
  result: it catches the in-envelope burst.
- **Measurements:** the numbers come from 95 recorded runs (report, Section VI), not from this run.
- **Blocking at admission:** the prototype verifies and flags; it does not reject pods.
- **What PROVBIND misses** (the 15 of 65 attack runs it did not catch, `docs/COMPARISON-RUN.md`): ru-5, a
  program that only reads a credential file, since nothing it does contradicts the envelope; rk-2, the
  system-call shape of a kernel exploit, which a system-call detector complements; au-2, a build step
  that adds an undeclared program before signing, which PROVBIND only logs as Low when it runs.

## 9. How it works

| File | Role |
|---|---|
| `testbed/live-demo.conf` | The settings, with a comment on each |
| `scripts/live-demo.sh` | `run` (the default), `act NAME`, `check`, `setup`, `settings`, `reset`, `stop`, `diagnose`, `help`. `AUTO=1` skips every pause; `DRY_RUN=1` prints the commands without a cluster |
| `scripts/live-demo-video.sh` | The one-minute video (`make live-demo-video`): the data screen while PROVBIND restarts, then the board until the demo ends. The demo runs in the background with a terminal of its own, so `kubectl exec -it` works for Falco's shell rule; `check` measures the terminal |
| `eval/demo_board.py` | The audience board: what we have, the steps, the newest alert and the log, and from 180 columns the data and the services' activity; `--follow` redraws it twice a second and starts over when the run folder is replaced; `--until-pid` stops it after the demo ends |
| `eval/demo_data.py` | The data screen: the scenarios, the ML-A and ML-B datasets and the demo image's SBOM, one page each (`--step`), or all four on one screen (`--video`) |
| `eval/demo_log.py` | The live log: the steps, the services' lines, every alert-log record with its hash, and the log check; `--follow` keeps it scrolling |
| `eval/demo_view.py` | The alert screen: `--follow` live (it starts over when the run folder is replaced), `--replay FILE` for plan B |
| `run-demo/logs/demo-steps.jsonl` | The script's record of its steps for the board: the plan, then the start and end of each act, with the number of alerts written so far |
| `eval/live_demo.py` | The presenter terminal's counts and summaries, and the trust act's OSV advisory |
| `testbed/scenarios/` | The scenario pieces the acts reuse: `lib.sh`, `deploy_lib.sh`, `tamper.sh` |

With `FRESH=1`, each run:
1. Stops the previous run's services.
2. Applies one sensor policy set, moves `run-demo` aside, and lists the run's steps in the new folder, so
   the board shows them at once.
3. Starts the controller, the node, the alert engine, the trust loop and the Falco capture. Their logs go
   to `run-demo/logs/`.

The controller lists the running pods when it starts, so it verifies the running app and compiles its
envelope without a redeploy.

Tetragon applies its write, library, capability and network checks only to pods it saw start. After a
reboot, the app and Tetragon can start in the same second, and then the app's new programs are still
reported but its writes are not. So before PROVBIND starts, the script:
1. Restarts the app if it started before Tetragon was ready.
2. Once after each app start, writes a test file inside the app and checks that Tetragon reports it.
3. Restarts the app if it does not.
