# Fixes for the conference version (PROVBIND_ConfV.pdf)

For whoever edits the conference paper (`PROVBIND_ConfV.pdf`, 8 pages, reviewed 28 November 2026). It was
checked against this repository's results (`docs/figures/data/final-2026-10-09/`, `docs/results/2026-10-next/`)
and code. Each fix:
- says where it goes and why;
- quotes the current text;
- gives replacement text, ready to paste into the LaTeX source.

Test plan Section 10.6 records the same list.

**Apply these before the reviewer's four insertions (test plan Section 10.5), or together with them.** Three
of the insertions depend on fixes here; see "How these fixes meet the reviewer's requests" at the end.

**Length.** These were tested on the paper's own source (28 November):
- The texts below, with the reviewer's insertions at full length, take the paper from 8 pages to 10.
- `docs/REPORT-CONFV-LINES.md` keeps it at 8, with a larger Fig. 2 as the professor asked:
  - short versions of the texts;
  - Fig. 2 redrawn for one column (`plot_contributions --column`);
  - Table I removed, since its numbers are in the text;
  - 26 short equations moved into their sentences;
  - a few repeated sentences cut.

The long texts here remain the reference for the response letter.

- **M**: must fix. The paper says something the prototype or the results do not support.
- **S**: should fix. A reviewer would ask.
- **P**: polish.

## Already correct

- **Every evaluation number.**
  - The abstract.
  - Experiment 1 and Fig. 2:
    - 4.38 s, the median of five compiles (4.19, 4.26, 4.38, 4.38, 4.67 s);
    - 109 packages and 5,695 files;
    - Confine\* 32.76 s, including its 30 s start-up observation;
    - DeSFAM\* 1,832 s, from 329 requests and 2,302 windows;
    - 7 h of benign traffic for ML-B.
  - Experiment 2 and Fig. 3:
    - 50/65 caught, with precision 1.00, recall 0.77 and F1 0.87;
    - F1 0.58, 0.56, 0.50, 0.14 and 0 for the other systems;
    - 25/40 caught and F1 0.77 on runtime attacks alone;
    - Ryu\* 35 caught and 20 false alarms; DeSFAM\* 34 and 23;
    - the ablation: 45/65 with F1 0.82, and 20/40 with F1 0.67;
    - Ryu\* F1 0.45–0.74 across its configurations, and accuracy 0.79 on our data against the published 0.98;
    - 2.0 µs median and 9.1 µs p99 per event, over 3,264 events.
  - Table I's counts (49, 15, 10).
  - Every cell of Table II.
  - Experiment 4's delays of 1.1 s and 1.7 s.
  - Every cell of Table III; Tetragon alone at +9.7% / +7.7% and +127%.
- **Benign runs flagged by Ryu\* and DeSFAM\*.** They include the operator shell (benign-1), DNS lookups
  (benign-3) and the temporary file (ph4-14), as the text says (`detection_by_scenario.csv`,
  `docs/results/2026-10-next/RYU.md`).
- **Testbed versions:** kind v0.33.0, Tetragon 1.7.1, Falco 0.45.0, Ubuntu 24.04, Linux 7.0
  (`testbed/VERSIONS.md`).
- **Scenarios:** 19 scenarios × 5 runs = 95 runs (40 runtime attacks, 25 trust problems, 30 benign runs). The
  eight runtime, five trust and six benign kinds listed match the scenarios that were run.
- **Workloads:** four clients for 120 s, a 60/25/15% mix; 60 s of file-writing requests.
- **Eq. (65)** is exactly the log's chain rule: SHA-256, with H_0 as 64 zero hex digits (`alerts/log.py`).
- **Eqs. (59)–(62)** have the scorer's shape (`alerts/score.py`): weights 0.4, 0.2 and 0.4; a behavioural score
  of 0.6·g + 0.4·s_c, capped at Medium.
- **Eqs. (46)–(48)** describe ML-B as built (`node/mlb.py`), apart from M9:
  - per-process windows of envelope-conforming events only: 30 s or 200 events, for processes alive 10 s or
    more;
  - a per-image Isolation Forest;
  - a percentile normaliser and a 99th-percentile threshold.
- **Runtime rules:** invalid bindings raise immediate alerts; new files written at run time are not violations.
- **The three misses and why they happen.**
- **References [14], [15] and [16]** match the full-text checks in test plan Section 10.2.

## Must fix

### M1. Phase 6 is missing

**Where:** Section III-B, after Phase 5, Step 4.

**Why:** the text says "PROVBIND operates through six phases" but ends after Phase 5. None of these is
described by any phase:
- component 7 (the Trust Re-evaluator);
- contribution 4;
- the mechanism behind Experiment 4.

**Change:** add this text, with the same heading command as Phases 1 to 5.

```latex
\textbf{\textit{Phase 6: Post-Admission Trust Re-evaluation:}} The TR
re-evaluates the trust of every admitted image independently of its
runtime behavior.

\textbf{Step 1: Trust Checks.} For each admitted image $I$ with
admission context $\Gamma_I$, the TR evaluates at time $t$
\begin{equation}
v_I^{\mathrm{TR}}(t) = v_{\mathrm{key}} \wedge v_{\mathrm{trans}}
  \wedge v_{\mathrm{build}} \wedge v_{\mathrm{comp}},
\end{equation}
where $v_{\mathrm{key}}$ fails when $pk_{\mathrm{SP}}$ has been revoked,
disabled, or reported compromised, or was rotated before admission;
$v_{\mathrm{trans}}$ re-checks the inclusion proof in $\tau_I$;
$v_{\mathrm{build}}$ fails when the builder recorded in $P_I$ is
denylisted; and $v_{\mathrm{comp}}$ fails when a package in $B_I$ is the
subject of a malicious-package advisory. Advisories about ordinary
vulnerabilities are reported but do not withdraw trust.

\textbf{Step 2: Trust Alerts.} The TR runs every $\Delta_R$ and whenever
a trust input changes. When $v_I^{\mathrm{TR}}$ changes from 1 to 0, it
raises one trust alert that names the failed checks and states whether
the image's containers currently conform to $\mathcal{E}_I$. The alert
is appended to the hash chain of Eq.~(65); no runtime deviation is
required.
```

**Source:** `alerts/trust.py`.
- Four checks: key, trans, builder and comp.
- A `MAL-` advisory withdraws trust; a CVE is only reported.
- The loop runs every ΔR = 300 s, and checks its input files every 2 s.
- It alerts once, when an image goes from trusted to untrusted.

If the page limit forces a shorter version, keep at least Step 1 and the advisory policy.

### M2. The prototype flags images at admission; it does not reject them

**Where:**
- the start of Phase 2 ("admits only workloads with valid evidence");
- Phase 2, Step 4 ("admits the workload if and only if … deployment is pinned to $d_I$");
- Experiment 4 ("rejecting unsigned and already-revoked images at admission").

**Why:** the prototype has no admission webhook or admission policy.
- The controller (`controller/watch.py`) verifies each container's image digest when the container starts and
  records the result.
- A container whose image fails verification keeps running. Each of its events raises a binding alert.
- The sprint handoff (Section 1.3) lists admission enforcement (Kyverno) as out of scope, "say so plainly".

**Change (a):** in Phase 2, Step 4, add after Eq. (18):

```latex
Our prototype verifies but does not block: the AEM verifies each
container's image, by the digest the container runs, when the container
starts. A container whose image fails verification keeps running, and
each of its events raises a binding alert (Phase 4). Blocking at
admission, for example with an admission-policy engine, is a deployment
choice outside our prototype.
```

**Change (b):** in Experiment 4, replace "rejecting unsigned and already-revoked images at admission" with
"failing the verification of unsigned and already-revoked images when they start".

### M3. The Cuckoo filter was not used

**Where:**
- Phase 4, Step 1: "A Cuckoo filter accelerates membership pre-checks, while authoritative decisions rely on
  exact indexed constraints."
- Fig. 1: the label "Envelope Cuckoo filter (node cache)".

**Why:**
- The filter is only an opt-in flag (`node.run --cuckoo`, off by default).
- CF-05 measured it doubling the per-event latency with identical decisions, so it was left off
  (`node/handoff/ROLE3-TO-ROLE4.md`).
- Every result was measured without it, including the 2.0 µs per event.

**Change:** replace the sentence with the text below, and relabel Fig. 1's box "Envelope cache".

```latex
Membership is decided by exact hash-indexed lookups; a Cuckoo-filter
pre-check was evaluated and left out, because it doubled the per-event
latency without changing any decision.
```

### M4. Egress is an operator allow list, not part of the envelope

**Where:**
- the abstract: "…statically resolvable targets, the expected capabilities, and outbound network transfers. Rules
  from authenticated evidence are kept separate from inferred ones.";
- the sentence after Eq. (32).

**Why:**
- The SBOM (CycloneDX, generated by Syft) and the provenance (SLSA) that the pipeline produces state no network
  destinations. CycloneDX has a field for service endpoints, but Syft leaves it empty.
- The envelope has no egress field (`contracts/envelope.schema.json`).
- D_net checks an operator allow list (`node/verify.py`, `Egress`; `testbed/egress.json`), with origin
  CONFIGURED, and only on TCP connection attempts.

The reviewer's R2-2b insertion says so, which the abstract would then contradict.

**Change (a):** in the abstract, replace the two sentences with:

```latex
statically resolvable execution targets, and the expected capabilities;
outbound connections are checked against an operator egress policy.
Rules derived from authenticated evidence are kept separate from
inferred and operator-configured ones.
```

**Change (b):** after Eq. (32), replace "where $N_I^{decl}$ contains authenticated destination declarations
expressed through protocol, address, and port." with:

```latex
where $N_I^{decl}$ would contain authenticated destination declarations
expressed through protocol, address, and port; the SBOM and provenance
our pipeline generates carry none, so $N_I^{decl} = \emptyset$ in our
prototype.
```

R2-2b, inserted two sentences later, then explains the allow list. Eqs. (34)–(35) can stay as the design.

### M5. Constraints have three origins, not two

**Where:** Eq. (33), the sentence after it, and Eq. (60).

**Why:**
- The envelope contract and the verifier label each constraint AUTHENTICATED, INFERRED or CONFIGURED.
- The scorer gives AUTHENTICATED 1.0 and the other two 0.5 (`alerts/score.py`).
- The R2-2b insertion names CONFIGURED, which Eq. (33) does not allow.

**Change (a):** replace the body of Eq. (33) with the text below. It goes inside the existing equation
environment, as do the equations in M5(c) and M9; all three fit the IEEE column.

```latex
\pi_I(x) =
\begin{cases}
\mathsf{AUTHENTICATED}, & x \text{ is evidence-derived},\\
\mathsf{INFERRED}, & x \text{ is inferred},\\
\mathsf{CONFIGURED}, & x \text{ is operator-supplied}.
\end{cases}
```

**Change (b):** after Eq. (33), change "while inferred expectations do not constitute authenticated supply-chain
claims" to "while inferred and operator-configured expectations do not constitute authenticated supply-chain
claims".

**Change (c):** replace Eq. (60) with:

```latex
\begin{split}
s_\pi(\mathsf{AUTHENTICATED}) &> s_\pi(\mathsf{INFERRED})\\
  &= s_\pi(\mathsf{CONFIGURED}).
\end{split}
```

### M6. Capabilities: no authenticated declarations and no pod-level cap in the prototype

**Where:** Eqs. (28)–(30) and the sentence that defines $C_I^{decl}$ and $C_I^{K8s}$.

**Why:**
- Neither the SBOM nor the provenance declares capabilities.
- The compiler works per image and cannot see the pod, so it does not intersect with $C_I^{K8s}$
  (`compiler/caps.py`).
- Every capability in the envelope is INFERRED. It comes from the ML-A model when one is installed, otherwise
  from a curated allowlist and a privileged-port rule.
- Which of the two produced the envelope in `run-final` cannot be read from this repository (VM check 2).

**Change:** add after "…permitted by the effective Kubernetes security context.":

```latex
In our prototype $C_I^{decl} = \emptyset$, because neither the SBOM nor
the provenance declares capabilities, and the compiler, which works per
image, does not apply $C_I^{K8s}$; hence $C_I = \widehat{C}_I^{inf}$, and
every capability constraint is $\mathsf{INFERRED}$.
```

### M7. Execution checks use the path only, and outside-closure executions are Low-severity records

**Where:** Phase 4, Step 2 (Eqs. (42)–(45)); the abstract; Experiment 2; the metrics paragraph of Section IV.

**Why:** two points.

1. **No runtime hash.** The prototype runs in path-only mode.
   - Tetragon 1.7.1's exec events carry no file hash, and no hash source is wired into the node (`node/run.py`;
     test PH4-07 was blocked).
   - So the hash term of Eq. (43) and $D_{hash}$ were never exercised.
   - Binary replacement (ru-4) is caught as a $D_{write}$ on a declared file.
2. **Outside-closure executions.** Eq. (43) makes every execution outside $F_I^{exec}$ a deviation. The prototype
   splits it (`node/verify.py`, `alerts/score.py`):
   - A file that no layer contains is D_exec or D_load "undeclared" (High or Critical).
   - A declared file outside the closure is recorded at Low severity (capped at 34). Examples: the shell an
     operator starts (benign-1, ph4-14), glibc's NSS libraries loaded by DNS lookups (benign-3), and the
     build-generated program (au-2).

   Only alerts above Low count as detections (`eval/compare.py`). So "no alerts for 30 benign runs" holds only
   under that rule: three of the six benign scenarios produce Low records. The paper's own Eq. (43) predicts
   alerts on runs that Fig. 3 reports as clean. The R1 insertion's "Low-severity outside-closure record" also
   needs this definition. DS3's Section V-D stated the counting rule; this version dropped it.

**Change (a):** in Phase 4, Step 2, add after "…observed network destination.":

```latex
Our prototype runs in path-only mode: Tetragon reports no file hash, so
the hash term of Eq.~(43) and $D_{hash}$ are not evaluated, and a
replaced binary is detected when it is written ($D_{write}$). Execution
checks distinguish two cases: a file absent from $F_I$ yields $D_{exec}$
or $D_{load}$ (\emph{undeclared}), whereas a file in $F_I$ outside
$Q_I$, such as a shell started by an operator, yields a low-severity
\emph{outside-closure} record, because static resolution cannot
enumerate every legitimate dynamic execution.
```

**Change (b):** in Section IV, at the end of "Baselines and Metrics", add:

```latex
A run counts as detected when PROVBIND raises an alert above Low
severity; low-severity outside-closure records are logged but not
counted. Falco counts as detecting a run when any of its rules fires.
```

**Change (c):** in the abstract, change "gives no alerts for 30 benign runs" to "raises no false alarm in 30 benign
runs". In Experiment 2, change "without raising alerts on the 30 benign runs" to "without a false alarm on the 30
benign runs".

### M8. The provenance graph has no runtime vertices

**Where:** Phase 3, Step 4: "The graph contains IMAGE, LAYER, PACKAGE, FILE, CONTAINER, and PROCESS vertices, …
runtime relationships are added from observed events."

**Why:** the graph code (`alerts/attribute.py`) creates IMAGE, LAYER, FILE and PACKAGE vertices only, with these
edges: CONTAINS, INTRODUCES, DECLARES, OWNS, and DEPENDS_ON scoped per image. No code writes CONTAINER or PROCESS
vertices or INSTANCE_OF, RUNS, EXECUTES or LOADS edges. Runtime context stays in each alert (the process chain),
which keeps graph writes off the event path.

**Change:** replace the two sentences from "The graph contains" to "added from observed events." with:

```latex
The graph contains IMAGE, LAYER, PACKAGE, and FILE vertices, connected
through CONTAINS (image to layer), INTRODUCES (layer to file), DECLARES
(image to package), OWNS (package to file), and per-image DEPENDS\_ON
relationships, all derived from verified evidence. Runtime context
(container, process, and process ancestry) is kept in each alert rather
than in the graph, which keeps graph updates off the event path.
```

### M9. ML-B also flags windows beyond the benign range

**Where:** Eq. (49) and the text after it.

**Why:** the ML-B that was evaluated has a range guard, on by default (`node/mlb.py`, `node/README.md`). It also
flags a window in which any feature exceeds twice its largest benign value. The reason:
- An Isolation Forest scores every window beyond its training range like the most extreme benign window.
- On the synthetic data, attack-2's burst scored exactly $\theta_A$, and the forest alone missed it in every seed.

The paper presents behavioural screening as the forest alone. VM check 1 shows which rule caught attack-2 in
`run-final`.

**Change:** replace Eq. (49) with the version below, and add the sentence that follows it:

```latex
\begin{split}
a_{\mathrm{beh}}(q,W) = \mathbf{1}\big[&\bar{s}_A(q,W) \ge \theta_I^A\\
  &\lor \exists j: x_{q,W}[j] > 2\max\nolimits_{x \in X_I^{ben}} x[j]\big],
\end{split}
```

```latex
where $X_I^{ben}$ denotes the benign training and validation windows.
The second term, a range guard, is needed because an Isolation Forest
scores any point beyond its training range like the most extreme benign
window and therefore cannot flag activity far outside normal behavior.
```

If VM check 1 shows the forest alone flagged attack-2, you can add "In our runs, the forest alone flagged N of the
five attack-2 runs."

### M10. The attribution "correctness" claim is not in the results (DS3's M3, still open)

**Where:**
- Experiment 3 ("We evaluate attribution accuracy and coverage against controlled build-time ground truth";
  "correctly resolves"; "100% layer-attribution accuracy and 100% accuracy…");
- Table I's "Correct/Resolved" column and its note "Correctness is evaluated against controlled ground truth";
- the conclusion ("correctly attributed all resolvable provenance relationships").

**Why:** the exported results (`figures.json`, `c3_attribution`) count the alerts that *name* each field:
- the layer in 15 of 15;
- the package and dependency path in 10 of 15.

They do not compare the named layer or package with the build. Either:
- **(A)** do that check now (VM check 3; a few files, 15 alerts) and keep the claims; or
- **(B)** make these changes:
  - Delete Table I's "Correct/Resolved" column and the sentence "Correctness is evaluated against controlled
    ground truth."
  - Experiment 3, first sentence: "We evaluate attribution coverage: which fields each alert names."
  - Replace "PROVBIND correctly resolves all 15 introducing layers and all 10 available package and
    dependency-path relationships" with "PROVBIND names the introducing layer in all 15, and the package and
    dependency path in the 10 whose files the SBOM assigns to a package".
  - Replace "PROVBIND achieves 100% layer-attribution accuracy and 100% accuracy for resolved package and
    dependency relationships, without fabricating unsupported provenance" with "PROVBIND names a layer for every
    image-resident file and reports missing package ownership as unresolved rather than guessing it".
  - In the conclusion, replace "correctly attributed all resolvable provenance relationships" with "named the
    introducing layer of every image-resident file in its alerts".

### M11. The DeSFAM\* caveat and the evaluation's limits are missing (DS3's M1, dropped again)

**Where:** the conclusion's paragraph "The current evaluation focuses on a representative application …
motivating further optimization for diverse cloud-native environments."

**Why:**
- PROVBIND's runtime lead over DeSFAM\* (F1 0.77 against 0.70) rests on DeSFAM\*'s 23 false alarms.
- Our DeSFAM\* omits the parts of DeSFAM that suppress false alarms.
- Without any false alarm, DeSFAM\* would reach F1 0.92 on the runtime attacks (34/40, precision 1).
- The paper also does not give:
  - the false-positive bound of five repetitions;
  - that the builder and transparency checks were not tested;
  - that UDP and runtime hashes are not monitored.

**Change:** replace the paragraph with:

```latex
The evaluation is limited to one application on a single-node cluster
and to re-implemented baselines. Our DeSFAM* omits its autoencoder,
benign-pattern filter, and moving threshold, the components that
suppress false alarms; without any false alarm, its runtime-only $F_1$
would be 0.92, above PROVBIND's 0.77, so a closer re-implementation
could narrow or reverse the runtime comparison, although not the trust
results. Ryu et al.* uses only its host-based detector. Each scenario
was repeated five times, so zero false alarms in 30 benign runs bounds
the false-positive rate only below about 10\% at 95\% confidence. The
trust experiments covered key revocation and malicious-package
advisories, not builder revocation or transparency-log inconsistencies.
Coverage remains constrained by SBOM completeness, the absence of
runtime file hashes and UDP monitoring, and attacks that mimic permitted
behavior; process-intensive workloads incur higher overhead.
```

## Should fix

### S1. Phase 1: say how the prototype realises $h_I$ (DS3's S5)

The prototype signs no single bundle commitment. After Eq. (6), add:

```latex
Our prototype realizes this record with Sigstore: Cosign signs $d_I$
(recorded in Rekor), and the SBOM and provenance are in-toto
attestations whose subject is $d_I$, signed with the same key. Because
$d_I$ is the digest of $M_I$, which names the digests of $C_I$ and of
every layer, these signatures bind the same tuple as Eq.~(4), and
$v_{com}$ reduces to checking each attestation's subject against $d_I$.
```

### S2. Describe the kernel-side filters (DS3's S1)

Cost, CPU and detection were all measured with them:
- an identical event is reported once a minute;
- the request workloads therefore cause almost no events, hence 0.2% of a core;
- a repetition within a minute raises no new alert.

In Section IV, after "…executable-mapping, and network events.", add:

```latex
Kernel-side filters forward only absolute write paths in the monitored
namespace and report an identical event at most once per minute (per
process; across processes for library loads); with unfiltered policies,
the p95 latency of file-writing requests rose by 378\% instead of 8.0\%.
A repetition within a minute therefore raises no new alert.
```

Source: test plan 10.1 ("Collection").

### S3. The testbed is a virtual machine; key state and advisories are emulated

Sprint handoff 1.3 asks for both to be stated.
- **The VM.** In Section IV, change "on Ubuntu 24.04 (Linux 7.0)" to "in a VirtualBox virtual machine (Ubuntu
  24.04, Linux 7.0, N vCPUs, M GB of memory)". Fill in N and M on the VM; they are not recorded in this
  repository.
- **Emulation.** After "…clean deployment.", add:

  ```latex
  Key revocation is emulated by a key-status file that both admission and
  the TR read, and advisories come from a local feed in OSV format.
  ```

### S4. Ryu\* is trained on attacks too

**Where:** "with learned baselines trained on pre-attack data excluding the evaluated run".

**Why:** Ryu\* is supervised, as the original is. It learns from the benign traces and from labelled runs of the
known attacks rk-2 and rk-3, scoring each of their runs with a model trained without that run
(`eval/baselines/ryu_estimate.py`).

**Change:** replace the clause with:

```latex
DeSFAM* learns only from benign traces; Ryu et al.*, a supervised
classifier like the original, learns from benign traces and from labeled
runs of the known attacks rk-2 and rk-3, and no run is scored by a model
trained on it.
```

### S5. The abstract's trust claim (DS3's M5)

No experiment changed a builder, and "any modifications" overstates. Replace "independently recognizes any
modifications in signing key, builder, or component trust after admission" with "independently detects
post-admission changes in signing-key and component trust, such as a revoked key or a new malicious-package
advisory". Contribution 4 can keep "builder": the check exists (`alerts/trust.py`), and M11 says it was not tested.

### S6. "five independent repetitions" (DS3's S3)

The runs repeat one scenario on one service, so they are not independent samples. Write "five repetitions".

### S7. "the observed runtime-only $F_1$ ordering remains unchanged"

Ryu\*'s majority-rule configuration falls below DeSFAM\* (0.45 against 0.70), and the run-label one ties it
(0.70). Only PROVBIND's place holds. Write "PROVBIND's runtime-only $F_1$ remains the highest in every
configuration".

### S8. Trust problems and Falco

"Half of PROVBIND's detections in this group are trust problems, which runtime-only detectors are unable to
detect" sits beside Fig. 3 and Table II, which credit Falco with 15 of the 25 trust runs. Replace with:

```latex
Half of PROVBIND's detections in this group are trust problems, which
runtime-only detectors cannot recognize as such: Falco's 15 come from
generic start-up rules that also fire on the clean image.
```

### S9. Credential-read mimicry sends a digest, not the secret

ru-5 sends only the token's SHA-256 digest (`testbed/demo-app/tier2.py`). Replace "sends a secret to an allowed
destination" with "reads the service-account token and sends its digest to an allowed in-cluster destination".

### S10. The context score $s_c$

The text says "$s_c$ excludes unresolved provenance fields". The scorer instead does this (`alerts/score.py`):
- an unresolved owner or depth scores 0.5 (between the extremes), not excluded;
- $s_c$ also includes the container's privilege (privileged 1.0, root 0.5, non-root 0.2), which is not provenance.

Replace with:

```latex
$s_c$ combines dependency depth (an unresolved depth scores midway) with
the container's privilege.
```

### S11. Citations

- **Introduction, "eBPF-based behavioral monitoring [13]–[16]".** [13] is a survey of container attacks and
  defenses, and [16] reads cgroup resource counters, not eBPF events. Write "container runtime monitoring and
  anomaly detection [13]–[16]".
- **Related work, "malware containment with eBPF [14], [15]".** Both detect malicious containers. Write
  "eBPF-based malicious-container detection [14], [15]".
- **Related work, "detection of behavior anomalies [16]".** Write "resource-usage anomaly detection [16]".

## Polish

- **P1. Introduction:** "uploading code" should be "loading code" (the $D_{load}$ class).
- **P2. Abstract:** "This document describes PROVBIND, which is a provenance-dependent runtime integrity system
  that provides proof of the supply chain after admission" should be "This paper presents PROVBIND, a
  provenance-bound runtime integrity verification system that extends authenticated supply-chain evidence
  beyond admission".
- **P3. System model wording:**
  - SCR: drop "as well as to assure compliance with the conditions of its use"; "artefacts" should be
    "artifacts".
  - AEM: replace "assesses if images are signed with regard to their SBOM results" with "verifies the image
    signature, the SBOM and provenance attestations, their transparency-log entries, and the signer's current
    trust".
  - RIV: replace "regulated and inferred data constraints, keeping the original source of the events intact"
    with "authenticated and inferred constraints, retaining each constraint's evidentiary origin".
  - TR: replace "checks the status and the running images regularly" with "re-evaluates the signing key,
    builder, and component advisories of every running image periodically and".
- **P4. Introduction:** "temporal and semantic discrepancy persisted" should be "a temporal and semantic gap
  persists".
- **P5. Conclusion:** "a representative application" should be "one application"; M11's text already says so.
- **P6. Fig. 1:** the Trust Re-evaluator has no input from an advisory feed, yet Experiment 4 depends on one.

## How these fixes meet the reviewer's requests (test plan 10.5)

| Insertion | Depends on | Why |
|---|---|---|
| R2-1, what PROVBIND cannot detect by design | — | Consistent as drafted |
| R1, could the misses be caught | M7 | It says au-2 "surfaces only as a Low-severity outside-closure record"; M7(a) defines that record |
| R2-2a, LightGBM's training data | M6 | Consistent; M6 adds that every capability is INFERRED because $C_I^{decl}$ is empty |
| R2-2b, InferEgress | M4, M5 | It names CONFIGURED (needs M5's Eq. (33)), and says neither SBOM nor provenance states destinations (contradicts the abstract and the text after Eq. (32) until M4 is applied) |
| R3, the Isolation Forest alone | M9 | Its "it" is the behavioural path; with M9, that path is the forest plus the range guard, which keeps the sentence true whichever rule caught attack-2 |

## Checks to run on the VM

Run from the repository folder, where `run-final/` is.

1. **Which ML-B rule caught attack-2 (M9):**

   ```bash
   grep '"D_beh"' run-final/detections.jsonl | grep -c 'θ_A'             # windows the forest flagged
   grep '"D_beh"' run-final/detections.jsonl | grep -c 'benign maximum'  # windows the range guard flagged
   ```

2. **Where run-final's capabilities came from (M6, R2-2a).** Entries with a `probability` field came from the
   ML-A model; entries without one came from the allowlist.

   ```bash
   python3 -c "import json,glob; [print(p, json.load(open(p))['capabilities']) for p in glob.glob('run-final/envelopes/*.json')]"
   ```

3. **Attribution against the build (M10, option A).** List what the 15 image-content alerts name:

   ```bash
   python3 - <<'PY'
   import json, collections
   seen = collections.Counter()
   for line in open("run-final/alerts.jsonl"):
       a = json.loads(line)
       at = a.get("attribution") or {}
       if at.get("layer") is not None:
           seen[(a["class"], a["violated_clause"], at["layer"], at.get("package"))] += 1
   for (cls, clause, layer, pkg), n in seen.items():
       print(n, cls, clause, "layer", layer, pkg, sep=" | ")
   PY
   ```

   Then check each named layer and package independently:
   - `docker image history --no-trunc <image@digest>` shows which Dockerfile step made each layer. Layer 0 is
     the first.
   - Inside the image, `dpkg -S <path>` names a file's package. "no path found" means no package owns it.

## Not checked

The authors of reference [30] (Tan et al., CCS 2026) against arXiv:2603.16694. arxiv.org is blocked by this
session's network policy.

Reference details not covered by test plan 10.2 were not checked against the publishers' pages: [1], [4], [6],
[12], [13], [18], [19], [21]–[27], [30] and [31].
