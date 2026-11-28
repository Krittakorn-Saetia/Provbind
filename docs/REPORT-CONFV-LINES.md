# PROVBIND_ConfV.tex: every change, line by line

Line numbers are those of the conference paper's LaTeX source as Role 1 received it on 28 November 2026 (1,372
lines; the reviewer's line numbers match it: 199, 455, 493, 930, 935–936). The fixes and their reasons are in
`docs/REPORT-CONFV-FIXES.md`; the reviewer's requests in test plan 10.5.

## How to apply

- **By hand:** do the steps below in order.
  - They run from the end of the file to the start, so each line number is still right when you reach it.
  - Each step also quotes the exact text, so Ctrl+F finds it even in a slightly different version.
- **All at once:** a copy of the source with every step applied (`PROVBIND_ConfV_fixed.tex`) and its PDF were sent
  to Role 1 with this guide. Following the steps gives the same file. It compiles to 9 pages; the only overfull box
  is Table II's, as in the original.

## Before you start

- **Pages.** The received version is exactly 8 pages.
  - With every change below it is 9: page 9 holds most of the references, about one column.
  - With the reviewer's insertions at full length it would be 10, so the reviewer and fix texts here are the short
    versions. The long ones are in `docs/REPORT-CONFV-FIXES.md` and test plan 10.5, for the response letter.
  - If the limit is 8 pages, you still need to cut about one column. The steps marked "Optional" (applied in the
    fixed file) are not enough on their own.
  - Biggest candidates, the authors' call:
    - Fig. 2: every number in it is also in Experiment 1's text.
    - Table I: after Step 5, its numbers are all in the text.
    - Phase 5's equations, which could be condensed.
- **Red placeholders.** Step 13 writes `[N]` vCPUs and `[M]` GB of memory in red. Fill them in from the VM:
  `nproc`, then `free -g`.
- **Not in the .tex.** Fig. 1 is an image. In its drawing, relabel "Envelope Cuckoo filter (node cache)" to
  "Envelope cache" (M3). Optionally, add an arrow from an advisory feed into the Trust re-evaluator (P6).
- **Step 5** (M10, option B) removes the "correct against ground truth" claims. Skip it only if you run VM check 3
  in `docs/REPORT-CONFV-FIXES.md` and every attribution matches the image.
- **Not applied:** R3's optional second sentence about retraining (test plan 10.5).
- **Unchanged:** Table II is 8 pt wider than the column, as in your original. Changing `\setlength{\tabcolsep}{2.5pt}`
  to `1.5pt` in that table fixes it (line 1041 of your file; tested).
- **Labels:** M must fix, S should fix, P polish, R the reviewer's requests, as in `docs/REPORT-CONFV-FIXES.md`.

---

## Step 1 · lines 1152–1161 · Conclusion, limitations (M11, P5)

The DeSFAM* caveat, the 0/30 bound, untested checks, missing signals. Line 1161 goes on with "Future work will evaluate…": keep that part; only the text below is replaced.

**Find (lines 1152–1161):**

```latex
The current evaluation focuses on a representative application
and a single-node Kubernetes environment, with selected baselines
evaluated through trace-based re-implementations. Broader
deployment scenarios and independent assessment of behavioral
screening would further strengthen the evaluation. Detection
and attribution coverage depend on behavioral characteristics,
telemetry support, and available supply-chain evidence.
Although steady-state overhead remains low, process-intensive
workloads incur higher monitoring costs, motivating further
optimization for diverse cloud-native environments. 
```

**Replace with:**

```latex
The evaluation covers one application on a single-node cluster,
with re-implemented baselines. Our DeSFAM$^{*}$ omits the
autoencoder, benign-pattern filter, and moving threshold that
suppress false alarms; without false alarms its runtime-only $F_1$
would be 0.92, above PROVBIND's 0.77, though the trust results would
stand. Five repetitions bound the false-positive rate only below
about 10\% at 95\% confidence. Builder revocation and
transparency-log inconsistencies were not tested, and coverage is
limited by SBOM completeness, the absence of runtime file hashes and
UDP monitoring, and mimicry; process-intensive workloads cost more.
```

## Step 2 · lines 1147–1148 · Conclusion, first paragraph (M10 (option B))

Same reason as Experiment 3.

**Find (lines 1147–1148):**

```latex
and correctly attributed all resolvable
provenance relationships.
```

**Replace with:**

```latex
and named the introducing layer of
every image-resident file in its alerts.
```

## Step 3 · lines 1032–1034 · Optional: Experiment 4's last sentence (saves space)

It restates the result.

**Find (lines 1032–1034):**

```latex
The remaining baselines maintain no supply-chain trust state.
These results demonstrate that independent trust re-evaluation
extends detection beyond observable runtime deviations.
```

**Replace with:**

```latex
The remaining baselines maintain no supply-chain trust state.
```

## Step 4 · lines 1021–1023 · Experiment 4 (M2)

Unsigned and revoked images fail verification; they are not rejected.

**Find (lines 1021–1023):**

```latex
rejecting unsigned and already-revoked images at admission
and identifying component advisories through trust
re-evaluation.
```

**Replace with:**

```latex
failing the verification of unsigned and already-revoked
images when they start and identifying component advisories
through trust re-evaluation.
```

## Step 5 · lines 961–1012 · Experiment 3 and Table I (M10 (option B))

The results count the fields alerts name; no check against the build was exported. Skip this step only if you run VM check 3 and every attribution matches the image.

**Find (lines 1011–1012):**

```latex
\textit{Resolved} denotes fields supported by available evidence.
Correctness is evaluated against controlled ground truth.
```

**Replace with:**

```latex
\textit{Resolved} denotes fields supported by available evidence.
```

**Find (lines 992–1004):**

```latex
\begin{tabular}{@{}lccc@{}}
\toprule
\textbf{Attribution} &
\textbf{Applicable} &
\textbf{Resolved} &
\textbf{Correct/Resolved} \\
\midrule
Container           & 49 & 49 & 49/49 \\
Process             & 49 & 49 & 49/49 \\
Violated constraint & 49 & 49 & 49/49 \\
Package             & 15 & 10 & 10/10 \\
Image layer         & 15 & 15 & 15/15 \\
Dependency path     & 15 & 10 & 10/10 \\
```

**Replace with:**

```latex
\begin{tabular}{@{}lcc@{}}
\toprule
\textbf{Attribution} &
\textbf{Applicable} &
\textbf{Resolved} \\
\midrule
Container           & 49 & 49 \\
Process             & 49 & 49 \\
Violated constraint & 49 & 49 \\
Package             & 15 & 10 \\
Image layer         & 15 & 15 \\
Dependency path     & 15 & 10 \\
```

**Find (line 986):**

```latex
\caption{Provenance attribution coverage and accuracy.}
```

**Replace with:**

```latex
\caption{Provenance attribution coverage.}
```

**Find (lines 981–983):**

```latex
PROVBIND achieves 100\% layer-attribution accuracy and 100\%
accuracy for resolved package and dependency relationships,
without fabricating unsupported provenance.
```

**Replace with:**

```latex
PROVBIND names a layer for every image-resident file and
reports missing package ownership as unresolved rather than
guessing it.
```

**Find (lines 971–972):**

```latex
correctly resolves all 15 introducing layers and all 10
available package and dependency-path relationships.
```

**Replace with:**

```latex
names the introducing layer in all 15, and the package and
dependency path in the 10 whose files the SBOM assigns to a
package.
```

**Find (line 968):**

```latex
Table~\ref{tab:attr} shows that all 49 alerts correctly identify
```

**Replace with:**

```latex
Table~\ref{tab:attr} shows that all 49 alerts identify
```

**Find (lines 964–966):**

```latex
We evaluate attribution accuracy and coverage against controlled
build-time ground truth, including introducing image layers,
package ownership, and dependency paths.
```

**Replace with:**

```latex
We evaluate attribution coverage: which fields each alert names,
including introducing image layers, package ownership, and
dependency paths.
```

**Find (line 961):**

```latex
\subsubsection*{\textbf{Experiment 3: Provenance Attribution Accuracy and Coverage}}
```

**Replace with:**

```latex
\subsubsection*{\textbf{Experiment 3: Provenance Attribution Coverage}}
```

## Step 6 · lines 948–949 · Optional: Experiment 2's per-event sentence (saves space)

The numbers speak for themselves.

**Find (lines 948–949):**

```latex
3,264 events, demonstrating low event-level verification
cost.
```

**Replace with:**

```latex
3,264 events.
```

## Step 7 · lines 938–944 · Experiment 2, Ryu et al. sensitivity (S7; also shorter)

Ryu*'s 0.45 variant falls below DeSFAM*, so only PROVBIND's place holds; shorter.

**Find (lines 938–944):**

```latex
Sensitivity analysis of the Ryu et al. re-implementation
across three scoring configurations yields runtime-only
$F_1$ scores of 0.45--0.74. Using the authors' random
70:30 window split, it achieves 0.79 accuracy on our data
versus 0.98 on their original dataset. Although performance
depends on the dataset and scoring configuration, the
observed runtime-only $F_1$ ordering remains unchanged.
```

**Replace with:**

```latex
Across three scoring configurations, Ryu et al.$^{*}$ reaches a
runtime-only $F_1$ of 0.45--0.74, and 0.79 accuracy with the
authors' random 70:30 window split (0.98 on their dataset);
PROVBIND's runtime-only $F_1$ remains the highest.
```

## Step 8 · lines 928–936 · Experiment 2, the misses (S9, R1 (reviewer), R3 (reviewer))

ru-5 sends a digest; the reviewer asked whether the misses could be caught (their line 930) and for the Isolation Forest's counts (their lines 935-936).

**Find (lines 935–936):**

```latex
false positives, though its detection rate on other
in-envelope attacks was not measured.
```

**Replace with:**

```latex
false positives; across the four attack types that stay inside
the envelope (attack-2, rk-2, ru-5, and au-2; 20 runs), it
flagged only attack-2's write bursts (5 of 20 runs), and it
flagged none of the 30 benign runs.
```

**Find (lines 930–931):**

```latex
and is therefore expected by construction. In contrast,
behavioral screening detects the in-envelope write bursts.
```

**Replace with:**

```latex
and is therefore expected by construction. Of these, only
the last is a limit of the design; it surfaces as a low-severity
outside-closure record. The other two are limits of the signals:
PROVBIND observes neither arbitrary system calls, such as the \texttt{waitid}
and \texttt{splice} calls of rk-2, nor file reads, such as ru-5's read
of the service-account token. System-call events, with which
DeSFAM$^{*}$ flags both (but also 23 of the 30 benign runs), or
monitoring of secret-file reads could catch them; we leave these
signals to future work.

Behavioral screening detects the in-envelope write bursts.
```

**Find (line 928):**

```latex
sends a secret to an allowed destination~\cite{b19}.
```

**Replace with:**

```latex
sends a secret's digest to an allowed destination~\cite{b19}.
```

## Step 9 · lines 911–916 · Experiment 2, first two paragraphs (S8, M7)

Fig. 3 credits Falco with 15 trust runs; benign runs raised no alert above Low.

**Find (lines 915–916):**

```latex
25 out of 40 runtime-attack runs without raising
alerts on the 30 benign runs.
```

**Replace with:**

```latex
25 out of 40 runtime-attack runs without a false
alarm on the 30 benign runs.
```

**Find (lines 911–912):**

```latex
Half of PROVBIND's detections in this group are trust problems,
which runtime-only detectors are unable to detect.
```

**Replace with:**

```latex
Half of PROVBIND's detections in this group are trust problems,
which runtime-only detectors cannot recognize as such: Falco's
15 come from generic start-up rules that also fire on the clean
image.
```

## Step 10 · lines 889–892 · Optional: Experiment 1's last sentence (saves space)

It repeats the paragraph's first sentence.

**Find (lines 889–892):**

```latex
(7\,h in our setup) but does not delay deterministic verification.
Thus, PROVBIND establishes an artifact-specific runtime reference
directly from authenticated supply-chain evidence without
prior workload execution.
```

**Replace with:**

```latex
(7\,h in our setup) but does not delay deterministic verification.
```

## Step 11 · lines 867–874 · Baselines and Metrics (S4, M10, M7)

Ryu* is trained on two known attacks; attribution is measured as coverage; state the counting rule.

**Insert after line 874**, which ends `verification overhead from telemetry collection costs.`. Paste on a new line:

```latex
A run counts as detected when PROVBIND raises an alert above
Low severity; low-severity outside-closure records are logged
but not counted. Falco counts as detecting a run when any of
its rules fires.
```

**Find (line 871):**

```latex
attribution accuracy and coverage, compilation and verification
```

**Replace with:**

```latex
attribution coverage, compilation and verification
```

**Find (lines 867–870):**

```latex
All re-implementations
process system-call traces from identical runs, with learned
baselines trained on pre-attack data excluding the evaluated
run.
```

**Replace with:**

```latex
All re-implementations
process system-call traces from identical runs. DeSFAM$^{*}$
learns only from benign traces; Ryu et al.$^{*}$, a supervised
classifier like the original, learns from benign traces and from
labeled runs of the known attacks rk-2 and rk-3, and no run is
scored by a model trained on it.
```

## Step 12 · lines 851–861 · Evaluation Scenarios (S6, R1/R3/S4 (scenario names), S3)

Repetitions, not independent samples; the insertions name scenarios, so name them here; key state is emulated.

**Find (line 861):**

```latex
and clean deployment.
```

**Replace with:**

```latex
and clean deployment. Key revocation is emulated by a
key-status file that both admission and the TR read, and
advisories come from a local feed in OSV format.
```

**Find (lines 854–857):**

```latex
dropped-code execution, library injection, binary replacement,
unexpected egress, in-envelope write bursts, build-generated
execution, kernel-exploit-like behavior, and credential-read
mimicry.
```

**Replace with:**

```latex
dropped-code execution (attack-1), library injection (rk-3),
binary replacement (ru-4), unexpected egress (ru-3),
in-envelope write bursts (attack-2), build-generated execution
(au-2), kernel-exploit-like behavior (rk-2), and credential-read
mimicry (ru-5).
```

**Find (lines 851–852):**

```latex
We construct 19 scenarios with five
independent repetitions,
```

**Replace with:**

```latex
We construct 19 scenarios with five
repetitions each,
```

## Step 13 · lines 841–845 · Evaluation, first paragraph (S3, M2, S2)

The testbed is a VM (fill in the two red values); verification happens at container start; results depend on the kernel-side rate limits.

**Find (line 845):**

```latex
and network events. A Python web service with a benign
```

**Replace with:**

```latex
and network events. Kernel-side filters report an identical
event at most once per minute, so a repetition within a minute
raises no new alert (unfiltered, file-writing requests cost
$+$378\% at p95). A Python web service with a benign
```

**Find (line 843):**

```latex
provenance verified at admission. Tetragon 1.7.1 collects
```

**Replace with:**

```latex
provenance verified when each container starts. Tetragon 1.7.1 collects
```

**Find (line 841):**

```latex
cluster (kind 0.33) on Ubuntu 24.04 (Linux 7.0), with
```

**Replace with:**

```latex
cluster (kind 0.33) in a VirtualBox virtual machine (Ubuntu
24.04, Linux 7.0, \textcolor{red}{[N]}~vCPUs, \textcolor{red}{[M]}~GB of memory), with
```

## Step 14 · line 833 · End of Phase 5: add Phase 6 (M1)

The paper announces six phases and describes five.

**Insert after line 833**, which ends `and audit.`. Paste on a new line:

```latex
\medskip
\subsubsection*{\textbf{Phase 6: Post-Admission Trust Re-evaluation}}
\label{phase:trust}

The TR re-checks every admitted image every $\Delta_R$ (300\,s in our
prototype) and within 2\,s of any change to its inputs. Trust holds
while $pk_{\mathrm{SP}}$ is not revoked, disabled, or compromised, the
inclusion proof in $\tau_I$ still verifies, the builder in $P_I$ is
not denylisted, and no package in $B_I$ has a malicious-package
advisory; advisories about ordinary vulnerabilities are reported
without withdrawing trust. When an image loses trust, the TR raises
one alert, appended to the chain of Eq.~\eqref{eq:violation-chain},
that names the failed checks and states whether the image's
containers conform to $\mathcal{E}_I$; no runtime deviation is
required.
```

## Step 15 · line 784 · Phase 5, Step 2, the context score (S10)

The scorer gives unresolved depth 0.5 and adds container privilege.

**Find (line 784):**

```latex
and $s_c$ excludes unresolved provenance fields.
```

**Replace with:**

```latex
and $s_c$ combines dependency depth (an unresolved depth
scores midway) with the container's privilege.
```

## Step 16 · lines 771–773 · Eq. (60) (M5)

Three origins; the scorer gives INFERRED and CONFIGURED the same weight.

**Find (lines 771–773):**

```latex
s_{\pi}(\mathsf{AUTHENTICATED})
>
s_{\pi}(\mathsf{INFERRED}).
```

**Replace with:**

```latex
\begin{split}
s_{\pi}(\mathsf{AUTHENTICATED})&>s_{\pi}(\mathsf{INFERRED})\\
&=s_{\pi}(\mathsf{CONFIGURED}).
\end{split}
```

## Step 17 · lines 675–678 · Eq. (49) (M9)

The evaluated ML-B also flags windows beyond twice the benign maximum.

**Find (lines 675–678):**

```latex
a_{\mathrm{beh}}(q,W)=
\mathbf{1}[\bar{s}_A(q,W)\geq\theta_I^A].
\label{eq:behavior-anomaly}
\end{equation}
```

**Replace with:**

```latex
\begin{split}
a_{\mathrm{beh}}(q,W)=\mathbf{1}\big[&\bar{s}_A(q,W)\geq\theta_I^A\\
&\lor\exists j:\mathbf{x}_{q,W}[j]>2\max\nolimits_{\mathbf{x}\in\mathcal{X}_I^{ben}}\mathbf{x}[j]\big],
\end{split}
\label{eq:behavior-anomaly}
\end{equation}
where $\mathcal{X}_I^{ben}$ holds the benign windows. This range guard
catches activity beyond the training range, which an Isolation Forest
scores like the most extreme benign window.
```

## Step 18 · line 633 · Phase 4, Step 2, after Eq. (45) (M7)

No runtime hash; outside-closure executions are Low-severity records.

**Insert after line 633**, which ends `and observed network destination.`. Paste on a new line:

```latex
Our prototype is path-only, as Tetragon reports no file hash, so
the hash term of Eq.~\eqref{eq:exec-verification} and
$D_{\mathrm{hash}}$ are not evaluated. A file absent from
$\mathcal{F}_I$ yields $D_{\mathrm{exec}}$ or $D_{\mathrm{load}}$
(\emph{undeclared}); a file in $\mathcal{F}_I$ outside
$\mathcal{Q}_I$, such as an operator's shell, yields a low-severity
\emph{outside-closure} record.
```

## Step 19 · lines 590–592 · Phase 4, Step 1, the Cuckoo filter (M3)

It was off in every measurement (it doubled per-event latency).

**Find (lines 590–592):**

```latex
A Cuckoo filter
accelerates membership pre-checks, while authoritative
decisions rely on exact indexed constraints.
```

**Replace with:**

```latex
Membership is decided
by exact hash-indexed lookups; a Cuckoo-filter pre-check
doubled per-event latency and was left out.
```

## Step 20 · lines 542–547 · Phase 3, Step 4, the provenance graph (M8)

No code writes CONTAINER or PROCESS vertices or runtime edges.

**Find (lines 542–547):**

```latex
The graph contains IMAGE, LAYER, PACKAGE, FILE,
CONTAINER, and PROCESS vertices, connected through
CONTAINS, INTRODUCES, DEPENDS\_ON, OWNS, INSTANCE\_OF,
RUNS, EXECUTES, and LOADS relationships.
Artifact relationships derive from verified evidence;
runtime relationships are added from observed events.
```

**Replace with:**

```latex
The graph contains IMAGE, LAYER, PACKAGE, and FILE vertices,
connected through CONTAINS, INTRODUCES, DECLARES, OWNS, and
per-image DEPENDS\_ON relationships derived from verified evidence;
runtime context stays in each alert.
```

## Step 21 · lines 500–505 · Eq. (33) and the sentence after it (M5)

The prototype labels constraints with three origins.

**Find (line 505):**

```latex
artifact references, while inferred expectations do not
```

**Replace with:**

```latex
artifact references, while inferred and operator-configured
expectations do not
```

**Find (line 500):**

```latex
\mathsf{INFERRED}, & x\text{ is supplementary}.
```

**Replace with:**

```latex
\mathsf{INFERRED}, & x\text{ is inferred},\\
\mathsf{CONFIGURED}, & x\text{ is operator-supplied}.
```

## Step 22 · lines 489–493 · Phase 3, Step 3, egress (M4, R2-2b (reviewer))

No evidence format states destinations; the reviewer asked whether InferEgress is a model (their line 493).

**Find (lines 489–493):**

```latex
where $\mathcal{N}_I^{decl}$ contains authenticated
destination declarations expressed through protocol,
address, and port. Inferred expectations supplement
undeclared properties without overriding explicit
authenticated restrictions.
```

**Replace with:**

```latex
where $\mathcal{N}_I^{decl}$ would contain authenticated
destination declarations expressed through protocol,
address, and port. Inferred expectations supplement
undeclared properties without overriding explicit
authenticated restrictions.
Neither our SBOM nor our provenance states destinations, so in our
prototype $\mathcal{N}_I^{decl}=\emptyset$, and InferEgress is not a
trained model but an operator-supplied allow list of address ranges
(the private and loopback ranges in our evaluation), checked against
every TCP connection attempt; its detections carry the origin
$\mathsf{CONFIGURED}$, and UDP traffic is not checked.
```

## Step 23 · line 473 · Phase 3, Step 3, after the capability equations (M6, R2-2a (reviewer))

No declared capabilities and no pod-level cap in the prototype; the reviewer asked what LightGBM was trained on (their line 455). Placed after Eq. (30) so the capability equations stay together.

**Insert after line 473**, which ends `permitted by the effective Kubernetes security context.`. Paste on a new line:

```latex
In our prototype, $\mathcal{C}_I^{decl}=\emptyset$ and
$\mathcal{C}_I^{K8s}$ is not applied, so
$\mathcal{C}_I=\widehat{\mathcal{C}}_I^{inf}$, all $\mathsf{INFERRED}$.

The model was trained on 22 images (21 popular public images, such
as nginx, PostgreSQL, and Redis, and our demo application), each run
twice for 120~s while Tetragon recorded the capabilities used (seven
distinct, 1.36 per image), with 46 features from the image
configuration, packages, closure, and deployment context plus package
indicators. Only the four capabilities used by at least three images
were learned. In 5-fold cross-validation by image, repeated three
times ($\theta_C=0.5$), it reached a micro-$F_1$ of $0.52\pm0.09$, a
macro-$F_1$ of $0.28\pm0.05$, and a subset accuracy of $0.42\pm0.02$,
below the 0.50 of predicting no capability: a feasibility result, on
which no result in our evaluation depends.
```

## Step 24 · line 365 · Phase 2, end of Step 4 (M2)

The prototype verifies and flags; it does not block pods.

**Insert after line 365**, which ends `envelope compilation and subsequent trust re-evaluation.`. Paste on a new line:

```latex
Our prototype verifies each container's image when the container
starts and reports a failure as a binding alert on each of its
events; it does not block admission.
```

## Step 25 · lines 298–311 · Optional: Phase 2, Step 2, Eq. (9) (saves space)

Eq. (9) repeats Eq. (4) with a prime; saying so in words saves seven lines.

**Find (lines 298–311):**

```latex
Using the canonical encoding established in Phase~1, the AEM
reconstructs
\begin{equation}
\begin{aligned}
h'_I=\mathsf{H}\big(
&d_I\parallel\mathsf{H}(M_I)
\parallel\mathsf{H}(C_I)\\
&\parallel\mathsf{H}(B_I)
\parallel\mathsf{H}(P_I)
\big).
\end{aligned}
\end{equation}
The AEM obtains $pk_{\mathrm{SP}}$ from authenticated signer
information and evaluates
```

**Replace with:**

```latex
Using the canonical encoding of Phase~1, the AEM recomputes
$h'_I$ over the retrieved evidence as in
Eq.~\eqref{eq:bundle-commitment}, obtains $pk_{\mathrm{SP}}$ from
authenticated signer information, and evaluates
```

## Step 26 · lines 284–293 · Optional: Phase 2, Step 1, Eqs. (7) and (8) (saves space)

Both fit in the sentence.

**Find (lines 284–293):**

```latex
Given image reference $r_I$, the AEM resolves
\begin{equation}
d_I \leftarrow \mathsf{Resolve}(r_I)
\end{equation}
and retrieves from the SCR
\begin{equation}
\mathcal{A}_I=(\mathcal{B}_I,h_I,\sigma_I,\tau_I),
\quad
\mathcal{B}_I=(d_I,M_I,C_I,B_I,P_I).
\end{equation}
```

**Replace with:**

```latex
Given image reference $r_I$, the AEM resolves
$d_I\leftarrow\mathsf{Resolve}(r_I)$ and retrieves
$\mathcal{A}_I$ (Eq.~\eqref{eq:authenticated-artifact}) from the SCR.
```

## Step 27 · line 274 · Phase 1, end of Step 3 (S1)

The prototype signs no single bundle commitment; say how it realises h_I.

**Insert after line 274**, which ends `verification in Phase~2.`. Paste on a new line:

```latex
Our prototype realizes this record with Cosign: it signs
$d_I$, the digest of $M_I$, which names $C_I$ and every layer, and
attests $B_I$ and $P_I$ with subject $d_I$, so $v_{\mathrm{com}}$
reduces to checking those subjects.
```

## Step 28 · line 199 · Adversary and Trust Assumptions (R2-1 (reviewer))

What PROVBIND cannot catch by design.

**Insert after line 199**, which ends `deviations nor available trust-state changes are outside scope.`. Paste on a new line:

```latex
\noindent\textbf{What PROVBIND cannot detect by design.}
The envelope trusts whatever the admitted artifact declares, so
malicious code in a signed, declared package is detected only when it
acts outside the envelope: undeclared execution or loading, writes to
declared files, unexpected capabilities, or egress beyond the policy.
A payload that only reads data and sends it to an allowed destination
is missed at run time, until an advisory names its package and the TR
withdraws trust.
```

## Step 29 · line 185 · Optional: the RIV's second and third sentences (saves space)

Shorter, same content.

**Find (line 185):**

```latex
The activity in the envelope may be additionally checked for suspicious behavior. In case any suspicious behavior is encountered, it gets processed and attributed, indicating violations in terms of dependencies, packages, and layers of images.
```

**Replace with:**

```latex
Envelope-conforming activity is additionally screened for anomalies, and detections are attributed to packages, dependencies, and image layers.
```

## Step 30 · lines 173–188 · System model, components 2, 3, 6 and 7 (P3)

Garbled wording; the RIV checks three origins.

**Find (line 188):**

```latex
The TR checks the status and the running images regularly and independently of what has happened at runtime.
```

**Replace with:**

```latex
The TR re-evaluates the signing key, builder, and component advisories of every running image periodically and independently of its runtime behavior.
```

**Find (line 185):**

```latex
The RIV compares runtime events against both regulated and inferred data constraints, keeping the original source of the events intact.
```

**Replace with:**

```latex
The RIV compares runtime events against authenticated, inferred, and operator-configured constraints, retaining each constraint's evidentiary origin.
```

**Find (line 176):**

```latex
The AEM assesses if images are signed with regard to their SBOM results. The AEM forms together all the pieces of evidence in order to create the envelope.
```

**Replace with:**

```latex
The AEM verifies the image signature, the SBOM and provenance attestations, their transparency-log entries, and the signer's current trust, and compiles the verified evidence into the envelope.
```

**Find (line 173):**

```latex
The SCR reflects the registry of images and the transparency ledger that serves to provide the artefacts as verified and authenticated, as well as to assure compliance with the conditions of its use.
```

**Replace with:**

```latex
The SCR comprises the image registry and the transparency ledger, which provide the artifacts and their authenticated evidence for independent verification.
```

## Step 31 · line 160 · Optional: the opening of the System Model (saves space)

Shorter, same content.

**Find (line 160):**

```latex
The technique used by PROVBIND, which refers to provenance-bound integrity verification, takes place in the context of Kubernetes workloads and involves the use of authenticated supply-chain information. Fig.~\ref{fig:system-model} illustrates the seven important components of PROVBIND, which are outlined below.
```

**Replace with:**

```latex
PROVBIND applies provenance-bound integrity verification to Kubernetes workloads using authenticated supply-chain evidence. Fig.~\ref{fig:system-model} shows its seven components.
```

## Step 32 · line 153 · Optional: the closing paragraph of Related Work (saves space)

It repeats the introduction; one sentence keeps the contrast.

**Find (line 153):**

```latex
PROVBIND solves this problem by merging proof of authentication of the image, provenance, and SBOM data into a runtime format that is indexed. The distinction between the constraints based on declarations and those based on the expectations from deductions is made, thus allowing for consistency checks in a deterministic manner and to connect the contradictions found to certain packages, dependencies, and layers of images. The trust loop can also be used to reveal trust changes after admission without correlating it with runtime events.
```

**Replace with:**

```latex
Unlike these systems, PROVBIND checks runtime events against authenticated build-time evidence, keeps declared and inferred constraints apart, and attributes contradictions to packages, dependencies, and image layers; its trust loop also reveals post-admission trust changes.
```

## Step 33 · line 149 · Related work, runtime defenses (S11)

Ryu et al. and DeSFAM detect; SST-LOF reads resource usage.

**Find (line 149):**

```latex
malware containment with eBPF~\cite{b17,b24}, and detection of behavior anomalies~\cite{b25}
```

**Replace with:**

```latex
eBPF-based malicious-container detection~\cite{b17,b24}, and resource-usage anomaly detection~\cite{b25}
```

## Step 34 · lines 77–78 · Introduction, runtime defenses (S11)

[16] (b16) is a survey and [25] (b25) reads cgroup counters, not eBPF events.

**Find (lines 77–78):**

```latex
eBPF-based behavioral
monitoring~\cite{b16,b17,b24,b25}
```

**Replace with:**

```latex
container runtime monitoring and
anomaly detection~\cite{b16,b17,b24,b25}
```

## Step 35 · line 74 · Introduction, third paragraph (P4, P1)

Grammar; the class is loading code, not uploading it.

**Find (line 74):**

```latex
\emph{temporal and semantic discrepancy} persisted:
```

**Replace with:**

```latex
a \emph{temporal and semantic gap} persists:
```

**Find (line 74):**

```latex
changing files, uploading code,
```

**Replace with:**

```latex
changing files, loading code,
```

## Step 36 · line 56 · The abstract (M4, M7, S5, P2)

The envelope has no egress set; the trust loop's results cover keys and advisories only; benign runs raised no alert above Low; clearer opening.

**Find (line 56):**

```latex
This document describes \textbf{PROVBIND}, which is a provenance-dependent runtime integrity system that provides proof of the supply chain after admission.
```

**Replace with:**

```latex
This paper presents \textbf{PROVBIND}, a provenance-bound runtime integrity verification system that extends authenticated supply-chain evidence beyond admission.
```

**Find (line 56):**

```latex
statically resolvable targets, the expected capabilities, and outbound network transfers. Rules from authenticated evidence are kept separate from inferred ones. A separate trust loop independently recognizes any modifications in signing key, builder, or component trust after admission, without any runtime deviation.
```

**Replace with:**

```latex
statically resolvable execution targets, and the expected capabilities; outbound connections are checked against an operator egress policy. Rules derived from authenticated evidence are kept separate from inferred and operator-configured ones. A separate trust loop independently detects post-admission changes in signing-key and component trust, such as a revoked key or a new malicious-package advisory, without any runtime deviation.
```

**Find (line 56):**

```latex
and gives no alerts for 30 benign runs
```

**Replace with:**

```latex
and raises no false alarm in 30 benign runs
```

## Step 37 · line 56 · Optional: the abstract's last sentence (saves space)

It restates the results.

**Find (line 56):**

```latex
 This shows that the authenticated supply-chain evidence can serve as a practical runtime reference while preserving evidence-aware attribution and continuous trust re-evaluation.
```

**Replace with:**

```latex

```
