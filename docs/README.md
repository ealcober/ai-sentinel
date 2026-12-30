# Documentation index

Every document in this directory, in the order it was written. The number is fixed at creation and
never changes, so a citation stays valid for the life of the project.

**Where to start:** [`01_phase5_implementation_plan.md`](01_phase5_implementation_plan.md) is the
plan and the definitive reference. [`ai/STATE.md`](ai/STATE.md) is the live position — what is done,
what is next, what is blocked. [`CHANGELOG.md`](CHANGELOG.md) is every change with its commit.

## The plan, and the three reviews that sealed it

| | |
|---|---|
| [01_phase5_implementation_plan.md](01_phase5_implementation_plan.md) | **The plan.** Parts 0–VIII and Annexes A–I: the task tables, the 19 `H-xx` findings, the budgets, the protocol, the policy grammar |
| [02_challenge_ampliacion_sistema.md](02_challenge_ampliacion_sistema.md) | Correctness review — 209 findings with their patches, all applied, and the owner's ten decisions |
| [03_challenge_accionabilidad.md](03_challenge_accionabilidad.md) | Executability review — 35 findings: can a stranger execute this plan without asking anybody? |
| [04_final_coherence_seal.md](04_final_coherence_seal.md) | The seal — 134 findings, the host probe, and the register of claims that could not be verified |

## Phase amplifications

Each takes a skeleton of points to Challenge, Verification, Implementation, Tests and Documentation
**before** any code is written, so that implementing it requires no further decision.

| | |
|---|---|
| [05_challenge_ampliacion_f2.md](05_challenge_ampliacion_f2.md) | Phase F2, the walking skeleton — thirteen points |
| [06_challenge_ampliacion_policy_object.md](06_challenge_ampliacion_policy_object.md) | The policy object: why the double buffer cannot use BTF maps at the pinned toolchain, measured |
| [07_challenge_coherencia_estado_y_host.md](07_challenge_coherencia_estado_y_host.md) | Coherence between the recorded state and the host it was measured on |
| [08_challenge_artefactos_trackeados.md](08_challenge_artefactos_trackeados.md) | 890 build artefacts in the index, and the one-line rule that replaced naming them |
| [09_challenge_ampliacion_f2_enforcement.md](09_challenge_ampliacion_f2_enforcement.md) | F2's enforcement half: seccomp, Landlock, and what each can and cannot decide |
| [10_challenge_cierre_f2.md](10_challenge_cierre_f2.md) | The first F2 closing plan |
| [11_challenge_ampliacion_recomendaciones.md](11_challenge_ampliacion_recomendaciones.md) | Two recommendations amplified, one of which fell under its own measurement |

## Measurements, closing plans, and this release

| | |
|---|---|
| [12_investigacion_guardarrailes_sesiones_ia.md](12_investigacion_guardarrailes_sesiones_ia.md) | Eleven host measurements, `M1`–`M11`: tool composition, syscall density, seccomp perturbation, Yama's grant model, and the two bypasses they found |
| [14_plan_de_cierre_f2_y_campo.md](14_plan_de_cierre_f2_y_campo.md) | What F2 owes, and what the field record adds to it |
| [15_decisiones_abiertas_y_cierre_de_f2.md](15_decisiones_abiertas_y_cierre_de_f2.md) | The open decisions, separated into what blocks the phase and what does not |
| [16_atribucion_y_carga_del_sensor.md](16_atribucion_y_carga_del_sensor.md) | The attribution rule and the sensor load, verified against kernel source |
| [17_plan_de_cierre_de_f2.md](17_plan_de_cierre_de_f2.md) | **The live closing plan.** Seven items, each amplified and each with its owner |
| [18_preparacion_para_publicacion.md](18_preparacion_para_publicacion.md) | Preparing this repository for public release |
| [19_challenge_ampliacion_sensor_de_sesion.md](19_challenge_ampliacion_sensor_de_sesion.md) | The session sensor end to end: what `F2.WS.11` half B stands on, and the four premises of `docs/17` point 5 that the source refuted |
| [20_plan_traza_de_referencia.md](20_plan_traza_de_referencia.md) | The reference-trace recording (`F0.ASSET.02`) from the day's tree: thirteen points, from the owner's decisions to what the public trace carries. Audited |
| [21_challenge_ampliacion_scopes_de_la_grabacion.md](21_challenge_ampliacion_scopes_de_la_grabacion.md) | The write scopes of the reference recording, amplified from its first attempt's 145 inferred denials: which set the fixture needs, which a user needs, and why they differ |
| [22_plan_atribucion_de_eventos_del_sensor.md](22_plan_atribucion_de_eventos_del_sensor.md) | Attributing sensor events: the clock and parent-process defects a full recording exposed, the guest proof that must precede the last host recording, and the public-repository secret review |
| [23_plan_lecciones_de_sensores_de_referencia.md](23_plan_lecciones_de_sensores_de_referencia.md) | What fourteen open projects (sensors, scanners, agent sandboxes, eBPF tooling, a rule corpus) teach AISME, read to the line, part one: the sources and their licences, the study's question reformulated as five measurable ones (blind spots, identity, loss, trust, honest coverage), and points 1–22 |
| [24_plan_lecciones_de_sensores_de_referencia_ii.md](24_plan_lecciones_de_sensores_de_referencia_ii.md) | The same study, part two: points 23–54 (surfaces and GUI, attribution after the fixture, the holes measured in today's escalate trap and their README, the agent-configuration class, kernel integrity), the measurement batch with its scripts, the fallen claims and the register |
| [25_plan_siguientes_pasos.md](25_plan_siguientes_pasos.md) | The order of work across the open plans after the reference trace and the open-sensor study: its steps, each with the plan that holds its reasoning, its command or skill, and who runs it. Its open steps continue in `29` |
| [26_plan_nombres_de_un_fichero.md](26_plan_nombres_de_un_fichero.md) | A trap-mode rule names a path and a file can have several: renames and hard links made by the session, rules the operator wrote through a symbolic link, and protected files that are links. Five points, audited |
| [27_plan_quien_habla_por_una_sesion.md](27_plan_quien_habla_por_una_sesion.md) | A supervised program shares its supervisor's user: a session id registers once, only the registering connection asks, the policy generation comes from outside, requests are bounded, and a file name cannot write on the prompt or in the log viewer. Six points, audited |
| [28_plan_quien_contesta_la_pregunta.md](28_plan_quien_contesta_la_pregunta.md) | What counts as the answer to a permission prompt: one key, alone, after a silence with the question on the screen. Three points, audited |
| [29_plan_pendientes_y_siguientes_pasos.md](29_plan_pendientes_y_siguientes_pasos.md) | **The order of work today**, from 2026-12-30: six steps, the decisions that wait for the owner with a recommendation each, and what is owed later |

There is no `13`. It was a stub superseded before it was ever committed, and the gap is the honest
record of a file that never existed here.

## Field research

Dated, sourced, with a register of what could not be verified. These are the documents the roadmap
decisions cite.

| | |
|---|---|
| [research/01_incidentes_y_defensas_de_agentes_ia.md](research/01_incidentes_y_defensas_de_agentes_ia.md) | 32 dated incidents and the defensive state of the art, with ten decisions and their evidence |
| [research/02_hooks_de_agentes_como_fuente_de_intencion.md](research/02_hooks_de_agentes_como_fuente_de_intencion.md) | Agent hooks as a source of intent: eleven vendors compared, and how far a hook can be trusted |
| [research/03_atribucion_de_procedencia_y_tracepoints.md](research/03_atribucion_de_procedencia_y_tracepoints.md) | Attributing kernel events to activities, verified against kernel source |

## Design, decisions and security

| | |
|---|---|
| [design/01_permission-model.md](design/01_permission-model.md) | The permission and suppression model, and the four answers a prompt offers |
| [design/02_aisme-run.md](design/02_aisme-run.md) | The session launcher, step by step |
| [adr/](adr/) | Architecture decision records, `00`–`11`. Each states its context, its decision, and what it costs |
| [security/01_threat-model.md](security/01_threat-model.md) | Assets, ranked adversaries, trust boundaries, and the collected non-goals |

## Working documents for development LLMs

| | |
|---|---|
| [ai/AGENTS.md](ai/AGENTS.md) | The session protocol and the definition of done |
| [ai/STATE.md](ai/STATE.md) | **The live state.** Done, next, blocked, and the decisions taken |
| [ai/invariants.md](ai/invariants.md) | The constraints that may not be broken, `I-01`–`I-28` |
| [ai/memory/](ai/memory/) | Durable facts that were expensive to discover, one per file |
| [ai/handoff/](ai/handoff/) | Notes left mid-flight, so the next session does not start from zero |
