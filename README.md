# threat-hunter

Automated threat hunting on Windows Sysmon logs with a **knowledge graph** (Neo4j) and an **AI agent** (Google Gemini) that traces malware activity and generates **Sigma detection rules**, both single-event rules and correlation (multi-event) rules.

> Graduation project: *Building an automated threat hunting system: applying a Knowledge Graph and an AI Agent to tracing and detection-rule generation.*

## How it works

```mermaid
flowchart LR
    A[Sysmon log<br/>.evtx / .jsonl] --> B[Parser<br/>normalised events]
    B --> C[(Neo4j<br/>knowledge graph)]
    C --> D[Seed providers<br/>suspicious processes]
    D --> E[Trace<br/>ancestors, descendants,<br/>actions, FACTS]
    E --> F[AI agent<br/>assessment: verdict,<br/>ATT&CK, IoCs]
    F --> G[Rule generation<br/>single-event + correlation]
    G --> H[Validation<br/>lint + pySigma]
    H --> I[Backtest<br/>TP / FP on labelled logs]
    I --> J[Report]
```

1. **Ingest** – Sysmon events (IDs 1, 3, 11, 12/13/14, 22) are normalised and loaded into a property graph: `Process`, `File`, `RegistryKey`, `IP`, `Domain` nodes linked by `SPAWNS`, `CONNECTS_TO`, `CREATES_FILE`, `MODIFIES_REGISTRY`, `QUERIES_DNS`. Process identity is `host|ProcessGuid`.
2. **Seed** – rule-based providers score every process (renamed system binary, system name in the wrong folder, persistence written by a LOLBin, execution from Temp/Downloads...). Processes reaching the threshold (default 4) become seeds; seeds of one parent–child chain are merged.
3. **Trace** – for each seed the graph returns its ancestors, descendants and their actions in a time window, plus deterministic **FACTS** computed by code (e.g. "same sha256 as powershell.exe but a different name").
4. **Assess** – the AI agent receives the trace as untrusted data and returns a structured verdict (`malicious` / `suspicious` / `benign` / `insufficient_data`), MITRE ATT&CK techniques with evidence, and IoCs. Every IoC is checked against the trace (grounding) and flagged when it is not specific.
5. **Generate rules** – the agent returns a structured *detection spec*; code builds the Sigma YAML, lints it and validates it with pySigma. Rejected rules are sent back to the agent once for correction.
   - **Single-event rules** – one Sysmon event.
   - **Correlation rules** – 2–4 ordered events of one anchor process (or its child processes) within a time window, expressed as Sigma `temporal_ordered` correlations.
6. **Evaluate** – rules are backtested on labelled scenario logs and on a held-out benign log; an optional flat-log baseline measures what the graph context adds.

## Requirements

- Windows 10/11 (or Linux/macOS) with **Python 3.10+**
- **Docker Desktop** (for Neo4j)
- A **Google Gemini API key** ([Google AI Studio](https://aistudio.google.com/apikey))
- To collect your own logs: a Windows VM with **Sysmon** (the project used the SwiftOnSecurity configuration). Run attack simulations only inside an isolated lab VM.

## Installation

```powershell
git clone https://github.com/KaKundam/threat-hunter.git
cd threat-hunter
python -m venv .venv
.venv\Scripts\activate            # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt

copy .env.example .env            # Linux/macOS: cp .env.example .env
# edit .env: NEO4J_PASSWORD, GEMINI_API_KEY, GEMINI_MODEL

docker compose up -d              # starts Neo4j on bolt://localhost:7687 (browser: http://localhost:7474)
python -m src.doctor              # checks Python, packages, .env and the Neo4j connection
python -m src.doctor --gemini     # also sends one tiny request to Gemini
```

If Gemini returns 503/504 for your model, list the models that answer with your key:

```powershell
python -m src.agent.probe_models
```

## Quick start (one command)

```powershell
python -m src.hunt.auto --log data\raw\sample.evtx --wipe --dry-run   # load + list seeds, no AI calls
python -m src.hunt.auto --log data\raw\sample.evtx --wipe             # full hunt
```

Output: `data/runs/<timestamp>/report.md` (human-readable report), `run.json`, and per seed `sNN_<name>.trace.txt`, `.assessment.json`, `.sigma.yml`, `.chain.yml`.

Useful options: `--no-chains`, `--no-sigma`, `--min-score N`, `--max-seeds N`, `--model NAME`, `--timeout SECONDS`, `--lang English`, `--skip-ingest`.

## Step-by-step commands

| Step | Command |
|---|---|
| Convert EVTX to JSONL | `python -m src.ingest.evtx_to_jsonl data\raw\x.evtx data\raw\x.jsonl` |
| Load into Neo4j | `python -m src.graph.load_jsonl data\raw\x.jsonl --drop-noise --wipe` |
| Find seeds | `python -m src.hunt.seeds` (`--min-score 1` shows weak indicators) |
| Trace one process | `python -m src.hunt.trace --name updater.exe` |
| Assess (+ rules) | `python -m src.agent.assess --name updater.exe --out data\out --sigma` |
| Single-event rules from saved files | `python -m src.agent.sigma_gen --trace-file X.trace.txt --assessment X.assessment.json --out data\out` |
| Correlation rules from saved files | `python -m src.agent.chain_gen --trace-file X.trace.txt --assessment X.assessment.json --out data\out` |
| Backtest single-event rules | `python -m src.eval.backtest --log data\raw\x.jsonl --rules "data\runs\*\*.sigma.yml"` |
| Backtest correlation rules | `python -m src.eval.chain_backtest --log data\raw\x.jsonl --rules "data\runs\*\*.chain.yml"` |
| Refine rules with backtest feedback | `python -m src.eval.refine --log x.jsonl --labels scenarios\labels.yaml --eval-log benign.jsonl` |
| Log volume statistics | `python -m src.eval.logstats --log data\raw\x.jsonl` |

## Evaluation

Scenarios and ground truth live in `scenarios/evaluation.yaml`: one log per scenario, the expected ATT&CK technique, and the `ProcessGuid`s of the attack processes. Labels are used **only** for scoring; the hunting pipeline never reads them. Find GUIDs with:

```powershell
python -m src.eval.label --log data\raw\s6.jsonl --contains svchelper
```

Run (each command **deletes the current Neo4j graph** before every scenario):

```powershell
python -m src.eval.evaluate --seeds-only --yes-wipe                 # seeding only, free
python -m src.eval.evaluate --yes-wipe                              # full run
python -m src.eval.evaluate --yes-wipe --flat                       # full run + flat-log baseline
```

Metrics reported in `data/eval/<timestamp>/evaluation_report.md`:

- **Seed recall** – does a seed's trace contain the attack process?
- **Verdict accuracy** and **ATT&CK match** (exact / parent technique) for the attack seed.
- **False alarms** – non-attack seeds judged malicious/suspicious.
- **Rule quality** – TP on the scenario log, false matches on the scenario log and on the held-out benign log; single-event vs correlation rules.
- **Graph vs flat log** (`--flat`) – same seeds, model and prompts, but the AI only sees the seed's own events.

Rules of the method: freeze the scenario list before running; never tune on the measured scenarios (improvements are evaluated on new scenarios); repeat runs because LLM verdicts are stochastic.

### Results (7 scenarios, 3 runs, `gemini-3.1-flash-lite`)

| Metric | Value |
|---|---|
| Seed recall | 4/7 (S3 `schtasks`, S4 `sc create`, S5 `certutil` have no matching seed provider) |
| Correct verdict on attack seeds | 12/12 |
| ATT&CK exact match – graph vs flat log | 8/12 vs 4/12 |
| Single-event rules with false matches on the benign log | 11/33 |
| Correlation rules with false matches (scenario + benign logs) | 0/15 |

These runs used `--lang Vietnamese` (the default at that time); add `--lang Vietnamese` to reproduce them exactly.

## Project layout

```
src/
  ingest/   schema.py, parser.py, evtx_to_jsonl.py      Sysmon events -> normalised models
  graph/    loader.py, ingest.py, load_jsonl.py         models -> Neo4j
  hunt/     knowledge.py, seeds.py, trace.py,           seeding, tracing,
            pipeline.py, auto.py, report.py             orchestration, Markdown report
  agent/    llm.py, assess.py, sigma_gen.py,            Gemini client, assessment,
            chain_gen.py, probe_models.py               single-event and correlation rules
  eval/     backtest.py, chain_backtest.py, refine.py,  backtesting, refinement,
            evaluate.py, flat_baseline.py, label.py,    evaluation, baseline, labelling,
            logstats.py                                 log statistics
  doctor.py                                             environment check
scenarios/  evaluation.yaml, labels.yaml                ground truth
tests/      offline unit tests (no Neo4j, no Gemini)
data/       raw/ (git-ignored), runs/, eval/, out/
```

## Tests

```powershell
python -m pytest -q
```

All tests run offline with fake LLM and fake graph objects.

## Security notes

- Log content is attacker-controlled: it is sanitised and wrapped as untrusted data before reaching the model (prompt-injection defence), and every IoC is checked against the data.
- Keep `.env` out of version control (`.gitignore` covers it). `data/raw/` is ignored because raw logs contain host and user information.
- Run attack simulations only in an isolated VM.

## Limitations

- Seeds come only from the programmed indicators; techniques that use legitimate tools in an ordinary way (e.g. `schtasks /create`) are missed by the current providers.
- Verdicts come from a language model and vary between runs and models.
- Single-event rules are only syntax-checked when generated; backtest them on benign logs before deployment.
- Correlation rules need a backend that supports Sigma correlations; the chain model covers one anchor process and its direct children.
- Evaluation uses few lab scenarios and one benign log; the numbers are indicative.
