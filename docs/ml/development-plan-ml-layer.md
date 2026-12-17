# Development plan: the ML layer (Lorica's v6 model in the IDS)

Written: 17 December 2026, when the user asked for it ("change the out of date informations in the repo about ml at context.md and after lets plan for the ml layer"). The same day the user had pointed out that the ML model was finished in the Lorica project but not in the IDS ("We have a machine learning algorithm that we didnt' implement"). It is step 4 of the order the user set on 12 October 2026: the transfer of the ML model and the decision mechanism (main plan A05, A06, A07, A10).

Status: written 17 December 2026. ML1 decided by the user the same day: A, reworded after the user's point that the model will change in the future, so the ML layer should be a module ("in future the ml model can be changed because of that ml layer should be more like module i think"; then "yes"). ML2 to ML12 decided the same day, all A as recommended; the choices of how come with them (section 5). Built the same day, stages 2 to 12, following [build-plan-ml-layer.md](build-plan-ml-layer.md) (main plan section 11.56); progress: section 18.

## 1. What there is today

### 1.1. In the IDS

1. No ML layer. An alert is CRS's request score at its threshold, the response score at its own, or a profile finding of an application in `alert` mode (`alert_by`: `rules`, `response rules`, `profile`).
2. One analysis for every input: `internal/analysis.Run` (rules, then the profile) serves `ids-offline`, `ids-live`, the Test tab, the Sandbox and Analyse files. A layer added there reaches all of them.
3. The received request is kept as it came (`httpmodel.Received`): the target still percent-encoded, the headers in order, the body bytes. A splitter of our own can read it the way Lorica's does.
4. Records are written for a request with a finding or an incomplete analysis (R1, `record.Wanted`); the rest are only counted in `counts` records.
5. The release builds every program with `CGO_ENABLED=0` (`tools/release.sh`), so the programs are static and need no shared library.
6. The main plan's decisions on ML were written for the Random Forest pilot: M12 (Go for the live core, Python for training), M13 (the feature extractor in Go, used for training too), M14 (ONNX Runtime from Go through `onnxruntime_go`, which needs cgo).

### 1.2. In Lorica

The model and its results are summarised in `context.md` section 2.6. What the move depends on:

1. The main system is `baseline-v6` OR the sensitive-path rule OR the deserialization rule.
2. `baseline-v6` scores each field of a request apart: a logistic regression on hashed character 1–5-grams plus 15 columns. The request's score is its highest field score; an alarm is a score above 1.2164.
3. The code a port must follow, in `../ids-model/scripts/`:

   | File | Lines | What |
   | --- | --- | --- |
   | `split_fields.py` | 250 | A request into fields: path, query pairs, form pairs, JSON leaves, a raw body, cookie pairs, headers, the Referer's parts |
   | `common_format.py` | 472 | The decoding of text (UTF-8, else Latin-1), percent and form decoding, which body is form, JSON or raw |
   | `model_features.py` | 286 | Normalisation version 3, the base64 text, the features |
   | `train_model.py` | 555 | The request score: distinct (location, value) pairs, values under 3 characters skipped, the highest score |
   | `path_rules.py` | 80 | 23 patterns of files that scanners ask for |
   | `deser_rules.py` | 419 | Serialized objects by their structure: Python pickle, Java, PHP, .NET, node-serialize |

4. The model file `data/processed/model/baseline-v6/model.joblib` is a pickle of a dictionary: the `SGDClassifier`, the thresholds of the header options A, B and C, `threshold_method` `distinct`, `min_chars` 3, `norm_version` 3, `feature_version` 2, `decode_base64` true, and the feature settings (2^20 hash columns, n-grams 1–5, 2,048 characters, the 11 locations in order).
5. Left out of the main system, and out of this plan: the byte CNN, the site profile, the joint model with hand-made features, the network-flow models (`context.md` section 2.6, item 5).

## 2. What follows

1. Every request of every input gets an ML result: the model's score and its field, and the two rules' hits.
2. The result joins the records, the alerts, the dashboard, `ids-alerts` and `ids-mcp`.
3. A first decision mechanism (A06): how the rule layer, the profile and the ML layer make one alert.
4. Not in this plan: training in the IDS, learning from the site's traffic, ML on responses, blocking (section 17).

## 3. Measurements

Measured on 17 December 2026 on this machine (Intel i5-9400F, 4 cores given to WSL, 9 GB of memory), with Lorica's own files and data. The scripts are in the session's scratch folder, not in the repository.

### 3.1. Go gives the same scores as Python

A prototype in Go (about 200 lines) read the weights exported from `model.joblib`, hashed the n-grams with MurmurHash3 as scikit-learn does, and scored 20,000 distinct validation fields whose normalisation is only lower case (printable ASCII, single spaces, no `%`, `&` or `+`, at most 2,048 characters).

| Check | Result |
| --- | --- |
| Largest difference from Python's `decision_function` | 0 |
| Fields on the other side of the threshold | 0 of 20,000 |

The scores are equal to the last bit because the prototype adds the float32 products in column order, as scipy does. The text steps that these fields did not need (decoding, Unicode) are section 3.4.

### 3.2. Speed

| What | Time |
| --- | --- |
| Python, Lorica's code, batched, one process | 202 µs per field (20,000 fields in 4.04 s) |
| Go prototype, 2,503 validation requests, one core: mean | 0.31 ms per request |
| Median | 0.18 ms |
| 95th percentile | 0.94 ms |
| 99th percentile | 1.23 ms |
| Slowest of the 2,503 | 2.6 ms |
| The largest validation request (17,750 fields, 4,822 distinct values scored, 121,024 characters) | 18.1 ms |
| For comparison: CRS on an ordinary GET at level 1 (`context.md` 2.3) | 0.48 ms |

1. A request has 2,198 scored characters on average; the cost is about 0.14 µs per character, so it grows with the characters, not the fields.
2. With a general sort the median was 0.31 ms, and a CPU profile showed 56 % of the time in sorting the n-gram columns, which keeps Python's order of addition. A radix sort on the 20-bit column numbers brought it to the numbers above.
3. All 30,000 validation requests stay under 121,024 scored characters, the largest above.
4. The prototype skips the decoding steps and the two rules, so the real layer will be somewhat slower; stage 11 measures it in the lab.

### 3.3. How large requests are

The 30,000 validation requests (15,000 normal, 7,500 attack, 7,500 swap):

| Measure | Median | 95th percentile | 99th percentile | Largest |
| --- | --- | --- | --- | --- |
| Fields per request | 37 | 108 | 292 | 17,750 |
| Characters in a value | 13 | 164 | 594 | 652,946 |

2,113 values are longer than 2,048 characters; Lorica keeps their first 1,536 and last 512.

### 3.4. Where Go's standard library differs from Python

Each text step of the normalisation was run on the same inputs in Python 3.14 and Go 1.26:

| Step | Input | Python | Go's standard library |
| --- | --- | --- | --- |
| Lower case | `İSTANBUL` | `i̇stanbul` (an `i` and a combining dot) | `istanbul` |
| Lower case | `ΣΑΣ` | `σας` (a final sigma) | `σασ` |
| Percent-decoding | `%C3%28` (invalid UTF-8) | `�(` | the raw bytes `\xc3(` |
| Percent-decoding | `%u0130` | Lorica decodes `%u` itself, before `unquote` | an error in `url.PathUnescape` |
| White space (`\s`) | U+001C, U+0085, U+00A0, U+3000 | white space | not white space |
| HTML entities | 10 cases: `&amp`, `&ampx`, `&notit;`, `&#0;`, `&#x80;`, `&#150;`, `&#xD800;`, `&#1114112;`, `&lt&gt`, `&#39` | the same as Go | the same as Python |

How often these appear, in the 1,537,293 validation fields:

| Kind | Fields |
| --- | --- |
| Any non-ASCII character | 6,097 (0.40 %) |
| White space that only Unicode counts | 615 |
| `İ` or `Σ` | 8 |
| Percent escapes of bytes 0x80–0xFF | 1,102 |
| `%u` escapes | 502 |

So the port needs its own lower case (Python's full Unicode mapping), its own percent-decoding (invalid UTF-8 replaced as Python replaces it) and Python's white space set. Rare, but a Turkish site would meet the first one; the equality check of stage 5 covers all of them.

### 3.5. What CRS already finds of Lorica's two rules

40 requests, one for each kind of file the path rule looks for (35) and one for each format of the deserialization rule (5), through `ids-offline` with plain CRS (`configs/crs-first-engine.json`):

| Group | Lorica's rule | CRS level 1 alerts | CRS level 2 alerts |
| --- | --- | --- | --- |
| Sensitive paths | 35 of 35 | 26 of 35 | 26 of 35 |
| Serialized objects | 5 of 5 | 3 of 5 | 4 of 5 |

1. CRS misses at both levels: `/id_rsa`, `/backup.zip`, `/www.tar.gz`, `/server-status`, `/error_log`, `/actuator/env`, `/actuator/heapdump`, `/jolokia/`, `/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php`, and a Java object (base64, `rO0AB…`) in a cookie.
2. CRS finds the PHP object (933170), the .NET `$type` (942290), node-serialize (933180, 934100), and the Python pickle at level 2 only.
3. The .NET and node requests also got 920180 because the test requests had no `Content-Length`; without it, the .NET request still reaches the threshold with 942290 alone.

### 3.6. CRS and the model on the same requests

Lorica saved the model's score for every request of its test sets. The same requests of CSIC 2010 (97,065) and ModSec-WP (27,686) were run through plain CRS at level 1 (`configs/crs-first-engine.json`: no profile, no exception). "ML" here is the model or the path rule at 1.2164; the deserialization rule is not in these files.

| Set | Requests | CRS | ML | Either | Both |
| --- | --- | --- | --- | --- | --- |
| CSIC 2010, normal | 72,000 | 3,480 (4.83 %) | 22 (0.03 %) | 3,496 (4.86 %) | 6 (0.01 %) |
| CSIC 2010, attacks | 25,065 | 8,801 (35.11 %) | 7,190 (28.69 %) | 10,636 (42.43 %) | 5,355 (21.36 %) |
| ModSec-WP, normal | 9,125 | 1,361 (14.92 %) | 43 (0.47 %) | 1,381 (15.13 %) | 23 (0.25 %) |
| ModSec-WP, attacks | 18,561 | 17,640 (95.04 %) | 17,213 (92.74 %) | 17,814 (95.98 %) | 17,039 (91.80 %) |

| Set | Attacks only ML found | Normal requests only ML flagged | Attacks only CRS found | Normal requests only CRS flagged |
| --- | --- | --- | --- | --- |
| CSIC 2010 | 1,835 (7.32 %) | 16 | 3,446 | 3,474 |
| ModSec-WP | 174 (0.94 %) | 20 | 601 | 1,338 |

1. The ML numbers equal Lorica's own (`docs/final-results.md`: CSIC 28.7 % / 0.03 %, ModSec-WP 92.7 % / 0.47 %), so the pairing of the requests is right.
2. The model adds detections that CRS misses (7.3 points on CSIC) for few false alarms (16 more of 72,000).
3. Almost all false alarms are CRS's. CRS here is untuned: on the CSIC shop a profile cut them from 30 to 3 of 100 (`context.md` section 2).
4. Where both layers agree, false alarms fall to 0.01 % and 0.25 %, but detection falls too (CSIC 21.4 %). On ModSec-WP, 1,338 of the 1,939 alerts that only CRS gave are false (69 %).
5. Limits of the measurement: CSIC is from 2010 and synthetic; ModSec-WP is one WordPress site; neither is the user's site (A07).

### 3.7. The model file

| Fact | Value |
| --- | --- |
| Weights | 1,048,591 float32 numbers (4,194,364 bytes), all but one non-zero, from −14.42 to +16.28 |
| Bias | −3.2161 (float64) |
| Thresholds, method `distinct` | A and B 0.8151; C 1.2164 (used: option C scores every header) |
| Threshold, method `request` | 1.3582 |
| SHA-256 of `model.joblib` | `9656e95e3c69aa37fa58b094dfa74fb2f7e6b5b107837fa3db54b023006c5874`, the same on Lorica's branches `EFE` and `EFE+YİĞİT+TUNA` |

### 3.8. Found while measuring

1. scikit-learn's character analyser turns every run of two or more white-space characters into one space before it makes n-grams (`_white_spaces` in `sklearn/feature_extraction/text.py`, version 1.9.1). After Lorica's normalisation such a run is left only where the first 1,536 and the last 512 characters of a cut value meet. The port must do the same.
2. scikit-learn hashes the UTF-8 bytes of each n-gram with MurmurHash3 (x86, 32 bit, seed 0) and takes the absolute value modulo 2^20, with its own rule for −2^31 (`_hashing_fast.pyx`). The prototype follows it.
3. Lorica's training values include 19,623 SQL injection values from modsec-learn, which has no licence (Lorica's `docs/course-report.md`, table 3.1). Neither Lorica nor this repository has a LICENSE file, and both are public on GitHub; Lorica already publishes `model.joblib`.
4. Lorica's alarm counts a request with no scored field as score −10^9: such a request is never an ML alarm.

## 4. Decisions

### ML1. How the ML layer runs, and how its model can change later

Decided by the user on 17 December 2026: A.

The first wording offered a Go port of v6 alone (now D), ONNX Runtime and a Python service. The user answered that the model will change in the future, so the layer should be a module; the decision was reworded around that:

1. A: a module with a fixed contract (section 5.1). The IDS gives it a request and its application; it gives back a score, its threshold, the field the score came from, an explanation when it has one, the hits of its side rules, and whether it read everything. Records, alerts, the dashboard, exceptions, thresholds, `ids-alerts` and `ids-mcp` use only this contract. A model is a package, a folder with `model.json` and its files, chosen in the policy by name and version as the rule set is; `model.json` names the engine that runs it. Each package carries test vectors made in Python, and the IDS refuses a package whose vectors it can't reproduce. The engines are written in Go inside the IDS, and the programs stay static. The first engine is `ngram-logreg`, for v6's family, with its settings read from `model.json`.
2. B: A, plus a general ONNX engine now, so a new kind of model needs no IDS code. It needs the ONNX Runtime library through cgo on every machine, so the release would no longer be static; whether ONNX can hold Lorica's hashing and text steps was not checked.
3. C: A, plus an engine outside the IDS: a separate model program in any language, Python included, called over a Unix socket. A second program to run, and Python took 202 µs per field (section 3.2).
4. D: v6 written straight into the code. Quickest to build, but every model change is an IDS change.

Recommendation: A, with the contract written so that B or C can be added later as one more engine without changing records, the dashboard or alerts. The prototype gives Python's scores exactly (section 3.1) at a median of 0.18 ms per request (section 3.2).

What each future change costs with A:

| Change | Example | Cost in the IDS |
| --- | --- | --- |
| Retrained, same kind | v7 with new weights or threshold | A new package only |
| Same kind, other settings | Another n-gram range, hash size or set of locations | A new package only, as `ngram-logreg` reads them from `model.json` |
| New text steps | Normalisation version 4 | A small, versioned change to the engine |
| New kind of model | Lorica's CNN, gradient boosting | A new engine: in Go, or B or C when such a model comes |

What it changes in the main plan: M13 said the Go extractor would also make the training table, so Python would never compute features itself. With A, Python stays the reference that trains, and each package's test vectors hold Go to it. M14's ONNX Runtime becomes one possible later engine (B) instead of the way every model runs. The main plan records both (section 11.55, at stage 1).

### ML2. Which parts of Lorica's main system come in

Decided by the user on 17 December 2026: A ("aprooved").

1. A: all three: the model, the sensitive-path rule and the deserialization rule, each with its own result. The two rules belong to the v6 package (ML1): its `model.json` turns them on, and the path patterns are data in the package.
2. B: the model only; CRS already finds 26 of 35 path probes and 3 of 5 serialized objects (section 3.5).
3. C: A, plus the CNN or the site profile.

Recommendation: A. Lorica's numbers are those of the three together, the two rules find what CRS misses (section 3.5, item 1), and they are small next to the model. C: the CNN needs a GPU to train, fails Lorica's false-alarm check and has no linear explanation; the site profile is experimental and belongs to learned profiles (main plan, item 5 of the order).

### ML3. How the ML result joins the alert (the first decision mechanism, A06)

Decided by the user on 17 December 2026: A ("approved").

1. A: either layer makes an alert, and every record says which layers found something (`found_by`: rules, profile, ML). ML has a mode per application, like a profile (F6): `off`, `monitor` (recorded, never an alert) and `alert`. The default is `monitor`.
2. B: either layer makes an alert, with no modes: ML alerts from the start everywhere.
3. C: an alert needs both the rules and ML. Fewest false alarms, but CSIC detection falls from 42.4 % (either) to 21.4 % (section 3.6).
4. D: one combined score with weights for the rule score and the ML score. There is no data of the user's sites to set the weights (A07).

Recommendation: A. The model's false alarms were measured on other sites (1.65 % on 81 unseen ones, 0.39 % for the model alone); in `monitor` the owner sees how many requests of their own site it would flag before it alerts. `found_by` keeps C's view as a filter ("found by both") without losing what one layer alone finds: on ModSec-WP, 69 % of the alerts only CRS gave were false (section 3.6, item 4). D can follow once marks give labelled data.

### ML4. Which requests get a record, and what is kept of the others

Decided by the user on 17 December 2026: A ("aprooved").

1. A: a request also gets a record when ML found something (the model over its threshold, or a rule's hit). Every record carries the `ml` section, also below the threshold. The `counts` record gains a histogram of the ML scores of all requests, per application, so a threshold can be tried on all traffic (ML5).
2. B: A without the histogram: a threshold is tried only on recorded requests, which are the ones with a finding.
3. C: a record for every request.

Recommendation: A. The histogram is 42 numbers per application per minute (section 6.4); C would write every request of the site, against R1.

### ML5. The threshold

Decided by the user on 17 December 2026: A ("aprooved").

1. A: the model's threshold (1.2164) for every application, and a threshold of an application's own, changed through the change path. The preview counts, from the histograms, how many requests of the last 7 days each threshold would have flagged.
2. B: the model's threshold only.
3. C: a threshold set for each site automatically from its traffic.

Recommendation: A. C is a kind of learning from traffic (main plan item 5) and can be poisoned by an attacker's requests, as Lorica's first site-profile prototype was (`site-profile.md`).

### ML6. What a record says about why, and masking

Decided by the user on 17 December 2026: A ("aproove").

1. A: the score and threshold; the field that scored highest (its location and name); up to 8 n-grams that raised the score most, with their share; an excerpt of at most 200 bytes of the normalised value around them; the rules' hits by name. At a secret place (a cookie value, `Authorization`, a secret name, a profile's secret), the location and name stay, and the n-grams and the excerpt become `[masked]`, as a CRS finding's `matched` does (`records-format.md` section 6).
2. B: the location and the score only, no text.
3. C: A, plus every field's score.

Recommendation: A. The analyst needs to see why, as for a rule (`matched`); n-grams of a secret could rebuild part of it, hence the masking. The cost of masking: a false alarm in a cookie, a common kind (section 6.2), shows only its place.

### ML7. Limits per request (M05)

Decided by the user on 17 December 2026: A ("aprooved").

1. A: each value is cut as Lorica cuts it (2,048 characters); a request's values are scored in Lorica's order until a budget of scored characters is used (`ml.max_chars`, default 262,144: about 38 ms on this machine at 0.14 µs per character). Past it, the record says "ML: partly inspected" with an issue, and the ML result covers the part scored.
2. B: at most 1,000 values per request.
3. C: no limit.

Recommendation: A. The cost follows the characters, not the number of fields (section 3.2); every validation request fits under the default (the largest has 121,024 characters).

### ML8. False alarms of the model: exceptions

Decided by the user on 17 December 2026: A ("aprooved").

1. A: ML exceptions per application, like rule exceptions: the model skips a field (a location and a name, optionally for some paths only), with a reason. Added through the change path with its preview; the record of a skipped field says so.
2. B: no exceptions; only the mode and the threshold.
3. C: an allow list of exact values learned from traffic (Lorica's site profile).

Recommendation: A. Lorica's most common false alarms are single cookies of single sites (`v6-model-guide.md` section 9.2, and section 6.2 here); a skip of that one cookie for that one application fixes them without lowering the threshold for everything else. C belongs to learned profiles.

### ML9. Where the model file comes from

Decided by the user on 17 December 2026: A ("aprooved").

1. A: an exporter in this repository (`tools/ml-export`, Python, reading `../ids-model` as `tools/csic_to_examples.py` does) checks the joblib's SHA-256 against Lorica's manifest, then writes the package `models/lorica-6/`: `model.json`, `weights.f32` (4 MB), `path-rules.json` and the test vectors `vectors.jsonl.gz` (sections 5.1 and 13). These files are committed; the release copies them to `share/models/`.
2. B: the release script exports the model at every build; a release then needs Lorica's clone and its Python packages.
3. C: the installer downloads the model from Lorica's GitHub.

Recommendation: A. A joblib is a pickle, which runs code when loaded; the exporter loads only the one file whose SHA-256 Lorica's manifest gives, and the IDS never reads a pickle.

### ML10. The model's licence before it ships

Decided by the user on 17 December 2026: A ("aprooved"), after the user's point that Lorica is also the user's own repository ("the lorica is also my repo so it should'nt be a problelm"); v6 is the user's own part of it. The user asked to be warned before publishing (note 1).

1. A: commit and ship the exported model, as Lorica already publishes the same weights. `model.json` lists the training sources with their licences, and the licence question joins the review before an open-source release (main plan 6.13, item 5).
2. B: keep the model out of git and of releases until the licences are settled; a machine gets it only from a local Lorica clone.
3. C: first retrain without the sources that have no licence (Lorica work; its numbers would change).

Recommendation: A, because the same file is already public in Lorica. Whether weights trained on unlicensed data (section 3.8, item 3) may be shared is a legal question this plan can't settle.

### ML11. The dashboard

Decided by the user on 17 December 2026: A ("aprooved").

1. A: ML on the existing pages, plus a Model page:
   - the alert page: an ML card with the score against the threshold, the field, the excerpt with its strongest n-grams marked, and the rules' hits;
   - the alerts list: a column and a filter for `found_by` ("rules only", "ML only", "both");
   - the Overview: per application in `monitor`, how many requests ML would have alerted on;
   - an application's Settings: the ML mode, its threshold with the histogram preview, its ML exceptions;
   - the Engine page: the model's line;
   - the Test tab and the Sandbox: the ML result of a request; a mix can turn ML on or off and try a threshold;
   - a new page "Model" in the Rules group: the model's facts from `model.json` (version, data, Lorica's numbers), and this site's score histogram and `found_by` counts.
2. B: A without the Model page.

Recommendation: A. The Model page is where "is this model right for my site" is answered, from its own traffic.

### ML12. Trying a new model beside the running one

Decided by the user on 17 December 2026: A ("aprooved").

Added after ML1: with models as packages, a new version can be compared with the running one before it replaces it.

1. A: the policy may name a second model in `try` mode. It scores every request beside the main model, its result goes into the record's `ml.try` (score, exceeded, field), it has its own histogram, and it never makes an alert. The Model page compares the two: how many requests each flags, how often each agrees with the rules, and how each fares on marked alerts. Switching is a change of the policy's model through the change path.
2. B: compare only on files: Analyse files runs a model package on request files or a replay; nothing runs live.
3. C: no comparison; a new model replaces the old one in one change.

Recommendation: A. A new model's false alarms on the site's own traffic are what decide the switch, and A measures them before any alert depends on it. Its cost is the second model's time on each request (for a v6-sized model about another 0.18 ms at the median, section 3.2), only while a try runs.

## 5. Choices of how

These come with the decisions as recommended; any can be asked about.

1. A new package `internal/ml`: the contract, the package loader and its vector check (section 5.1); the engine `ngram-logreg` in `internal/ml/ngramlr`: the splitter, the text steps, the hashing and the score, the two rules, the explanation. No new dependency.
2. v6 is followed exactly: header option C, values under 3 characters skipped, the base64 text scored as one more value of its field, each distinct (location, value) of a request scored once, Lorica's field order, and with equal scores the later field wins (`request_scores`).
3. Text: each part of the request (the target, each header name and value, the body) is read as UTF-8, else as Latin-1, as Lorica's converters read them (`decode_bytes`).
4. The splitter reads `httpmodel.Received`, not the IDS's parsed view, because the model was trained on Lorica's split. So a multipart body is one `body-raw` value for ML, as in Lorica, while CRS reads its parts (section 16).
5. The model is loaded once at start and shared read-only by the workers (M21): 4 MB per program.
6. Its name in records: model `lorica`, version `6`. The start record's `engine.model` gives the name, version, SHA-256 of the weights, threshold, feature and normalisation versions and the rules' versions. `engine.config` includes the weights' SHA-256, so a new model starts a new run.
7. In `alert_by` the reason is `ml`; `decided_by` gains the ML layer when an application's ML is in `alert` mode ("rule and ML layers", "rule, profile and ML layers").
8. The histogram: its range comes from the package's `model.json`, since scores mean different things in different models; for v6, bins 0.25 wide from −4 to +6 (40 bins), plus one under and one over. Per application, `none` for requests of no application.
9. Settings (section 6.6): the policy's `ml` section turns the layer on and names the model; an application's profile has its `ml` mode, threshold and exceptions; the machine file may name the models folder. A policy without `ml` has no ML layer, and `ids-offline`'s output stays byte for byte as today (golden tests).
10. `ids-config check` says whether the model loads, its version and threshold.
11. `ids-offline -json` shows the `ml` result; `-show-values` shows the excerpt unmasked, as it does for `matched`.
12. `ids-alerts`: `alert_by` and `found_by` carry ML; an event gains the ML score and the field's location, never the excerpt in the summary form.
13. `ids-mcp`: the read tools show the `ml` section through the token's view (excerpt cut and masked as `matched`); `propose_change` gains the ML mode, threshold and exceptions; the triage prompt covers ML findings. Analysts propose, admins apply, as for every change.
14. Install: `share/models/lorica-6/`; an update adds a new model beside the old; a removal deletes it.

### 5.1. The module and its packages (ML1)

1. The contract, in Go:

   ```go
   // An Engine runs the models of one kind; it is chosen by model.json's "engine".
   type Engine interface {
       Name() string                                  // "ngram-logreg"
       Load(dir string, m Manifest) (Model, error)    // reads the package's files
   }

   // A Model is one loaded package, shared read-only by every worker (M21).
   type Model interface {
       Score(req *httpmodel.Request, opt Options) Result
   }

   // Options are what the IDS decides, not the model: the budget (ML7),
   // and the fields an application's exceptions skip (ML8).
   type Options struct {
       MaxChars int
       Skip     func(location, name, path string) bool
   }

   // Result is all the rest of the IDS sees of a model.
   type Result struct {
       Score     float64   // NaN when no field was scored
       Field     Field     // location and name of the field the score came from
       Grams     []Gram    // the explanation, when the model has one
       Excerpt   string    // a cut part of the field's value, before masking
       Rules     []RuleHit // the package's side rules (for v6: path, deser)
       Inspected Coverage  // complete, or partly inspected and why
   }
   ```

   The threshold, the mode and the masking stay outside the model: the IDS compares `Score` with the package's threshold or the application's own (ML5), and the record masks `Grams` and `Excerpt` at secret places (ML6).
2. A package is a folder named `NAME-VERSION`, in the repository's `models/` and the installed `share/models/`:

   | File | What |
   | --- | --- |
   | `model.json` | The manifest: name, version, `engine`, the engine's settings, the threshold, the histogram's range, the side rules, the data and results to show, the SHA-256 of every other file (section 6.5) |
   | `weights.f32` | For `ngram-logreg`: the weights, little-endian float32 |
   | `path-rules.json` | v6's sensitive-path patterns, as data |
   | `vectors.jsonl.gz` | The test vectors: fields and requests with Python's results |

3. Loading a package: the files' SHA-256 against `model.json`; an `engine` this IDS does not have, or settings the engine does not know, are refused; then the engine scores the vectors and the package is refused unless every score is within 1e-6 of Python's and every side rule gives the same answer. For v6, about 5,000 fields: some 40 ms at start (section 3.2).
4. The engine reads its settings from `model.json`, so a retrained model of the same kind is only a new package. For `ngram-logreg`: the n-gram range, the hash columns, the locations and their order, the extra columns, `min_chars`, the cut (`max_chars`, head and tail), the header option, base64 on or off, and the normalisation version. A normalisation version the engine does not have is refused, never guessed.
5. A new kind of model is a new engine registered by its name. An engine of ONNX (ML1 B) or one outside the IDS (ML1 C) can be added that way later; nothing outside `internal/ml` changes.

## 6. Examples

### 6.1. An SQL injection in the query

Values from the v6 weights, computed on 17 December 2026 with Lorica's code. `GET /item?id=1'%20or%20'1'='1`:

```json
"ml": {
  "model": "lorica-6",
  "mode": "alert",
  "score": 10.8108,
  "threshold": 1.2164,
  "exceeded": true,
  "field": { "location": "query", "name": "id" },
  "grams": [["'", 6.333], [" ", 1.178], ["or ", 1.045], [" or", 0.877], [" or ", 0.817], [" o", 0.706], ["=", 0.628], ["1'", 0.602]],
  "excerpt": "1' or '1'='1",
  "rules": [],
  "inspected": "complete"
},
"found_by": ["rules", "ml"],
"alert_by": ["rules", "ml"]
```

For comparison, the normal value `istanbul hava durumu` in the query scores −3.5128.

### 6.2. A false alarm in a cookie

The second most common false alarm of Lorica's validation (`v6-model-guide.md` section 9.2): the cookie value `(min-width: 1024px) and (max-aspect-ratio: 1/1)` scores 1.4690, over 1.2164; its strongest n-grams are `)`, ` `, `: ` and `(`. The record, with the cookie masked (the cookie's name `mq` is made up here):

```json
"ml": {
  "model": "lorica-6",
  "mode": "monitor",
  "score": 1.469,
  "threshold": 1.2164,
  "exceeded": true,
  "field": { "location": "cookie", "name": "mq" },
  "grams": "[masked]",
  "excerpt": "[masked]",
  "rules": [],
  "inspected": "complete"
},
"found_by": ["ml"]
```

The analyst sees "cookie `mq`" and can add the exception of section 6.6.

### 6.3. A rule's hit

`GET /.git/config`: the model may stay below its threshold, but the path rule's hit makes it an ML finding:

```json
"rules": [{ "rule": "path", "name": "vcs" }]
```

### 6.4. The histogram in a `counts` record

```json
"ml_scores": {
  "lab-site": { "from": -4, "width": 0.25, "bins": [0, 3, 12, "… 40 numbers"], "under": 0, "over": 0 }
}
```

### 6.5. `model.json`

```json
{
  "name": "lorica",
  "version": "6",
  "engine": "ngram-logreg",
  "source": { "project": "Lorica", "model": "baseline-v6", "joblib_sha256": "9656e95e…74fb2f7e6b5b107837fa3db54b023006c5874" },
  "files": {
    "weights.f32": "sha256:…",
    "path-rules.json": "sha256:…",
    "vectors.jsonl.gz": "sha256:…"
  },
  "settings": {
    "weights": { "count": 1048591, "bias": -3.2161062 },
    "feature_version": 2,
    "normalisation": 3,
    "hash_columns": 1048576,
    "ngrams": [1, 5],
    "max_chars": 2048, "head": 1536, "tail": 512,
    "min_chars": 3,
    "base64": true,
    "header_option": "C",
    "locations": ["body-form", "body-json", "body-raw", "cookie", "header", "path", "query", "referer", "referer-host", "referer-path", "referer-query"]
  },
  "threshold": 1.2164098837086992,
  "histogram": { "from": -4, "to": 6, "width": 0.25 },
  "rules": { "path": { "version": 1, "file": "path-rules.json" }, "deser": { "version": 1 } },
  "data": "Normal traffic of 692 sites (open-appsec); attack values of 6 sources; …",
  "licences": [["open-appsec", "Apache-2.0 / mostly MIT"], ["modsec-learn", "none"], "…"],
  "results": { "validation": "98.8 % / 1.85 %", "injected_test": "99.2 % / 1.65 %" }
}
```

### 6.6. The settings

In the policy:

```json
"ml": { "model": { "name": "lorica", "version": "6" }, "mode": "monitor", "max_chars": 262144 }
```

In an application's profile:

```json
"ml": {
  "mode": "alert",
  "threshold": 1.5,
  "exceptions": [
    { "location": "cookie", "name": "mq", "skip": true, "reason": "A media query the theme stores; flagged on every visit." }
  ]
}
```

## 7. How a request becomes fields

Lorica's `split_fields.py`, applied to `httpmodel.Received`:

| Part | Fields | Decoding |
| --- | --- | --- |
| Path (the target before `?`) | one `path` value | percent-decoded once; `+` stays |
| Query (after `?`) | one `query` value per `&` part; a part without `=` is kept whole | form-decoded once (`+` is a space) |
| Body, `application/x-www-form-urlencoded` | one `body-form` value per pair | as the query |
| Body, JSON type, or no type or `text/plain` that parses as an object or array | one `body-json` value per leaf; `null` skipped; numbers and booleans as JSON text | JSON |
| Body, no type or `text/plain` that looks like `a=b&c=d` | `body-form` pairs | as the query |
| Any other body | one `body-raw` value | none |
| `Cookie` header | one `cookie` value per `;` pair | percent-decoded once |
| `Referer` with a scheme | `referer-host`, `referer-path` (percent-decoded), `referer-query` pairs; the fragment ignored | as above |
| `Referer` without a scheme | one `referer` value | none |
| Every other header | one `header` value, including `Host` | none |

## 8. The text steps (normalisation version 3)

For each value, as `model_features.normalize_passes`:

1. Up to two more decoding passes: `%uXXXX`, then percent codes (invalid UTF-8 replaced by U+FFFD), then HTML entities; stop when a pass changes nothing; count the passes that changed the text (0, 1 or 2).
2. Lower case, Python's full Unicode mapping.
3. `+` becomes a space.
4. A run of white space (Python's `\s`) becomes one `\n` when it holds a line break, else one space.
5. Lone surrogates become U+FFFD.
6. Past 2,048 characters, the first 1,536 and the last 512 are kept.
7. Then scikit-learn's step: two or more white-space characters become one space (section 3.8).
8. The character 1–5-grams, hashed (section 3.8), counted, divided by their L2 norm; plus the location's column, the passes' column and log(1 + raw length) / 8.

The base64 text (`base64_text`): the 3 longest tokens of 16 or more base64 characters in a value of 16 to 16,384 characters; decoded text kept when it is UTF-8 and at least 90 % printable, else its runs of 5 or more mostly word-like ASCII characters; at least 8 non-space characters, or nothing.

## 9. Failure cases

| Case | What happens |
| --- | --- |
| The policy names a model that is not installed, or its `weights.f32` does not match `model.json`'s SHA-256 or count | The configuration does not load, as with a missing rule set: `ids-live` and `ids-offline` refuse to start and say why; `ids-config check` says the same |
| `model.json` gives a feature or normalisation version this IDS does not know | Refused at start: "model lorica 7 needs normalisation 4; this IDS knows 3" |
| `model.json` names an engine this IDS does not have | Refused at start: "model cnn 1 needs the engine byte-cnn, which this IDS does not have" |
| The engine does not reproduce the package's test vectors | Refused at start, with the first vector that differs and by how much; the release's checks fail the same way, so such a package never ships |
| The try model (ML12) fails to load | The main model runs on; the try is reported on the Engine and Model pages and in `ids-config check` |
| A request over `ml.max_chars` | Scored up to the budget; `ml.inspected` is `partly inspected`; an issue in `analysis.issues`; counted as incomplete |
| A body cut by the copier or by `request_body_limit` | The first part is split and scored; `body-raw` keeps its first 1,536 and last 512 characters of what arrived |
| A JSON body that does not parse | `body-raw`, as in Lorica |
| A request with no value of 3 or more characters | No model score; the record (if there is one) says `ml.score` is absent; never an ML alarm |
| A serialized object longer than 65,536 bytes | The deserialization rule reads its first 65,536 bytes, as Lorica (`MAX_BYTES`); a format cut short is "not parsed", no alarm |
| A record from before this plan | Read as today; no `ml` section, no `found_by` |
| The dashboard reads records of a model it has not loaded | It shows the record's own `ml` section; explanations come from the record, not from the model |

## 10. Security

1. No pickle is ever read by the IDS. The exporter reads one joblib, checked against Lorica's manifest first.
2. The weights file is data: its size and SHA-256 are checked against `model.json` before use.
3. M11: n-grams and excerpts are masked at secret places and pass the clean-up pass (`records-format.md` section 6, item 4); `FuzzSecretsAreMasked` and `TestNoSecretReachesTheDashboard` are extended to the `ml` section; a token's view cuts and masks the excerpt like `matched`.
4. Nothing learns from traffic, so traffic cannot poison the model or its threshold.
5. The model cannot be changed from the dashboard or by `ids-mcp`; only its mode, threshold and exceptions, through the change path. A new model comes with a release.
6. Ways around the model, listed in section 16: padding past the budget, the middle of a long value, an attack spread over fields, a long normal text around a short attack.

## 11. In the dashboard

As ML11 A. Every new text goes through the spacing check (`tools/spacing-check.js`) and a browser round of every page that changed, as before.

## 12. Install, update, uninstall, import

1. The release copies `models/lorica-6/` to `share/models/lorica-6/` and lists its sources in `licenses/`.
2. `install.sh` installs it with the rule sets; an update adds a new version beside the old one and keeps the old one while a policy names it; removing the IDS deletes `share/models/`.
3. An import keeps the policy's `ml` section and the profiles' `ml` settings; a policy that names a model the release does not have is reported, as a rule set is.

## 13. Tests

1. Test vectors made by the exporter from Python, inside the package (`vectors.jsonl.gz`, about 1 MB), and checked at every load (section 5.1, item 3): 5,000 fields chosen to cover every text step and every location, including the cases of section 3.4, with Python's normalised text, passes, base64 text and score; 500 requests with their split fields; the two rules' answers on 300 values.
2. Unit tests of each text step against the vectors, and of the hashing against scikit-learn's own test values.
3. The full equality check (stage 5), run on this machine where Lorica's data is: the 30,000 validation requests against `val-scores.jsonl.gz`, and the six test sets against `eval/scores-*.jsonl.gz`. Pass: every score within 1e-6, the same top field, the same path rule hit, and no request on the other side of the threshold.
4. Golden tests: `ids-offline`'s output unchanged for a policy without `ml`; a new golden file with ML.
5. The fuzz tests of the masking, extended to the `ml` section; a fuzz test of the splitter and the text steps (no panic, bounded time).
6. The dashboard's tests for the new pages and the change path; the race tests, run alone.

## 14. Stages

| Stage | What | Size | Why that size |
| --- | --- | --- | --- |
| 1. The plan | This document; after the decisions, the main plan (section 2, M13 and M14 notes, A05, A06, A10, section 11.55), `context.md`, the documents' index | Small | Writing only |
| 2. The module | The contract, the engine registry, the package format and loader with its hash and vector checks (section 5.1); `tools/ml-export` and `models/lorica-6/` with its vectors | Medium | The contract must serve later engines too; tested with a small fake engine |
| 3. The v6 engine: text and score | `ngram-logreg`: normalisation version 3 with Python's lower case, percent-decoding and white space; the base64 text; the hashing and score from the manifest's settings; the explanation | Medium | Exact equality with Python's Unicode behaviour |
| 4. Splitter and rules | Section 7 on `httpmodel.Received`; the path rule; the deserialization rule (pickle opcodes, Java stream, PHP, .NET, node) | Large | The deserialization rule's parsers are 419 lines of Python |
| 5. Equality | The full check of section 13, item 3, on about 1.6 million requests | Medium | Converting Lorica's sets and explaining every difference found |
| 6. Into the analysis | `internal/analysis`, the record (`ml`, `ml.try`, `found_by`, `alert_by`, the issue), the histogram, the try model (ML12), the start record, the fingerprint, the policy and profile settings, `ids-config`, `ids-offline`, `records-format.md`, `policy-format.md`, `profile-format.md` | Large | Many files, all pinned by golden tests |
| 7. Changes | Mode, threshold and exceptions through the change path, the preview from histograms; `ids-live -watch` takes them | Medium | The change path exists; new kinds and one new preview |
| 8. The dashboard | ML11 | Large | Seven places and a new page, with browser rounds |
| 9. `ids-alerts` and `ids-mcp` | Choices 12 and 13; `alerts-format.md`, `mcp-server.md` | Medium | Golden files of both |
| 10. Install | Section 12; the Fedora and Debian containers | Small | Two changes to `install.sh` and the release |
| 11. The full checks | Section 15 | Medium | A lab run through Caddy and the speed measurements |
| 12. The close | `context.md`, the main plan, `project-history.md`, the index, the notes below | Small | Writing only |

## 15. Checks

1. The equality check passes on all of Lorica's validation and test requests (section 13, item 3).
2. The lab through Caddy (`lab/lab.sh`): the CSIC requests give the same records live as offline, `ml` included.
3. Speed in the lab: the requests' median and 99th percentile with ML on and off; `ids-live`'s CPU per request.
4. The CSIC and ModSec-WP comparison of section 3.6, run again with the IDS's own ML layer, gives the same counts.
5. A browser round of every changed page, with the spacing check.
6. `go vet`, the full suite and the race tests (run alone).

## 16. Risks and known limits

1. A text step that differs from Python in a case the data does not hold. The vectors and the 1.6 million requests make it unlikely, not impossible.
2. The model's false-alarm rate on the user's own site is unknown until it runs there; `monitor` is the default for that reason (ML3).
3. The licence of the training data (ML10).
4. Lorica moves on: a retrained model of the same kind is only a new package, checked by its vectors (section 5.1); new text steps need a new normalisation version in the engine; a new kind of model needs a new engine. An unknown version or engine is refused, never guessed.
5. The contract is designed with one engine in hand. A later kind of model may need more from it (for example a score per request with no single field); stage 2 tests the contract with a fake engine of another shape to find this early.
6. Ways around the model: an attack past the budget, in the middle of a value longer than 2,048 characters, spread over several fields, or inside a long normal text (the L2 norm makes each n-gram count less in a long value; Lorica's `v6-model-guide.md` section 4.3). CRS still reads all of these.
7. A multipart body is one cut `body-raw` value for the model, as in Lorica: an attack in the middle of a large upload's fields is not seen by ML, though CRS reads the parts.
8. The 4 MB of weights in each program that analyses (`ids-live`, `ids-offline`, the dashboard), twice that while a try runs (ML12).

## 17. Left out

1. Training or retraining inside the IDS, and using marks as labels for Lorica (A07, later).
2. The CNN, the site profile, the joint model, the network-flow models (ML2).
3. ML on responses.
4. A combined score (ML3 D), until marks give labelled data.
5. Blocking (K4).

## 18. Progress

| Stage | State |
| --- | --- |
| 1. The plan | Done 17 December 2026: decisions ML1–ML12 approved; the main plan's section 11.55, its sections 1 and 2, M13, M14, A05, A06 and A10; `context.md`; the documents' index |
| Decision ML1 | Decided 17 December 2026: A, a module with packages and engines, reworded on the user's point |
| Decision ML2 | Decided 17 December 2026: A, the model and both rules, the rules in the v6 package |
| Decision ML3 | Decided 17 December 2026: A, either layer alerts, `found_by` on every record, ML modes per application with `monitor` the default |
| Decision ML4 | Decided 17 December 2026: A, a record also for an ML finding, the `ml` section on every record, a score histogram per application in `counts` |
| Decision ML5 | Decided 17 December 2026: A, the model's threshold, and an application's own through the change path with a preview from the histograms |
| Decision ML6 | Decided 17 December 2026: A, score, field, top 8 n-grams and a 200-byte excerpt, masked at secret places |
| Decision ML7 | Decided 17 December 2026: A, a budget of 262,144 scored characters per request, partly inspected past it |
| Decision ML8 | Decided 17 December 2026: A, ML exceptions per application that skip a field, through the change path |
| Decision ML9 | Decided 17 December 2026: A, `tools/ml-export` writes the committed package `models/lorica-6/` |
| Decision ML10 | Decided 17 December 2026: A, the model is committed and shipped; the warning of note 1 before any public release |
| Decision ML11 | Decided 17 December 2026: A, ML on the existing pages and a new Model page |
| Decision ML12 | Decided 17 December 2026: A, a second model in `try` mode, compared on the Model page |
| 2–12. The build | Done 17 December 2026, without approval between stages as the user asked, a commit after each stage (stages 3 and 4 in one), not pushed: [build-plan-ml-layer.md](build-plan-ml-layer.md), its progress and notes 1–8; the main plan's section 11.56 |

## 19. Notes from the work

### Note 1. The licence warning, asked for by the user (17 December 2026)

1. With ML10 the user asked: "write this information to notes and context when i try to publish public you shoult warn me".
2. The information: who may publish the model is settled, because Lorica is the user's repository and v6 the user's own part of it. Not settled: one of its training sources, modsec-learn (19,623 SQL injection values), was published by others with no licence (Lorica's `docs/course-report.md`, table 3.1). Other sources have licences (open-appsec Apache-2.0 / "mostly MIT", HttpParams, GoTestWAF, SecLists and PayloadsAllTheThings MIT). Neither this repository nor Lorica has a LICENSE file yet (main plan 6.13, item 5).
3. Both repositories are already public on GitHub, and Lorica already publishes `model.json`'s source, `model.joblib`; committing the package here (ML10 A) adds nothing new.
4. The warning is due before any step that publishes the IDS or the model further: a public release or download of the release archive, a package (rpm, deb), choosing an open-source licence for the project, or announcing it. What to say: the modsec-learn values have no licence, so before that step either get its authors' permission, retrain without it (ML10 C), or accept the risk knowingly.

