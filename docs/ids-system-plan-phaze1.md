# IDS — Phase 1 Architecture Plan and Session Handoff

Created: 2 October 2026  
Last edited and files checked: 4 October 2026  
Product development root: `/home/esip/Documents/ids-system`  
ML experiments and model root: `/home/esip/Documents/ids-model`  
Document role: Primary reference for current architecture decisions, implementation status, and open questions.

**Reading rule:** An approved architecture decision does not mean a feature has been implemented or its effectiveness verified. This document distinguishes decisions from evidence. Approval to edit this document does not approve any open architecture proposals.

## Contents

1. [Starting summary for a new session](#baslangic)
2. [Verified existing work](#mevcut)
3. [Product goals and scope boundaries](#kapsam)
4. [Architecture, responsibilities, and data flow](#mimari)
5. [Approved decisions — M01–M21](#kararlar)
6. [Open decisions — A01–A11](#acik)
7. [Proposed starting decisions for the first engine](#ilk-motor)
8. [Session handoff and working rules](#devir)
9. [Source guide and historical documents](#kaynaklar)
10. [Glossary](#sozluk)
11. [Document validation and update history](#kontrol)

<a id="baslangic"></a>
## 1. Starting summary for a new session

| Topic | Current status |
| --- | --- |
| Goal | A general-purpose, open-source HTTP IDS that is useful in practice and customizable through application profiles |
| Phase 1 | Detect SQLi, XSS carried in HTTP requests, and path traversal attempts; no automatic blocking |
| Product architecture | Go core; ML development in Python; integration with an existing TLS reverse proxy; rule, ML, and application-profile layers |
| Rule engine | Our own Go SecLang engine; CRS 4.30.0; all request rule groups, paranoia level 1 to 4 by configuration, default 1 (M19 and M20 as amended on 12 October 2026) |
| Existing implementation | In the separate Lorica project (Python): the ML model `baseline-v6`, final since 12 December 2026 (`context.md` section 2.6), in the IDS since 17 December 2026 as the package `models/lorica-6/` (section 11.56); the Random Forest pilot of section 2 is archived there. In Go: the rule layer, which runs every CRS request rule file at levels 1 to 4 on offline requests through the `ids-offline` command; all 5,072 convertible CRS request tests pass (sections 11.9–11.20). Records and alerts written by `ids-offline`, and the read-only `ids-dashboard` behind a login over HTTPS (section 11.23). Hand-written application profiles with per-application rule exceptions and levels, and the CSIC shop's profile (section 11.26). Live traffic through Caddy: the copier module `ids_copy` and `ids-live`, which analyses the copies as `ids-offline` analyses files, measured in a lab (section 11.28). A test tab in the dashboard that analyses a request the user writes (section 11.30). Marks on alerts, users with roles (viewer, analyst, admin) and a change log in the dashboard (section 11.32). The ML layer, a module that runs a model package with a Go engine in every input, the records, the dashboard, the alerts sent out and the MCP server (section 11.56) |
| Not yet implemented | The Nginx input; a decision mechanism past "either layer alerts" (A06, ML3); learned profiles; prevention (K4) |
| Approved decision count | M01–M21: 21 decisions; implementation status is tracked separately |
| Open topics | A01–A11: 11 main topics, each potentially containing multiple subdecisions. Three ideas from the user, I1–I3: [section 6.15](#fikirler) |
| Next step | The team's choice, after the ML layer was built on 17 December 2026 (section 11.56). Before any public release, the licence warning of `context.md` section 4, item 12. |

**For the next agent:** First verify the current status in this document against the relevant files. Then continue from the first unfinished step in section 7.4. The user wants numbered discussions, one decision at a time; do not finalize other proposals or begin application implementation without approval.

### 1.1. Meaning of status labels

| Label | Meaning |
| --- | --- |
| Approved | The user accepted the architectural choice; this does not establish that the code exists |
| Existing / implemented | The relevant file or code exists; its scope is supported by a source |
| Verified | Evidence exists for the stated check; verification applies only to that scope |
| Proposal / open | Undecided; a new agent must not silently treat it as the default choice |
| Deferred | Outside the initial scope; future details and completion dates are not settled |
| Historical / superseded | Describes an earlier stage; not the current status or technology choice |

<a id="mevcut"></a>
## 2. Verified existing work

Since 17 December 2026: this section describes the Random Forest pilot as it was in September and October 2026. The ML work went on in the Lorica project to the model `baseline-v6`, final on 12 December 2026; `context.md` section 2.6 summarises it, and [docs/ml/development-plan-ml-layer.md](ml/development-plan-ml-layer.md) moves it into the IDS (section 11.55).

This section is based on reading existing files. While editing this document, we did not load or run the model, retrain it, or rerun application tests.

| Work | Status verified from files | Evidence |
| --- | --- | --- |
| Data | 1,000 HTTP records selected from CSIC 2010; 604 training, 197 validation, 199 test records | [Split record](../../ids-model/data/processed/http-mini-splits-v1/split_report.json) |
| Split policy | Content grouping; the old endpoint grouping is not used in the main experiment | [Data split report](../../ids-model/reports/http-veri-ayrimi.md) |
| Features | 16 basic + 5 pattern features extracted in Python, 21 in total; source metadata is not model input | [Extractor](../../ids-model/scripts/extract_features.py), [feature report](../../ids-model/reports/oznitelik-cikarici.md) |
| Preprocessing | Constant-feature selection fitted only on training data; 18 of 21 features retained; invalid numeric values rejected; no scaling | [Training record](../../ids-model/models/rf-baseline-v1/run.json) |
| Model | A pipeline containing preprocessing and the trained Random Forest exists | [Model file](../../ids-model/models/rf-baseline-v1/pipeline.joblib), [training code](../../ids-model/scripts/train_random_forest.py) |
| Validation | F1 72.53%; false positive rate 18.18% on 197 records | [Training record](../../ids-model/models/rf-baseline-v1/run.json) |
| Test | Fixed model evaluated on 199 records; F1 66.32%; false positive rate 28.00%; no retraining | [Test record](../../ids-model/reports/rf-baseline-v1-test/test_report.json) |
| Go product | No Go module/product engine in the inspected directories; architecture decisions are not implementation evidence | [Project summary](../../ids-model/README.md), project file inventory |
| CRS | Version 4.30.0 sources are available locally; downloading and inspecting them does not establish engine support | [CRS source directory](../coreruleset-4.30.0) |
| Rule demos | The 930110 and PL1/PL2 execution-order explanations are educational, not full engine tests | [930110 demo](../reports/crs-930110-kural-demosu.md), [PL demo](../reports/crs-pl1-pl2-calisma-sirasi.md) |

### 2.1. Pilot experiment: technical summary and limitations

1. Random Forest: 100 trees, maximum depth 10, minimum 5 samples per leaf, `random_state=42`, and `n_jobs=2` during training. Decision rule: `score > 0.5`; a tie predicts normal. The score is not presented as a calibrated attack probability.
2. The training-constant features `duplicate_param_count`, `control_char_count`, and `path_traversal_count` were removed. This is not a decision to exclude these features or their associated attacks from the product permanently.
3. Validation: TN=81, FP=18, FN=32, TP=66. Test: TN=72, FP=28, FN=36, TP=63. These are pilot results, not evidence of product effectiveness on real traffic.
4. The dataset is old, synthetic, and small, intended for practice. Content grouping helps keep similar records together; it does not guarantee the absence of all leakage or true session independence. The source label `anomalous` does not mean every record is a confirmed attack.
5. The test set has now been observed. We will not tune against these results and present the same set as an unseen final test. A07 will define a new unbiased evaluation setup.
6. The existing Python extractor's body parsing is limited to form-urlencoded content. The broader product scope in M17, including JSON and multipart, is neither implemented nor validated for the existing model.
7. The pilot has not been selected as the final product model. The Go feature extractor and ONNX migration have not been implemented.

**Historical record differences:** `model_trained: false` in the split report and `test_evaluated: false` in the training record describe the stages when those records were produced. The later training and test report dated 27 September 2026 complete the current picture. These historical records are not retroactively rewritten.

<a id="kapsam"></a>
## 3. Product goals and scope boundaries

### 3.1. Approved product goals

1. **Product goal:** Build a useful, open-source IDS, initially focused on HTTP and extensible to other protocols later.

2. **Detection first, prevention later:** Phase 1 inspects requests and produces alerts; it does not automatically block requests. Prevention is a later stage once detection quality is adequate. Transition criteria have not been defined.

3. **General usability:** The core will not be tied to one web application. It should support different applications, with application-specific settings where necessary. Equal effectiveness across every application is not guaranteed.

4. **Initial detection scope:**
   - SQL injection (SQLi) attempts.
   - Cross-site scripting (XSS) attempts carried in HTTP requests.
   - Path traversal attempts to access locations outside an allowed file path.

   This does not claim detection of every SQLi/XSS variant or coverage of the entire OWASP Top 10. The initial goal is to detect attack attempts, not automatically prove the existence of a vulnerability or the success of an attack.

5. **Later stages:** Checks for behavior over time, such as repeated login attempts, and automatic prevention are outside the initial detection scope.

6. **Multiple detection layers:** ML is one part of the system. Success will be assessed through the detection and false positive results of the whole system, not only an ML score. M04 approves separate findings from each layer. M10 approves combining layer scores through a decision mechanism. Detailed responsibilities and the combination method remain open.

### 3.2. Three distinct completion levels

| Level | Goal | Status and boundary |
| --- | --- | --- |
| First working rule engine | An initial engine that accepts offline HTTP examples and executes selected real CRS rules | Proposed first development step; exact rules, input/output, and acceptance criteria remain open. This is not all of Phase 1 or all PL1 rules |
| Phase 1 product | TLS/proxy integration, HTTP analysis, rule/ML/profile layers, decisions, and protected records/alerts | Architectural boundaries M01–M20 are approved; technical details remain open in A01–A11 |
| Later stages | Prevention, PL2–PL4, broader CRS support, traffic-based profile learning, and other protocols; an MCP server for configuration and false-positive correction (idea I1, section 6.15) | Not completed work or scheduled first-release commitments; prevention transition criteria will be chosen separately. PL2–PL4 and the request side of CRS were brought forward and are done (sections 11.16–11.20) |

### 3.3. Interpreting HTTP scope

**Status: General goal accepted; initial content scope approved in M17.**

Broad support for different HTTP request structures is a goal. M17 defines the content types and body formats for the initial release. Detailed method behavior, HTTP versions, size limits, and parsing details will be decided separately. The proxy's ability to forward a request and the IDS's ability to analyze its content will be assessed separately. This goal does not imply that all HTTP content is already supported.

The complete content-type table is in [M17](#m17): form-urlencoded, nested JSON, multipart text fields/file names/metadata, plain text, and (since the amendment of 11 October 2026) the text and attribute values of XML are within the initial product scope. Multipart file contents, compressed-body decompression, WebSocket messages, and response bodies are deferred. The first engine's narrower starting scope will be chosen separately and must not be presented as implementing the full product scope.

<a id="mimari"></a>
## 4. Architecture, responsibilities, and data flow

This diagram shows approved responsibilities. It does not select a proxy product, transfer protocol, queue, service boundaries, or parallel execution strategy.

```text
Client --HTTPS--> Existing reverse proxy --HTTP/HTTPS--> Protected application
                         |
                         +-- request copy --+  (application does not wait for IDS)
                                            |
Offline HTTP source ----> input adapter ----+
                                            v
                                Shared HTTP information groups
                           received content / parsed view / analysis status
                                            |
                          +-----------------+-----------------+
                          v                 v                 v
                      Rule engine      Go features      Application-profile
                      SecLang/CRS    + ONNX inference        checks
                          |                 |                 |
                          +-------- separate findings/scores -+
                                            v
                                    Decision mechanism
                                            v
                                 Recording policy / masking
                                            v
                                    Record and any alert
```

The detailed TLS policy for the proxy-to-application connection remains open in A01. Drawing layers side by side does not approve parallel execution. Incomplete-analysis information is preserved throughout the flow; it is not an attack indication on its own.

| Component | Responsibility | Open implementation details |
| --- | --- | --- |
| Existing reverse proxy | Terminate TLS for the protected domain, forward the request, and supply a copy | Product, transfer, and buffering behavior — A01 |
| Go ingestion/analysis management | Connect source data to the common HTTP analysis flow | API, queue, workers, and resource limits — A01/A02/A08 |
| Go HTTP representations | Preserve received content, parse supported formats, and carry analysis status | Data types, parsers, and encoding — A02 |
| Go rule engine | Execute SecLang behavior required by selected CRS rules | Exact list, operators/transformations, and libraries — A11 |
| Go feature extraction and model invocation | Produce the same numeric inputs used in training and invoke ONNX inference | Feature contract and conversion compatibility — A10 |
| Python ML development | Training, evaluation, and portable-model preparation | New model/data and success criteria — A05/A07/A10 |
| Profile layer | Check manually defined application expectations | Profile format and checks — A04 |
| Decision mechanism | Produce alert decisions from separate layer results | Scoring policy, thresholds, and missing results — A03/A06 |
| Recording and presentation | Present findings/decisions while protecting sensitive content | Storage, API/dashboard, access, and retention — A03/A09 |

**Data invariants:** The parsed view does not replace received content; repeated values are preserved. Rule-specific transformations do not alter shared input. CRS per-request variables/scores are handled separately. M21 approves translating this principle into engine startup and request execution behavior. Analysis may use actual sensitive values; persistent records follow M11.

<a id="kararlar"></a>
## 5. Approved decisions — M01–M21

The following index is for navigation. The detailed rationale, examples, and boundaries are preserved. Each decision's implementation status is tracked separately from its approval.

| Decision | Topic | Open topics |
| --- | --- | --- |
| [M01](#m01) | Separate ingestion from analysis | A01, A02, A03 |
| [M02](#m02) | HTTPS and an existing reverse proxy | A01, A08, A09 |
| [M03](#m03) | Common HTTP request format | A02, A03 |
| [M04](#m04) | Separate findings from each layer | A03, A06 |
| [M05](#m05) | Visibility of incomplete analysis | A02, A03, A08 |
| [M06](#m06) | Separate application-specific settings | A04, A06, A09 |
| [M07](#m07) | Manually defined profiles | A04, A09 |
| [M08](#m08) | Extensibility to other protocols | A02, A03 |
| [M09](#m09) | Fast analysis of request copies | A01, A08 |
| [M10](#m10) | Decisions based on layer scores | A03, A06, A07 |
| [M11](#m11) | Separate sensitive-data analysis from recording | A04, A09 |
| [M12](#m12) | Go and Python responsibilities | A01, A08, A10, A11 |
| [M13](#m13) | Shared Go feature extractor | A02, A07, A10 |
| [M14](#m14) | Use models from Go through ONNX | A08, A10 |
| [M15](#m15) | Our own CRS/SecLang engine | A02, A03, A11 |
| [M16](#m16) | Three HTTP information groups | A02, A03 |
| [M17](#m17) | Phase 1 HTTP content scope | A02, A08, A11 |
| [M18](#m18) | Pin CRS to version 4.30.0 | A11 |
| [M19](#m19) | SQLi, XSS, and path traversal groups; amended 12 October 2026: all request rule groups | A11 |
| [M20](#m20) | Initially PL1; amended 12 October 2026: levels 1 to 4 by configuration, default 1 | A11 |
| [M21](#m21) | Rules prepared at startup; separate per-request execution state | A08, A11 |

<a id="m01"></a>
### 5.1. M01 — Architectural principle

**Implementation / verification status:** The product engine is not implemented.

**Scope and open boundaries:** Offline and live inputs will connect to a common engine; adapter APIs remain open.

**Related decisions:** M02, M03, M16. **Open detail records:** A01, A02, A03.

**Status: Approved.**

**Decision:** Separate the component that brings HTTP requests into the system from the detection engine that analyzes them.

A request read from a file and one received from a live application should enter the same detection engine after conversion to the common request format we will define.

**Rationale:** Avoid rewriting detection logic when the ingestion method changes, and allow the same engine to be tested with offline experiments and live traffic.

M01 separates ingestion and analysis responsibilities. M02 approves using a reverse proxy for Phase 1 live-traffic integration. M03 approves the common request format's basic fields; M05 approves the principle for reporting incomplete analysis.

<a id="m02"></a>
### 5.2. M02 — HTTPS support and proxy

**Implementation / verification status:** Live proxy/TLS integration is not implemented.

**Scope and open boundaries:** TLS termination for an authorized domain; proxy product, transfer, and setup remain open.

**Related decisions:** M01, M09. **Open detail records:** A01, A08, A09.

**Status: Approved.**

**Accepted requirement:** The product must be able to inspect HTTPS request content. The proxy is responsible for terminating TLS; the detection engine analyzes the HTTP request passed to it.

**Decision:** Phase 1 will include integration with a TLS-terminating reverse proxy. The detection engine will analyze HTTP requests received through the proxy. We will integrate an existing proxy; the product and detailed setup will be chosen separately.

General flow of this decision (HTTPS is shown for the application connection):

```text
Client --HTTPS--> Reverse proxy --HTTPS--> Web application
                       |
                       +-- HTTP request copy --> IDS --> Alert
```

The proxy handles the client's TLS connection using the protected domain's certificate and private key. It can pass that connection's HTTP content to the IDS. A separate HTTPS connection may be established between the proxy and the web application. This does not mean decrypting arbitrary encrypted packets captured from the network.

TLS support belongs to the ingestion layer; it is not a prevention feature. In Phase 1, IDS findings lead to alerts, not automatic blocking based on an attack decision. M03 defines the basic request fields. Under M09, requests reach the application without waiting for IDS analysis to finish; the IDS works on a copy. The copy transfer mechanism and processing limits will be decided separately.

Rationale: An HTTP IDS that cannot see HTTPS content cannot perform content-based checks such as SQLi/XSS inspection on that traffic. TLS integration is a basic requirement for live use.

Technical reference: [NGINX — SSL Termination](https://docs.nginx.com/nginx/admin-guide/security-controls/terminating-ssl-http/).

<a id="m03"></a>
### 5.3. M03 — Common request format

**Implementation / verification status:** The product data contract is not implemented.

**Scope and open boundaries:** Basic fields are defined; Go data types and the access contract remain open.

**Related decisions:** M05, M08, M16, M17. **Open detail records:** A02, A03.

**Status: Approved.**

**Decision:** HTTP requests from files and the proxy will be converted into the same common request format before entering the detection engine.

Basic fields:

1. HTTP method (for example, GET or POST).
2. Request path (for example, /arama).
3. Query parameters (for example, q=kitap).
4. HTTP headers.
5. Request body.

**Rationale:** Let the detection engine use the same analysis flow regardless of the request's source, and test the same engine with offline data and live traffic.

This common format is for HTTP requests. Other protocols added later under M08 may use their own data formats.

This format is not the feature list passed directly to the ML model. Model inputs will be defined separately; source metadata will not be included in model input.

Analysis that cannot be completed because content is incomplete or unreadable will be reported under M05. M16 approves separating received content, parsed views, and analysis status, and preserving repeated values. M17 approves the initial release's content scope. Technical field types, detailed representations, and processing limits remain undecided.

<a id="m04"></a>
### 5.4. M04 — Separate findings from each layer

**Implementation / verification status:** Product layers and the common finding contract are not implemented.

**Scope and open boundaries:** Rules, ML, and profiles produce separate results; the result schema remains open.

**Related decisions:** M05, M10, M11. **Open detail records:** A03, A06.

**Status: Approved.**

**Decision:** The rule layer, ML layer, and application-structure checking layer will produce separate findings. Under M10, a decision mechanism using layer scores will turn findings into alerts; its calculation method will be defined separately.

Example findings:

1. Rule layer: A particular attack pattern was found in the request.
2. ML layer: A model score was produced for the request.
3. Application check: A parameter does not match its expected structure.

**Rationale:** Make it possible to inspect which layer contributed to an alert and where a false positive originated, and evaluate each layer's results separately.

This decision does not mean every individual finding must generate an alert. The common output format, interpretation of model scores, thresholds, and combination method remain undecided.

<a id="m05"></a>
### 5.5. M05 — Explicitly report incomplete analysis

**Implementation / verification status:** Not implemented or verified across the product.

**Scope and open boundaries:** Empty content is distinct from uninspectable content; status and error formats remain open.

**Related decisions:** M03, M09, M16, M17. **Open detail records:** A02, A03, A08.

**Status: Approved.**

**Decision:** Requests that cannot be inspected, or are only partly inspected, will not be treated as normal as if analysis were complete. The result will indicate incomplete analysis.

For example, an unreadable request body or an unsupported content type that prevents inspection will be reported. A genuinely bodyless request is not incomplete merely because it has no body.

**Rationale:** Distinguish “we inspected it and found no attack” from “we could not inspect it,” and make traffic outside the system's visibility apparent.

Incomplete-analysis information alone does not mean an attack alert or blocking. Findings from inspectable sections are preserved separately. The technical status fields and presentation of incomplete-analysis information will be defined later.

<a id="m06"></a>
### 5.6. M06 — Separate application-specific settings

**Implementation / verification status:** Profile infrastructure is not implemented.

**Scope and open boundaries:** The general core and application settings are separate; profile selection and effects remain open.

**Related decisions:** M07, M10, M11. **Open detail records:** A04, A06, A09.

**Status: Approved.**

**Decision:** Application-specific settings will remain separate from the general IDS core. The same core can serve different applications with their own settings. A setting for one application will not change checks for other applications.

For example, an application's acceptance of HTML at /yorum may be expressed in its profile. This setting will not carry over to other applications; allowing HTML does not by itself exempt that field from every attack check.

**Rationale:** Keep a common detection engine while handling applications' different request structures and needs separately.

M07 approves manually defined profiles for Phase 1. The profile format and the effects of settings on alert decisions remain undecided.

<a id="m07"></a>
### 5.7. M07 — Initially use manually defined application profiles

**Implementation / verification status:** Profile loading and validation are not implemented.

**Scope and open boundaries:** Automatic learning from traffic is deferred; the file/interface format remains open.

**Related decisions:** M06, M11. **Open detail records:** A04, A09.

**Status: Approved.**

**Decision:** Phase 1 will allow manually defined profiles describing an application's expected request structure. Automatic profile learning from traffic is deferred to later stages.

For example, the profile may express that the q parameter at /arama is expected to contain text.

**Rationale:** Make it clear why each expectation is used in the initial stage and simplify investigation of false positives.

The profile-definition interface or file format has not been selected. This decision does not define the ML model's training method; it concerns how application expectations are specified.

<a id="m08"></a>
### 5.8. M08 — Extensibility of HTTP scope and support for other protocols

**Implementation / verification status:** Product components are not implemented.

**Scope and open boundaries:** Phase 1 is HTTP-focused; integration interfaces for new protocol components remain open.

**Related decisions:** M01, M03, M17. **Open detail records:** A02, A03.

**Status: Approved.**

**Decision:** Phase 1 will remain HTTP-focused. The architecture will allow broader HTTP support and components for different protocols in the future.

HTTP-specific ingestion, parsing, and analysis will live in distinct components. Shared parts that coordinate analysis and process findings will not assume every protocol has fields such as an HTTP method or path. M03's request format will be the common format for HTTP components; new protocols may introduce their own data formats and analysis components.

**Rationale:** Reduce the need to rewrite the existing system when adding a protocol or HTTP capability.

New protocols' ingestion methods, checks, and any ML models will be designed and evaluated separately. A model trained for HTTP will not be assumed to work directly with other protocols.

No new protocol support will be implemented at this stage. Which protocols to add and how components connect technically will be decided later.

<a id="m09"></a>
### 5.9. M09 — Analyze copies and produce decisions quickly

**Implementation / verification status:** The live flow and performance measurements have not been implemented/performed.

**Scope and open boundaries:** The application does not wait for analysis decisions; numeric targets and overload behavior remain open.

**Related decisions:** M02, M05, M10. **Open detail records:** A01, A08.

**Status: Approved.**

**Decision:** In Phase 1, requests will reach the application without waiting for IDS analysis to finish. The IDS will analyze a supplied copy, producing a decision and, where appropriate, an alert.

**Performance requirement:** Even though analysis does not hold up the application, decisions and alerts must be produced quickly. Technology and architecture choices must account for analysis falling behind and alerts being delayed as traffic increases.

The proxy, copy transfer, parsing, rule checks, ML inference, and finding-combination mechanism will be assessed against this requirement. Performance will not be evaluated only through ML inference time.

Measurements to consider:

1. Time from the proxy receiving the request to the analysis decision and any alert, including transfer and any queue wait.
2. Slow-request latency in addition to the average; for example, the time within which 95% of requests complete (p95).
3. Requests analyzed per second and work accumulating under heavy traffic.
4. The proxy/copying overhead added to the protected application's response time, plus CPU and memory consumption.

**Rationale:** Avoid making the application wait for IDS decisions while producing detections early enough to be useful.

Numeric latency and capacity targets will be decided after selecting target hardware, traffic intensity, and request sizes. Technology choices will be supported by measurements under those conditions. Overload behavior, queue limits, and reporting of unanalyzed copies will be discussed separately; M05's incomplete-analysis principle will be preserved.

This decision applies to Phase 1 detection. Request waiting and blocking behavior will be reconsidered when moving to prevention.

<a id="m10"></a>
### 5.10. M10 — Decision mechanism based on layer scores

**Implementation / verification status:** The decision mechanism is not implemented.

**Scope and open boundaries:** Scores are evaluated together; scales, weights, and thresholds remain open.

**Related decisions:** M04, M05, M11. **Open detail records:** A03, A06, A07.

**Status: Approved.**

**Decision:** The decision mechanism will evaluate scores from all detection layers to produce alert decisions. Separate layer findings will be preserved under M04. The mechanism will meet M09's requirement for fast decision generation.

**Rationale:** Evaluate the results of rules, ML, and application checks together in the system's overall alert decision.

The meanings, scales, comparison method, weights, and alert thresholds for layer scores have not been chosen. Directly averaging scores has not been approved. The same numeric value may not represent the same confidence or attack probability across layers. Layers that cannot produce a score or complete inspection will be handled consistently with M05; missing results will not be interpreted as normal results.

<a id="m11"></a>
### 5.11. M11 — Separate sensitive-data analysis from recording

**Implementation / verification status:** Product logging/masking infrastructure is not implemented.

**Scope and open boundaries:** Actual values are analyzed; persistent records are protected; technical policy remains open.

**Related decisions:** M06, M07, M16. **Open detail records:** A04, A09.

**Status: Approved.**

**Decision:** The IDS will inspect the actual values of fields needed for analysis. Sensitive values will be masked or omitted when written to persistent records such as logs, alerts, and reports. Masking for recording will not alter the request delivered to the protected application.

Sensitive fields will not be exempt from security checks. For example, suspected SQLi in a password field can be evaluated using its actual value, while the record contains the field location, finding, and score but hides the password. Matched text snippets and error descriptions follow the same recording policy.

Common retention defaults will be supplemented by application-specific sensitive-field definitions. We will not rely only on detecting names such as password. Profiles may specify method, request path, and field location; for example, credentials.secret in the JSON body of POST /giris may be defined as sensitive.

Complete raw requests and all field values will not be recorded by default. Records will be limited to information explaining the analysis result, such as findings, scores, and field locations. Where content recording is necessary, recordable fields will be defined separately. This avoids automatically recording sensitive fields that have not been explicitly identified.

**Rationale:** Inspect sensitive content for attack detection without exposing it in persistent records.

The full field list, technical profile format, retention periods, and record access permissions will be decided separately. This is an architectural decision, not evidence that masking has been implemented.

<a id="m12"></a>
### 5.12. M12 — Go and Python responsibilities

**Implementation / verification status:** The Python pilot exists; the Go product core does not yet exist.

**Scope and open boundaries:** Go for the live core, Python for ML development; other product technologies remain open.

**Related decisions:** M13, M14, M15. **Open detail records:** A01, A08, A10, A11.

**Status: Approved; the application has not yet been developed.**

**Decision:** The live IDS core will be developed in Go. Python will be used for model training, evaluation, and deployment preparation. Live inference is not intended to depend on a separate Python service; the model will run through an inference runtime invoked by the Go application.

| Component | Responsibility |
| --- | --- |
| Go — data processing | Accept request copies, manage the work queue, parse HTTP, and construct the common request format |
| Go — feature extraction | Calculate the numeric features expected by the model |
| Go — detection layers | Implement our CRS-supporting rule engine, application-profile checks, and model invocation |
| Go — decisions and presentation | Combine layer findings, mask sensitive data, record alerts, and provide the management API |
| Python — ML development | Prepare training/evaluation data, train and evaluate models, and convert them into portable model files |
| Existing reverse proxy | Terminate TLS and transfer request copies under M02; proxy product not yet selected |

**Rationale:** Keep traffic processing and decision flow in Go, use Python's ML development tools, and reduce the need to transfer data between services for live inference.

M15 approves developing our own CRS-supporting Go rule engine, superseding the earlier candidacy of Coraza as the product engine. Coraza and CrowdSec architectures may be studied for learning and comparison. This decision does not select a dashboard technology, storage product, or decision-calculation method.

This language split alone does not guarantee speed. End-to-end time, including feature extraction and inference, will be measured under M09. Requests delivered to the application will not wait for IDS results; delayed or incomplete analysis under load will be visible under M05.

<a id="m13"></a>
### 5.13. M13 — Shared feature extraction for training and live use

**Implementation / verification status:** The current extractor is Python; migration to Go has not happened. Revised on 17 December 2026 (ML1, section 11.55): Python stays the reference that trains, and the Go engine follows it, held to it by the test vectors each model package carries; the Go extractor does not make the training table.

**Scope and open boundaries:** Training and live calculations will be identical; feature contract and version remain open.

**Related decisions:** M03, M12, M14, M16. **Open detail records:** A02, A07, A10.

**Status: Approved; migration from the existing Python pilot has not yet happened.**

**Decision:** Product feature extraction will be developed in Go. The same Go extractor will produce numeric tables from training data and convert live requests into model inputs. Python will train the model using that table; the same feature calculations will not be separately reimplemented in Python.

**Rationale:** Prevent discrepancies between training and live calculations. Feature names, ordering, types, byte/character length semantics, URL decoding, and repeated-parameter handling will be explicit. The feature-definition version will be tracked with the model. Source metadata will not be included in model input.

Feature extraction and model preprocessing are separate steps. Operations in the current pilot, such as retaining 18 of 21 features and checking invalid numeric values, will be preserved during model migration. Compatibility investigation will determine whether they run inside ONNX or on the Go side. Feature selection will not be relearned during live use; the selection fitted during training will be reused.

During migration to Go, features from the same requests will be compared with the existing Python calculations. Any intentional feature change will be treated as a new version with appropriate training/evaluation. Recording this decision has not changed the pilot code, model, or data split.

<a id="m14"></a>
### 5.14. M14 — Run the model from Go

**Implementation / verification status:** Architectural direction approved; candidate binding and pipeline conversion not verified. Revised on 17 December 2026 (ML1, section 11.55): a model runs as a package in a Go engine inside the IDS, and the programs stay static; ONNX Runtime becomes one possible later engine for a new kind of model, not the way every model runs.

**Scope and open boundaries:** ONNX Runtime is the chosen direction; yalue/onnxruntime_go is not a finalized dependency.

**Related decisions:** M12, M13. **Open detail records:** A08, A10.

**Status: Architectural direction approved; candidate library and existing pipeline compatibility not yet verified.**

**Decision:** Aim to convert the Python-trained model into ONNX and execute it through ONNX Runtime from the Go application. The concrete Go binding candidate is `github.com/yalue/onnxruntime_go`. A separate Python inference service will not be the default architecture.

```text
Training: Data → Go feature extractor → Numeric table → Python training → ONNX model
Live:     Request copy → Go feature extractor → ONNX Runtime → ML score
                                                                 ↓
                                             Go: combine layers → Decision → Alert
```

ONNX is a model file format; ONNX Runtime performs computation; `onnxruntime_go` allows Go code to call that runtime. This community library requires `cgo` and a suitable ONNX Runtime shared library. Removing Python from live inference does not mean deployment is a single Go file without additional libraries. The model will be loaded at startup and reused, not reloaded or trained for every request.

**Migration condition:** ONNX converter support exists for Random Forest, but Go will not directly open the current `pipeline.joblib`. Conversion compatibility, including custom preprocessing, input/output format, feature order, class mapping, and decision threshold, must be verified. Python and converted-model scores will be compared on identical inputs for numeric differences, with decisions checked especially around the threshold. This comparison will not be presented as a new model-effectiveness evaluation.

If compatibility cannot be achieved, this binding decision will be revisited based on the identified obstacle. Compatibility and performance are not already proven.

Technical sources: [onnxruntime_go and requirements](https://github.com/yalue/onnxruntime_go), [models supported by sklearn-onnx](https://onnx.ai/sklearn-onnx/supported.html), [scikit-learn model persistence guide](https://scikit-learn.org/stable/model_persistence.html).

These three decisions supersede the earlier Python-core and separate live Python inference-service proposals in `ids-development-plan-faze1.md`. That document was a discussion draft and has been deleted by the user; M12–M14 are the current reference for language responsibilities.

<a id="m15"></a>
### 5.15. M15 — Our own CRS-supporting rule engine

**Implementation / verification status:** Implemented for the request side of CRS on 16 October 2026: 456 of the 460 rules in the eighteen loaded CRS files are active, the 4 others are excluded with reasons, and loading fails on anything unsupported. Verified by all 5,072 convertible CRS regression tests of the request files and by comparison with Coraza (section 11.20). Response rules are not run, so this is not full CRS compatibility. (On 11 October 2026: 179 of 186 rules in seven files, 687 tests.)

**Scope and open boundaries:** Coraza is not the product engine; exact supported behavior and libraries remain open.

**Related decisions:** M16, M18, M19, M20. **Open detail records:** A02, A03, A11.

**Status: Approved; the engine is not yet developed and CRS compatibility is not verified.**

**Decision:** We will develop our own HTTP rule engine in Go for Phase 1. It will be designed to read and execute OWASP CRS rule files without translating each into a proprietary rule format. This supersedes the proposal to use Coraza as the product's rule engine.

**Rationale:** Manage HTTP processing and rule evaluation within our architecture, taking responsibility for the engine while using existing CRS rules.

CRS support is more than reading files or executing their regexes. We will support the required SecLang/SecRule syntax, field selection, transformation order, operators, processing phases, chained conditions, per-request variables, and score operations for the targeted CRS version. Specialized detection operations and matching libraries will be selected separately; developing our own engine does not mean writing every underlying library from scratch.

The engine's HTTP input contract will preserve information required by the rules. Initial parsing must not lose repeated parameters, encoded forms, or required body content. Parsing and rule-specific transformations will have clearly separated responsibilities. M16 makes this distinction concrete; the technical data structure has not been selected. Persistent records will continue to be masked under M11.

**Compatibility criteria:** M18 pins the target CRS version to 4.30.0. M19 defines the initial rule groups, and M20 selects PL1 as the initial sensitivity level; the exact active rule list and dependencies will be clarified separately. Required behavior will be verified using normal and attack examples, appropriate CRS tests, and comparisons with reference-engine results. Unsupported directives or operators will not be silently skipped; inability to execute a rule will be reported explicitly. Partial support will not be presented as full CRS compatibility.

Phase 1 retains its SQLi, request-borne XSS, and path traversal scope. The engine produces rule findings and scores, which are evaluated with ML and profile results under M04 and M10. A CRS score is not directly treated as an ML probability. Under M09, analysis uses request copies; blocking actions in CRS rules do not authorize blocking the protected application's requests in Phase 1.

This decision increases the engine's scope; the development sequence and compatibility test plan will be prepared separately. Only the architectural choice is recorded here.

Technical sources: [OWASP CRS overview](https://coreruleset.org/docs/), [CRS rule files](https://github.com/coreruleset/coreruleset/tree/main/rules).

<a id="m16"></a>
### 5.16. M16 — Received content, parsed view, and analysis status

**Implementation / verification status:** The product data structure is not implemented.

**Scope and open boundaries:** Received content, parsed views, and analysis status are separate; representations remain open.

**Related decisions:** M03, M05, M11, M17. **Open detail records:** A02, A03.

**Status: Approved; the data structure is not yet implemented.**

**Decision:** Common HTTP request data will carry three distinct information groups:

| Information group | Content and responsibility |
| --- | --- |
| Received content | Method, encoded request target, header values, and body bytes received from the proxy or offline source before IDS transformations |
| Parsed view | Fields extracted from the path, query, cookies, and supported body formats, with access preserving value origins and necessary structural information |
| Analysis status | Inspection coverage information, including whether content was received completely, size-limit truncation, unsupported content, and parsing errors |

1. The parsed view will be produced without overwriting received content. Content supplied by the proxy will not be treated as a byte-for-byte copy of network packets; proxy changes will be examined during integration.
2. Repeated header and parameter values will not be reduced to one value. For example, both values in `q=kitap&q=kalem` will be preserved. Detailed representations of nested JSON fields, types, and duplicate keys will be defined separately; information will not be silently discarded.
3. Encoded content and decoded values will be distinguished. For example, the received query `q=merhaba%20dunya` may be preserved while the parsed view contains `merhaba dunya`. Which decoding happens at each stage will be explicit.
4. Rule-specific transformations will not change shared request data. One rule's lowercasing or additional decoding will not change the starting data for other rules or ML. CRS per-request variable and score updates will be kept in separate execution state.
5. Empty or absent fields will be distinguished from unreadable ones. For example, if the body was fully received but JSON parsing failed, checks that can use the available received content may continue. M05 will report that checks requiring JSON fields could not complete.
6. The CRS engine, ML feature extractor, and profile checks will use the representation they need. M13 will define which representation each ML feature uses, consistently across training and live use.
7. Shared data may be read-only; each layer need not receive a separate copy of the entire request. Data will be retained only for the lifetime needed for analysis. Body-size and inspection-time limits will apply; numeric limits will be chosen separately. Truncated content will not be presented as fully received.
8. Access to actual content during analysis does not mean writing it to persistent records. M11's masking and retention policy remains applicable.

**Rationale:** Prevent early data loss, layers changing each other's inputs, and incomplete analysis being interpreted as normal results; allow reuse of shared parsed fields.

This decision does not require every layer to finish all parsing in a single pass or use the same transformed value. M17 defines content scope. Go structs, field-access APIs, and memory-management details will be defined in subsequent technical design.

<a id="m17"></a>
### 5.17. M17 — Phase 1 HTTP content scope

**Implementation / verification status:** Implemented in the rule layer on 11 October 2026 for path, query, headers, cookies, form-urlencoded, JSON, multipart text fields and file names, and XML text and attributes. `text/plain` bodies are not yet read as text and are reported as not inspected. The ML pilot extractor has narrower coverage.

**Scope and open boundaries:** Content types are defined; parser behavior and limits remain open.

**Related decisions:** M03, M05, M16. **Open detail records:** A02, A08, A11.

**Status: Approved; amended on 11 October 2026 for XML. Form-urlencoded bodies are implemented; the rest is not.**

**Amendment of 11 October 2026:** XML moved from deferred to inspected, in a minimal form. Reasons recorded when the user decided it: 49 of the 687 CRS regression tests of the PL1 rules in scope carry their payload in an XML body; those rules address XML only as "all text" (`XML:/*`) and "all attribute values" (`XML://@*`), which needs no XPath engine; Go's standard XML reader does not load external entities; and leaving XML unread gives a simple way around the rules. An XML body that cannot be read is reported as not inspected (M05).

**Decision:** The initial release's inspection scope will be:

| Request section / content | Phase 1 scope |
| --- | --- |
| Method, path, and query parameters | Inspect; preserve repeated values |
| Headers and cookies | Inspect; mask or omit sensitive values in persistent records under M11 |
| `application/x-www-form-urlencoded` | Parse and inspect form fields |
| `application/json` | Inspect fields, including nested objects and arrays |
| `multipart/form-data` | Inspect text fields, file names, and file metadata |
| File contents within multipart | Do not analyze in the first release; report as outside scope |
| `text/plain` | Inspect as text without splitting into structured fields |
| XML | Inspect the text and attribute values of XML bodies (amended 11 October 2026; originally deferred). XPath beyond "all text" and "all attributes", DTD processing, and schemas stay deferred |
| Compressed request bodies | Defer decompression; undecoded bodies are not considered inspected |
| WebSocket messages and response bodies | Outside the initial release scope |

**Rationale:** Cover request formats used by web applications, such as forms, JSON, and multipart, while treating content requiring additional parsers and resource management as separate development steps.

An unsupported body will not cause inspection of other available request sections to be abandoned. For example, path, query, and header checks may continue even if an XML body cannot be structurally inspected. Results will identify inspected and uninspectable sections; this alone is not an attack alert. Supported content that is incomplete due to parsing errors or limits will also be reported under M05 and M16.

This table defines system content scope; it does not establish that every ML model has been validated on every content type. Each layer's inspection coverage will be tracked separately. CRS compatibility will also be defined with this HTTP scope in mind; checks requiring XML or response data will not be reported as having run.

Size limits, charset/character-encoding behavior, detailed JSON field representation, the full multipart file-metadata list, MIME variants, and invalid/missing Content-Type behavior remain undecided. This decision alone does not settle them.

<a id="m18"></a>
### 5.18. M18 — Pin the CRS version

**Implementation / verification status:** Version sources exist; engine integration is not verified.

**Scope and open boundaries:** Target v4.30.0; upgrade validation and the active list remain open.

**Related decisions:** M15, M19, M20. **Open detail records:** A11.

**Status: Approved; version selected, engine compatibility not yet verified.**

**Decision:** The initial compatibility target for our Go rule engine is **OWASP CRS 4.30.0**. Rule behavior, required engine capabilities, and compatibility tests will be defined against this version. The published `v4.30.0` tag will be the reference, not the changing `main` branch or a dependency that automatically follows the latest release.

**Rationale:** Use identical rule content during development and testing, reproduce errors, and compare engine behavior against a specific reference.

When moving to a new CRS version, changes and compatibility tests will be reviewed and the target version updated deliberately. Pinning does not mean ignoring future security fixes.

This decision does not mean every CRS rule is enabled or supported in Phase 1. M19 defines initial rule groups, and M20 selects PL1. The exact list, configuration and processing dependencies, and test coverage will be clarified separately. M17's HTTP content scope remains applicable. Downloading the source archive also does not mean engine integration is complete.

Reference: [OWASP CRS v4.30.0 release](https://github.com/coreruleset/coreruleset/releases/tag/v4.30.0).

<a id="m19"></a>
### 5.19. M19 — Initial rule groups and expansion direction

**Amendment of 12 October 2026 (K6, section 11.16):** the rule part supports all request rule groups of CRS 4.30.0, not only SQLi, XSS, and path traversal: method and protocol enforcement, protocol attacks, multipart, scanners, remote file inclusion, command execution, PHP, generic attacks, session fixation, and Java. Response rules (files 950–980) are not part of this amendment; they wait for the proxy decision (K8, A01). The product goals of section 3.1 are unchanged; the extra groups are detection the engine runs, not new commitments about detection quality.

**Implementation / verification status:** Implemented on 16 October 2026 (sections 11.16 to 11.20): all 16 request rule files with detection rules run, 456 of the 460 rules of the product configuration are active, and all 5,072 convertible CRS regression tests of those files pass with the CRS test setup. Results agree with Coraza v3.8.1 on 6,372 requests, apart from explained classes. Before the amendment: on 11 October 2026 the 51 PL1 rules of files 930, 941, and 942 ran.

**Scope and open boundaries:** all request rule groups (amended). Response rule groups are open.

**Related decisions:** M15, M17, M18, M20. **Open detail records:** A11.

**Status: Approved, amended on 12 October 2026, implemented for the request side.** The text below is the original decision.

**Decision:** CRS 4.30.0 engine development will start with support for executing SQLi, request-borne XSS, and path traversal rules, including the common setup and execution operations they require. Expansion toward the full CRS scope is a later goal; full compatibility is neither achieved nor committed for Phase 1.

| Initial target | Starting source within CRS |
| --- | --- |
| SQLi | `rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf` |
| XSS | `rules/REQUEST-941-APPLICATION-ATTACK-XSS.conf` |
| Path traversal | Relevant rules in `rules/REQUEST-930-APPLICATION-ATTACK-LFI.conf`; starting references 930100 and 930110 |

The 930 file is named for LFI (Local File Inclusion); its path traversal rules appear under `Directory Traversal Attacks`. The same file also contains operating-system and restricted-file access checks. Choosing this file as a study source does not include all its detections in the initial scope.

CRS rules will not be rewritten as individual Go functions. The engine will execute field selection, transformations, matching, and actions described by the selected rules. Original CRS sources will be preserved; loaded files and active rules will be tracked through configuration. The exact rule-ID list will be built from M20's PL1 scope and dependency inspection.

Required initialization settings, score variables, phase and skip controls, chained conditions, and any auxiliary data files will be evaluated together. Extracting detection rules while omitting their dependencies is not a correct implementation. M15's compatibility verification and explicit reporting of unsupported operations remain applicable.

**Rationale:** Follow a development sequence matching the initial product's attack scope and reuse common engine capabilities for later CRS groups.

M17's HTTP content scope applies. XML, response bodies, and other deferred content will be addressed separately when expanding CRS compatibility. This decision does not retrain the existing ML model or change the existing data split.

<a id="m20"></a>
### 5.20. M20 — Initially PL1, with expansion to higher levels

**Amendment of 12 October 2026 (K7, section 11.16):** all four paranoia levels are supported. The level is chosen with `paranoia_level` in the configuration (or `-paranoia-level` of `ids-offline`); the default is 1. Any value other than 1 to 4 stops the start with an error, which fulfils point 1 below. A higher level includes the lower ones, as point 3 says. Points 2 and 4 stand: higher levels flag more normal requests, and the pilot records show how much (section 11.20); the level is not a phase, severity, or threshold.

**Implementation / verification status:** Implemented on 16 October 2026 for all request rule files. The CRS tests run at level 4, as the CRS project runs them, and again at levels 1 to 3, where a rule above the level never matches.

**Scope and open boundaries:** levels 1 to 4 (amended). Which level a deployment should use is a question for the profile work (K10): at levels 2 and above the old CSIC data is flagged heavily.

**Related decisions:** M15, M18, M19. **Open detail records:** A11.

**Status: Approved, amended on 12 October 2026, implemented.** The text below is the original decision.

**Decision:** Initially target only **PL1** for CRS 4.30.0. This applies to M19's SQLi, request-borne XSS, and path traversal scope; it does not mean supporting every CRS PL1 rule. Common setup, variables, scoring, and execution controls required by the selected rules will also be supported.

1. PL2, PL3, and PL4 rules will not be active in the first release. Configuring an unsupported level will produce an explicit error; partial results will not be presented as if the higher level were working.
2. **PL2, PL3, and PL4 support** will be expansion goals as development progresses. Each transition will evaluate required engine behavior, compatibility tests, false positive effects on normal traffic, and performance. Higher levels are not completion requirements for the first release.
3. PL selection will be configured; a rule match will not automatically raise the level. Once higher levels are supported, the selected level will include lower-level rules within the supported scope.
4. PL is not a rule's execution phase (`phase`), severity, or alert threshold. Phase ordering and flow controls such as `skipAfter` will be preserved; extracting file lines based only on PL tags is insufficient.

**Rationale:** Limit initial engine development and verification scope, and evaluate higher levels' additional detections and false positive effects in a controlled way. PL1 does not guarantee zero false positives or detection of every attack.

This decision concerns CRS rule sensitivity levels only; it does not change the scope of the ML or application-profile layers. Exact active rule IDs and dependencies will be defined separately.

<a id="m21"></a>
### 5.21. M21 — Rules prepared at startup, separate execution state per request

**Implementation / verification status:** Implemented in `internal/engine` on 11 October 2026: `Load` prepares a read-only `RuleSet`; `Evaluate` creates a separate state for each request. Verified by `TestCRSRequestsDoNotShareState`, which alternates attack and normal requests in sequence and in eight goroutines under `go test -race` (section 11.9).

**Scope and open boundaries:** Shared read-only prepared rules and per-request state; worker counts, parallel execution of layers, and reloading without restart remain open.

**Related decisions:** M15, M16, M18. **Open detail records:** A08, A11.

**Status: Approved on 5 October 2026.**

**Decision:** Rule files are read, validated, and prepared once when the application starts. Every request uses those prepared rules without changing them. Each request's variables (`TX`), matches, and scores belong to its own execution state, which is created for that request and discarded afterwards.

For example, the regex of rule 930110 is compiled once at startup. Request A's match raises the anomaly score in A's state only; request B starts from its own empty state and is unaffected.

**Rationale:** Avoid repeating file reading and regex compilation for every request; prevent concurrent requests from overwriting each other's scores; and make an invalid or unsupported rule stop startup with an explicit report instead of surfacing later during a request (M15).

This decision does not select worker counts, parallel execution of all layers, or hot reloading. Those remain in A08.

<a id="acik"></a>
## 6. Open decisions — A01–A11

**11 main topics do not mean 11 individual approvals.** Each record contains multiple subdecisions. These are tracking IDs for open work, separate from the M decision numbering. When part of a topic is settled, its remaining questions stay visible. The timings below are a proposed dependency order, not newly approved architecture.

<a id="a01"></a>
### 6.1. A01 — Proxy, TLS, and copy transfer

**Status:** Partly decided on 26 October 2026, decisions T1–T12 (section 11.27), built following [docs/live/development-plan-proxy.md](live/development-plan-proxy.md) and measured in a lab on 18 November 2026 (section 11.28). In short: Caddy with our own Go copier module; copies over a two-way Unix socket in our own frame format; request bodies copied while they stream, up to 12.5 MB; responses copied for text types up to 512 KB; the client IP only from Caddy; the application named in the Caddy configuration; bounded queues whose drops are counted; fail-open with gap records; Caddy terminates TLS, and keys never reach the IDS. Still open: the details of the second input, Nginx `mirror`; the Nginx module and its language (C or Rust); a TCP option with TLS and authentication; records from several machines.

**Known / approved basis:** M02 and M09 approve an existing reverse proxy, TLS termination, and request-copy analysis that does not hold up the application.

**Questions to answer:** Which proxy? Which protocol/API transfers the copy? How will body integrity, buffering, and large/slow uploads be handled? How will proxy-to-application TLS and certificate management be configured? What happens if the IDS is unavailable?

**Dependencies:** M01/M02/M09; considered together with A02, A08, and A09.

**Needed when:** Before live-traffic integration; selecting the proxy product is not required to start the first offline engine.

<a id="a02"></a>
### 6.2. A02 — HTTP data contract and parsing

**Status:** Open.

**Known / approved basis:** M03, M16, and M17 define basic fields, three information groups, preservation of repeated values, and product content scope.

**Questions to answer:** What are the Go data types and field-access interfaces? How are raw URI and decoded path/parameters distinguished? How are repeated headers, query/body placement, JSON types, and duplicate keys represented? How are charsets, MIME variants, invalid/missing Content-Type, malformed encoding, HTTP versions/methods, and size limits handled? What is the full multipart file-metadata list?

**Dependencies:** M03/M05/M16/M17; A03, A08, A10, and A11.

**Needed when:** The minimum contract for the first engine's selected fields before coding; full content details before implementing each relevant parser.

<a id="a03"></a>
### 6.3. A03 — Layer responsibilities and common result contract

**Status:** Open.

**Known / approved basis:** M04: separate findings; M05: visibility of incomplete analysis; M10: combined decisions.

**Questions to answer:** What exactly are each layer's inputs and responsibilities? How are findings, field locations, rule/model versions, scores, errors, and coverage carried? How are no match, not executed, and partial analysis distinguished? How will engine-library, CLI, or service output be presented?

**Dependencies:** M04/M05/M10/M11; A02, A04, A06, A09, and A11.

**Needed when:** The first rule engine's minimum output contract before starting; the combined layer contract before integration.

<a id="a04"></a>
### 6.4. A04 — Manually defined application profiles

**Status:** Decided by the user on 25 October 2026, decisions F1–F11 (section 11.25), and built the same day following [docs/engine/development-plan-profiles.md](engine/development-plan-profiles.md) (section 11.26); the profile contract is [docs/engine/profile-format.md](engine/profile-format.md). Learned profiles stay for a later step. In short: JSON profiles read strictly with the standard library; one file per application, chosen by the application that receives the request (host and path prefix offline, the proxy route later), never by a client header; an allow list of endpoints, parameters, cookies and headers; per-application rule exceptions applied per request on one shared rule set; a paranoia level per application; a broken profile stops the start, a missing one means CRS only.

**Known / approved basis:** M06/M07: application settings are separate; no automatic traffic learning initially. M11: profiles may identify sensitive fields.

**Questions to answer:** What are the profile file/interface and validation rules? How are path, method, and field selectors expressed? How are expected types and fields defined? Which profile belongs to which application? What result does an incorrect or missing profile produce? How do profile exceptions interact with attack checks?

**Dependencies:** M06/M07/M11; A02, A03, A06, and A09.

**Needed when:** Before developing the profile layer and application-specific settings; not a blocker for the first isolated rule demo.

<a id="a05"></a>
### 6.5. A05 — ML approach and the role of anomaly detection

**Status:** Partly decided on 17 December 2026 (ML2, section 11.55): the product's first model is Lorica's main system, `baseline-v6` (a supervised logistic regression per field) with its sensitive-path and deserialization rules. Anomaly detection and learned profiles stay open.

**Known / approved basis:** The current pilot is a supervised Random Forest; the final model is not selected. Automatic profile learning from traffic is a different question from an unsupervised model approach.

**Questions to answer:** Which attacks/inputs will the initial product ML layer target? How will supervised classification be used? Will an unsupervised anomaly model be a separate experiment or a later stage? How will transfer to an unfamiliar application be measured? How will model updates and version selection be managed?

**Dependencies:** M04/M07/M12/M13/M14; A07 and A10.

**Needed when:** Before developing a new product model and integrating ML into the product; not required for the first rule engine.

<a id="a06"></a>
### 6.6. A06 — Score combination and alert policy

**Status:** Partly decided on 17 December 2026 (ML3, ML5, ML8, section 11.55): either layer makes an alert; every record says which layers found something (`found_by`); ML has a mode per application (`off`, `monitor`, `alert`; `monitor` by default), the model's threshold or an application's own, and exceptions per field. A combined score waits for labelled data (A07).

**Known / approved basis:** M10: layer scores will be evaluated by the decision mechanism; direct averaging, weights, and thresholds have not been selected.

**Questions to answer:** What does each score represent? How will rule severity and CRS totals relate to the ML score? How is the same pattern found by multiple layers evaluated? How do missing results and profile exceptions affect decisions? Which data will be used to choose thresholds, and how will false positives be investigated?

**Dependencies:** M04/M05/M10; A03, A04, A07, and A10.

**Needed when:** Before developing the combined alert mechanism. Rule scores from the first engine do not replace this final policy.

<a id="a07"></a>
### 6.7. A07 — Data, evaluation, and success criteria

**Status:** Open.

**Known / approved basis:** The existing 1,000 records form a pilot; the test has been observed. There are no numeric product-success targets.

**Questions to answer:** Where will new labeled data come from? How will normal application traffic and selected attacks be represented? How will cross-application evaluation be set up? How will training/validation/final splits and leakage through repetition be managed? What acceptance limits measure layer and system success? How will ML experiments and rule compatibility be reported separately?

**Dependencies:** M04/M09/M10/M13/M15; A05, A06, A08, and A11.

**Needed when:** Limited first-engine acceptance examples before starting; a broader evaluation setup before product-effectiveness claims or a new ML experiment.

<a id="a08"></a>
### 6.8. A08 — Performance, resource limits, and overload

**Status:** Open.

**Known / approved basis:** M09: copy-based analysis and fast results; latency including queues, throughput, p95, and resource use will be evaluated.

**Questions to answer:** What are the target hardware, traffic, and request sizes? What are the latency and capacity targets? How are queues, worker count, concurrency, memory, and analysis-time limits defined? How are lost copies or incomplete analysis reported under load? What are startup/shutdown and configuration-change behaviors?

**Dependencies:** M05/M09/M12; A01, A02, A10, and A11.

**Needed when:** The first engine's execution arrangement and necessary basic limits at the start; load/capacity policy before live integration.

<a id="a09"></a>
### 6.9. A09 — Sensitive data, records, access, and retention

**Status:** Partly decided; the decided part is built. Records, alerts, and the dashboard: decisions R1–R7 and V1–V7 of 23 October 2026 (section 11.22), implemented the same day (section 11.23); the record format is in `docs/records/records-format.md`. Still open: sensitive fields per application (with A04), how long marks keep a client address (C6 of the marks plan), and what a block record contains (with K4). Roles were decided on 20 November 2026 (G3, section 11.31): viewer, analyst and admin.

**Known / approved basis:** M11: actual content is analyzed; recorded values are masked or omitted; no complete raw-request recording by default.

**Questions to answer:** Which fields and locations are sensitive? How are finding/snippet/error records protected? How do proxy logs and temporary files follow the policy? What are the record schema, storage, retention periods, and access permissions? What will the alert API/dashboard expose?

**Dependencies:** M06/M07/M11; A01, A03, A04, and A08.

**Needed when:** First-engine output must comply with M11 from the start; detailed policy before persistent recording, management interfaces, and live integration.

<a id="a10"></a>
### 6.10. A10 — Feature contract and ONNX migration

**Status:** Partly decided on 17 December 2026 (ML1, ML9, section 11.55): a model is a package (`model.json`, its files, test vectors made in Python) run by a Go engine; the package's manifest is the feature contract; the first engine is `ngram-logreg`. ONNX is not used now.

**Known / approved basis:** M12–M14 approve shared Go feature extraction, Python training, and the ONNX Runtime direction; the binding library is a candidate and compatibility is unverified.

**Questions to answer:** What are the feature names, ordering, types, and raw/decoded sources? What do byte/character lengths and repetitions mean? Will the finite guard and training-fitted 21→18 selection run inside ONNX or Go? How will model/feature versions be matched? What are the cgo/native dependency versions and target platforms? How will score-difference tolerance and equivalence around thresholds be tested?

**Dependencies:** M03/M12/M13/M14/M16; A02, A05, A07, and A08.

**Needed when:** Before implementing the Go feature extractor and migrated model; not required for the first rule engine.

<a id="a11"></a>
### 6.11. A11 — CRS scope, SecLang support, and compatibility

**Status:** Open.

**Known / approved basis:** M15/M18–M20: our own engine, CRS 4.30.0, SQLi/XSS/path traversal, and PL1. Exact active rule IDs have not been chosen.

**Questions to answer:** Which rule or rules will run first? What are their load order, setup/control rules, and auxiliary file dependencies? Which SecLang selectors, operators, transformations, actions, macros, chains, and phase/skipAfter behaviors are needed? How will regex and specialized detection libraries be chosen? How will targets outside M17's scope be reported? Which CRS regression tests and reference engine/version will be used?

**Dependencies:** M03/M05/M15/M16/M17/M18/M19/M20; A02, A03, A07, and A08.

**Needed when:** First-rule selection and minimum behavior before starting; expand the list and tests incrementally across SQLi/XSS/path traversal.

**Resolved on 5 October 2026 (first engine only):** The first rules are 930100 and 930110, loaded from the original files together with their dependencies: `crs-setup.conf.example`, `REQUEST-901-INITIALIZATION.conf`, the PL gates in `REQUEST-930-APPLICATION-ATTACK-LFI.conf`, and `REQUEST-949-BLOCKING-EVALUATION.conf`. Rules in those files that the first engine does not execute are listed as excluded with a reason; they are not skipped silently. Whether 930120/930130/930140 belong to the path traversal scope, the regex and libinjection library choices, and the reference engine remain open.

### 6.12. Unselected technologies from the previous draft

| Candidate in the old draft | Current interpretation | Tracking |
| --- | --- | --- |
| Python core, FastAPI/Uvicorn, Python workers | Superseded as the current architecture by the Go product-core decision; live Python inference service is not the default | M12–M14; A03/A08/A10 |
| Coraza as the product engine | Superseded by our own SecLang engine in M15; may be a learning/reference source | M15; A11 |
| NGINX | Existing-proxy requirement approved; NGINX itself not selected | A01 |
| YAML/Pydantic profiles | Replaced: profiles are JSON, read and validated with Go's standard library (F1, 25 October 2026) | A04 |
| SQLite | Not selected. Records are stored as JSON Lines files first (R3, 23 October 2026); a database may follow later | A09 |
| CLI/API, Jinja2, or another dashboard | Replaced: the dashboard is written in Go with the standard library (V3, 23 October 2026) | A03/A09 |
| Docker Compose, a single Linux machine | Earlier draft proposal/assumption, not an approved deployment standard or platform decision | A01/A08/A10 |
| HTTPX, Locust, or other test tools | Product-testing candidates, separate from existing Python experiment tests; product test tools not selected | A07/A08/A11 |

### 6.13. Topics identified during review, not yet discussed

These are not newly approved requirements. They are questions linked to open topics so they are not forgotten when implementation begins:

1. **Trust boundary — A01/A04/A09:** Who can access the copy-ingestion service? How will application/profile identity come from the trusted integration, and how will a client be prevented from selecting another profile through a header? *Profile part decided on 25 October 2026 (F3):* the profile follows the application that receives the request (the proxy's route; offline the Host and a path prefix), and no client header is ever read for it. *Access decided for the Caddy integration on 26 October 2026 (T2, T6):* the copies arrive over a Unix socket whose file permissions admit only the proxy's user, and the application's name comes from the Caddy configuration. A TCP option, for an IDS on another machine, will need TLS and authentication of its own; not decided.
2. **Rule and configuration lifecycle — A08/A11:** What happens if startup validation fails? Will changes initially require a restart, or is later reloading needed? Remote rule loading from users must not be assumed to exist.
3. **Incompatible component versions — A03/A10:** How will the system report mismatches between model, feature-definition, and configuration versions?
4. **Deployment and operations — A01/A08/A09/A10:** What are the target OS/architecture, native ONNX dependency, installation format, health/capacity indicators, and access-management approach? On 26 October 2026 the user raised an installer, plus setup from the dashboard (section 6.15, I3). Two further questions came out of the proxy discussion: how records of several proxy machines are gathered, and how a block list (K4) is shared between them. Coraza leaves the first to a central log system and has no answer to the second.
5. **Open-source release — A11 and deployment preparation:** Review the project license and CRS/underlying-library notice and distribution requirements before publication; this document does not select a license.

### 6.14. Retained evaluation proposal — not yet approved

1. **Success measurement:** Build on the user's proposal to evaluate individual layers and final decisions. In addition to overall accuracy, measure attack recall, false positive rate on normal traffic, precision of generated alerts, analysis coverage, and latency. Evaluate each layer within its responsibilities and attack scope. On the same evaluation data, inspect separate layer results, the combined result, and the difference when a layer is removed. Numeric success targets have not been defined.

This proposal will be discussed under A07 and A06; its inclusion here does not approve a numeric acceptance threshold or evaluation policy.

<a id="fikirler"></a>
### 6.15. Ideas from the user — 16 and 26 October 2026

The user added these ideas to the plan, I1 and I2 on 16 October 2026 and I3 on 26 October 2026. They are recorded so that they are not forgotten; apart from what is marked as decided, none of their details is decided.

**I1 — An MCP server for the IDS.** An MCP (Model Context Protocol) server through which an AI assistant can work with the IDS: configure it and correct false positives. On 23 October 2026 the user confirmed that this is one server for both tasks.

1. **Timing, as the user stated it:** after a dashboard exists and the IDS is usable. Since 23 October 2026 the dashboard is built together with records and alerts (section 11.22). The exact place of I1 in the order is not decided. On 9 December 2026 the user asked for its plan, and approved its decisions MC1–MC10 (section 11.53); the questions below are answered there.
2. **What it might do:** read the state (records, alerts, rule statuses), and change the configuration: paranoia level, rule exclusions, application profiles, and, once prevention exists (K4), its settings.
3. **Questions to answer before building it:**
   - Which actions only read, and which change something.
   - Whether every change needs a person's approval before it takes effect. A change the AI makes on its own could switch off a rule that stops a real attack.
   - How a change is checked, recorded, and undone. A changed configuration should pass the same startup validation (M15) and be stored as a new version.
   - What the AI may see. M11 keeps request content out of records; the MCP must not become a way around that.
   - Who may connect to it (trust boundary, section 6.13, item 1), and whether the AI model runs locally, as the project proposal suggests for the AI-supported decision component, or as a remote service.
   - Technology: not chosen.
4. **Related records:** A03, A04, A06, A09; section 6.13, items 1 and 2.

**I2 — Correct the false positives found on the CSIC 2010 records.** These were measured on the 500 normal records (main plan sections 11.18–11.20):

| Level | Rule | Cause | Flagged normal records | Possible correction |
| --- | --- | --- | --- | --- |
| 1 | 920250 | The application sends Latin-1 text, which is not valid UTF-8 | 96 | CRS setting `tx.crs_validate_utf8_encoding=0` (`crs-setup.conf.example`, about line 912); measured with it: 0 normal, 116 anomalous flagged at level 1 |
| 2 | 920451 | Every record carries an `Accept-Charset` header | 500 | CRS setting `tx.restricted_headers_extended` (rule 900255 in `crs-setup.conf.example`) |
| 2 | 932200, 932236, 932240 | Command-execution patterns in normal values | 18 (measured before the protocol rules) | To be examined |
| 3 | 932350 | Parameters named `pwd` and `id`, which are also Unix commands | 221 (measured before the protocol rules) | An exception for these parameters of this application |

1. **Decided by the user on 25 October 2026 (F10):** they are corrected by hand now, with the profile work. The CSIC profile is the first profile and its test. It is written from the training normal records only (301) and measured on the validation and test records; 932200, 932236 and 932240 are examined first.
2. **A condition for either way:** once the rules are adjusted to the CSIC normal records, those records no longer measure false positives independently, in the same way as the already observed ML test set (section 2.1, item 5). Measuring the false-positive rate afterwards needs other normal traffic (A07).
3. **Done on 25 October 2026** ([docs/engine/development-plan-profiles.md](engine/development-plan-profiles.md), notes 17–18). `profiles/csic-shop.json` and `configs/csic-shop.json`, written from the 301 training normal records, run the shop at level 2. They have three exceptions accepted by the user: `crs_validate_utf8_encoding` = 0, `restricted_headers_extended` = "", and 932350 skipping the parameter names `pwd` and `id`. 932200, 932236 and 932240 were examined and kept. On the test records, false alarms went from 30 of 100 (rules alone, level 1) to 3 of 100. The rules flag 30 of 99 anomalous records, and 74 of 99 are flagged by the rules or have a profile finding. Coraza gives the same results with the exceptions written in SecLang. Training was tuned; validation and test were measured once.

**I3 — An installer, and setup from the dashboard.** Raised by the user on 26 October 2026, during the proxy decisions: once everything is done, setting the parts up should be an installation process together with the web dashboard. To be discussed; nothing is decided.

1. **Timing, as the user stated it:** after everything else is done.
2. **Two parts, as discussed:**
   - an installer for the one-time work that needs administrator rights: installing the programs (with a ready-built Caddy that already contains the copier), a system user, the socket folder and its permissions, the services that start the programs, the first admin password;
   - setup pages in the dashboard for ongoing changes: applications and their profiles, levels and exceptions, which Caddy sites are copied, and later alert and blocking settings. Caddy's admin API loads a new configuration without downtime and rolls back a configuration that fails.
3. **Questions to answer before building it:** a dashboard that changes the proxy controls all the traffic, so it needs roles and permissions (A09), a change history, a confirmation before a change takes effect, and Caddy's admin API on a permission-protected Unix socket (Caddy's documentation warns that an exposed admin endpoint lets anyone control the server). The dashboard is read-only today by decision V2.
4. **Related:** A09, I1 (an MCP server would change the same settings), section 6.13 item 4; whether the commands become one `ids` program at that stage (the proxy step kept the name `ids-offline` on 19 November 2026).
5. **The installer decided and done, 7 December 2026** (sections 11.47 and 11.48): an install script with a release archive, the standard places, a system user per program, systemd units, our Caddy build when the machine has none, the first admin printed once, and the user's lab-site setup imported; the programs keep their names (Z10). The setup pages wait.

<a id="ilk-motor"></a>
## 7. Proposed starting decisions for the first engine

**Status on 5 October 2026:** Items 1 and 2 are decided (M21; first rules in A11). Items 3 and 4 were accepted as working proposals for the first engine only, as described in section 7.4; they do not settle A02, A03, or A07 for the product.

| Order | Decision to discuss | Required decision output | Related open topics |
| --- | --- | --- | --- |
| 1 | M21 (approved): engine startup and per-request execution arrangement | Boundary between shared prepared rules and per-request working state | A08/A11; consistent with M16 |
| 2 | First real CRS rule/rule set | Exact rule IDs and required SecLang/setup/data-file list | A11 |
| 3 | Minimum input/output contract | Supported HTTP fields and representation of findings, scores, errors, and incomplete analysis | A02/A03/A09 |
| 4 | First-engine acceptance criteria | Normal/attack examples, expected behavior, and reference comparison | A07/A11; necessary basic performance limits in A08 |

### 7.1. M21 — approved on 5 October 2026

The decision record is [M21](#m21). The original proposal text is kept below for context.

Read, validate, and prepare rules when the application starts. Each request should use those prepared rules, while its variables, matches, and scores belong to its own execution state.

Rationale: Reduce repeated file reading/preparation per request and prevent concurrent requests' results from mixing. For example, request A's SQLi finding and score increase must not carry over to request B.

M16 already approves preventing transformations from interfering through shared input and separating CRS per-request state. M21 additionally approves startup preparation and shared rules. It does not select worker counts, parallel execution of all layers, or hot reloading.

### 7.2. Boundary around the first rule

930100 and 930110 are starting references in M19. An educational demo exists for 930110; that does not finalize it as the first rule to implement. Examples such as 930120/930121 from the PL demo are not automatically included in the initial product scope either.

### 7.3. Interpreting the transition to coding

These four topics are the proposed minimum decision group for a first working offline rule engine. Technical inspection may uncover further dependencies or obstacles; four approvals do not guarantee that all product decisions are settled. At this stage, the user expects the necessary open choices to be discussed before coding begins.

Example first-engine flow: **prepared HTTP example → selected real CRS rule → finding/score/analysis status**. Proxy/TLS, ML, and profile integration may follow later; they are not removed from the Phase 1 product goal. Subsequent work order will be clarified as the relevant decisions are discussed.

### 7.4. First-engine development order and status

Agreed on 5 October 2026. Working mode: the assistant writes one small package at a time with tests and an explanation; the user reviews before the next step. Standard library only; no third-party dependency.

| Step | Package | Content | Status |
| --- | --- | --- | --- |
| 0 | — | `go.mod`, document links, M21 and first-rule records | Done 5 October 2026 |
| 1 | `internal/seclang` | Parse the original CRS files into a rule syntax tree | Done 5 October 2026; see `go test ./internal/seclang/` |
| 2 | `internal/httpmodel`, `internal/offline` | Common request (M03/M16) and JSON example input | Done 11 October 2026; see `go test ./internal/httpmodel/ ./internal/offline/` |
| 3 | `internal/engine/transform` | none, utf8toUnicode, urlDecodeUni, removeNulls, cmdLine | Done 11 October 2026; see `go test ./internal/engine/transform/` |
| 4 | `internal/engine/operator` | `@rx`, `@eq`, `@lt`, `@ge` | Done 11 October 2026; see `go test ./internal/engine/operator/` |
| 5 | `internal/engine` | Prepared rule set and per-request execution (M21) | Done 11 October 2026; see `go test ./internal/engine/` |
| 6 | `internal/result`, `cmd/ids-offline` | Findings, scores, analysis status, masking (M11); CLI | Done 11 October 2026; see `go test ./internal/result/ ./cmd/ids-offline/` |

**Working proposal for input/output (first engine only):** input is a JSON list of requests with `method`, `uri` (raw target), `version`, `headers` as name/value pairs, and `body`; query strings and form-urlencoded bodies are parsed, other bodies are reported as not inspected (M05). Output per request contains analysis status, findings (rule ID, message, severity, tags, matched location), and scores. Matched values are not written to output by default (M11).

**Working proposal for acceptance (first engine only):** the cases in the CRS regression files `930100.yaml` and `930110.yaml` converted to the JSON input, normal requests that must produce no finding, a test that two requests against the same prepared rules do not share scores, and a concurrent run under `go test -race`.

Passing these checks shows that the engine executes two PL1 rules on the chosen examples. It is not CRS compatibility and not a detection-quality result.

<a id="devir"></a>
## 8. Session handoff and working rules

1. Communicate clearly in English using numbered points. Maintain plans in English until the user requests otherwise. The user knows Python and is learning Go and ML development. Explain the reason for each technical decision and provide a small example.
2. Discuss decisions one at a time. When the user approves one, add/update its M record and identify which subquestion in the related A record is resolved. Do not ask again for approval of M01–M20.
3. Keep proposals, decisions, implementation, and verification separate. Do not treat undeveloped features as complete or educational explanations as test evidence. Do not expand document-editing requests into coding.
4. Check current status against source files in every new session. Do not treat future proposals as completed work or remove older report statements from their historical context. If sources conflict, consider their roles/dates and subsequent evidence; report unresolved differences explicitly.
5. Keep new IDS product code, plans, and reports under `/home/esip/Documents/ids-system`. ML experiments, data, training code, and model outputs remain in `/home/esip/Documents/ids-model`. Product files were separated on 4 October 2026; the move is not a reason to change existing experiments.
6. Do not include source metadata in ML inputs. Do not change the existing split, original data, or model without a reason. Preserve the fact that test data has already been observed; discuss a separate version and evaluation setup if a new experiment is needed.
7. Preserve M11's recording privacy and M05's incomplete-analysis principle throughout development. Sensitive fields are not exempt from analysis; raw matches are not automatically written to persistent records.
8. Once coding begins, implement only the scope agreed with the user. Listing an open topic in this document is not an instruction to build all components at once.

**First task in a new session:** After verifying sections 1–2 and their sources, continue with the first unfinished step in section 7.4 unless a newer instruction exists in the conversation. If the user selects another open topic, continue there instead.

<a id="kaynaklar"></a>
## 9. Source guide and historical documents

Product documents and CRS sources are in `ids-system`. Links to ML sources point to the sibling `../ids-model/` directory. Recheck links if the relative location of these folders changes. The user deleted the old `ids-development-plan-faze1.md`; explanations of past choices are retained without linking to that file.

| Source | Role and interpretation |
| --- | --- |
| [This main plan](ids-system-plan-phaze1.md) | Current architecture choices and open-decision index; not a substitute for implementation evidence |
| [README](../../ids-model/README.md) | Python pilot, environment, and results summary; not the full product goal |
| [Split record](../../ids-model/data/processed/http-mini-splits-v1/split_report.json) and [split report](../../ids-model/reports/http-veri-ayrimi.md) | Current pilot split; “not yet trained” describes the historical split-preparation stage |
| [Training record](../../ids-model/models/rf-baseline-v1/run.json), [first training report](../../ids-model/reports/ilk-random-forest.md), and [pipeline](../../ids-model/models/rf-baseline-v1/pipeline.joblib) | Model/preprocessing, parameter, and validation evidence; the test flag describes the training stage |
| [Test record](../../ids-model/reports/rf-baseline-v1-test/test_report.json) and [test explanation](../../ids-model/reports/rf-baseline-v1-test/README.md) | Evidence of the subsequent fixed-model test; explicitly states that the model did not retrain |
| [Feature report](../../ids-model/reports/oznitelik-cikarici.md) and [extractor code](../../ids-model/scripts/extract_features.py) | Existing Python feature calculation; not evidence that Go product scope is implemented |
| [Training walkthrough](../../ids-model/reports/random-forest-egitim-sureci.md) and [notebook](../../ids-model/notebooks/04_ilk_random_forest.ipynb) | Educational explanation of the pilot |
| Old technology draft (deleted by the user) | Discussion draft; M12–M14 supersede the Python-core/live-Python-service direction. NGINX, SQLite, Compose, and similar proposals were not automatically selected |
| [Initial ML-stage plan](../../ids-model/ids-ilk-asama-plani.md) | Plan for an earlier experimental stage, not the current product implementation sequence |
| [Go learning and WAF study plan](learning/ids-go-ogrenme-ve-waf-inceleme-plani.md) | Learning resource, not evidence of architecture selection or completed development |
| [CRS ruleset reference](engine/crs-4.30.0-ruleset.md) | Description of the CRS files, rule counts, and our scope; not evidence of engine support |
| [CRS 4.30.0 sources](../coreruleset-4.30.0) | Local version reference; original rules are preserved. Available sources do not establish full support |
| [930110 demo](../reports/crs-930110-kural-demosu.md) and [PL1/PL2 demo](../reports/crs-pl1-pl2-calisma-sirasi.md) | Educational execution walkthroughs. Any statement that PL has not been selected describes the stage before M20 |

**Precedence:** Read current architecture choices from approved decisions in this document; verify what the application actually does from code and relevant experiment records. A newer file does not invalidate all older records: for example, the test report does not change training settings but complements the training record with a later evaluation. Update this document if the user makes a newer explicit decision.

<a id="sozluk"></a>
## 10. Glossary

| Term | Meaning in this project |
| --- | --- |
| IDS | A system that detects and reports suspicious/attack activity; Phase 1 does not automatically block |
| WAF | A system that applies security checks to web-application HTTP traffic; may block depending on its operating mode |
| CRS | OWASP Core Rule Set: rules and supporting content read/executed by an engine, not a standalone IDS application |
| SecLang / SecRule | The language/directive expressing rule targets, operators, transformations, and actions; requires more than copying regexes |
| PL | Paranoia Level: sensitivity level of active rule coverage. PL2 includes the lower level within selected groups; not a rule's severity or execution order |
| Phase | A rule's HTTP processing stage, independent of PL; a phase-1 PL2 rule may execute before a phase-2 PL1 rule |
| Finding | A layer's result, such as a match, model score, or profile mismatch |
| Alert | A result the decision mechanism considers worth reporting after evaluating findings; not every finding automatically becomes an alert |
| Preprocessing | Numeric-input validation/transformation/selection before the model; learned preprocessing in the pilot is fitted only on training data |
| Model inference | A trained model producing a score/class for new input; not retraining during validation or testing |
| Feature extraction | Calculating numeric model inputs from HTTP requests; the product targets the same Go code for training and live use |
| ONNX / ONNX Runtime | Respectively, a portable model format and the engine that executes its computation |
| Incomplete analysis | An inability to inspect part of a request or perform a required check; not a normal result or proof of attack on its own |
| False positive rate | Fraction of normal records incorrectly predicted as attack/anomalous: FP/(FP+TN) |

<a id="kontrol"></a>
## 11. Document validation and update history

### 11.1. Checks for this restructuring

1. Decision texts, rationale, examples, and boundaries for M01–M20 were retained from the previous document; navigation and implementation/open-topic summaries were added.
2. The M21 proposal and four first-engine discussion topics were not added to the approved-decision index.
3. The previous 11 open topics are tracked as A01–A11; newly identified, undiscussed questions are marked separately.
4. Pilot numbers were compared with training, split, and test records. Local links, section numbering, and decision IDs are checked.
5. This work is not a model or application test; it does not verify the CRS engine, ONNX migration, or product performance.

### 11.2. Procedure for subsequent updates

When a decision is approved, update its M ID, related A record, and index together. When implementation is complete, add code/output evidence to the separate status field. When verification is performed, state its method, date, and scope. Do not rewrite historical experiment records merely to make them resemble current status.

**3 October 2026 restructuring:** The main plan was reorganized with a starting summary, verified pilot status, scope boundaries, architecture diagram, preserved M01–M20, A01–A11 open topics, proposed first-engine decisions, handoff rules, and source guide. This restructuring does not approve a new technical proposal.

### 11.3. Separating product and ML directories — 4 October 2026

At the user's request, product development was separated into `/home/esip/Documents/ids-system`. The main plan, Go/WAF learning plan, two CRS demo reports, CRS 4.30.0 sources and ZIP archive, [project introduction form](../proje-dersi-tanitim-formu-2026-doldurulmus.docx), and the interrupted Go download under `.tools` were moved there. `.tools/downloads/go1.27.1.linux-amd64.tar.gz.part` is an incomplete archive, not an installed Go toolchain or usable dependency. The download was not resumed.

Data, Python training/feature-extraction code, the model, notebooks, ML reports, and the Python environment remained in `ids-model`. The current main plan exists only in `ids-system`. M01–M20 and M21's proposal status were unchanged. At the time of the move, `context.md` had not yet been created, as requested by the user.

The project introduction form was moved with its historical content unchanged; its Python-engine and framework proposals are not current architecture choices. Historical decision statements in the Go/WAF learning plan and CRS demos should also be read alongside this main plan for current choices.

The user installed Go independently; that session verified `go version` output as `go version go1.26.8-X:nodwarf5 linux/amd64`. The user wants to perform package installations themselves; provide and explain installation commands. No installation, model training, or Go application development occurred during the move.

### 11.4. English documentation — 4 October 2026

The user subsequently requested a short `context.md`, which was created, and then switched the working language to English. This main plan and `context.md` were translated into English. Communication and plans will remain in English until the user requests otherwise. Decision IDs, approval states, technical values, file names, and link targets were preserved; existing anchor IDs were retained for link compatibility. No product code was developed as part of the translation.

### 11.5. Start of product development — 5 October 2026

1. The main plan file was renamed by the user to `ids-system-plan-phaze1.md`; the self-link in section 9 and the link in `context.md` were updated. Mentions of the old name in historical text were left as written.
2. M21 was approved and recorded; the first-rule subquestion of A11 was resolved for the first engine. Section 7.4 records the development order.
3. The local CRS copy was compared with the official `v4.30.0` source archive using `diff -rq`; there were no differences. A ruleset reference was written to `docs/engine/crs-4.30.0-ruleset.md`.
4. The two demo reports linked under `reports/` in sections 2 and 9 are not present in the directory on this date. The links were left unchanged.
5. Go module `github.com/EfeSipahi/ids-system` was created and the `internal/seclang` parser was implemented with tests against the original CRS files. No rule is executed yet.

### 11.6. Common request and offline input — 11 October 2026

1. `internal/httpmodel` was implemented: received content, parsed view (path, raw query, query and form parameters with raw and decoded forms, repeated values kept), and analysis status (body empty / inspected / not inspected with a reason, plus parsing issues).
2. `internal/offline` was implemented: a JSON list of example requests with optional `expect_ids` and `no_expect_ids`. A starter file with four CRS regression cases and two normal requests is in `testdata/requests/path-traversal.json`.
3. Choices made for the first engine only, still open for the product under A02: parameters are percent-decoded once with `+` read as a space; malformed percent sequences are kept as written and reported; only `application/x-www-form-urlencoded` bodies are parsed; no size limits; bodies in example files are text, so raw non-UTF-8 body bytes cannot be expressed yet.
4. Checked with `go vet ./...` and `go test ./...`. These tests cover parsing only; no detection has been run.

### 11.7. Transformations — 11 October 2026

1. `internal/engine/transform` was implemented: `utf8toUnicode`, `urlDecodeUni`, `removeNulls`, `cmdLine`, and the `none` reset, with a `Resolve` function that rejects any unsupported name.
2. **Verification method:** the four corresponding C functions of ModSecurity v2 (branch `v2/master`, commit `151074aca78a416764b12ba1221e61a17a6c714d`) were compiled unchanged into a small harness and run on 3,592 inputs (hand-written cases and pseudo-random byte strings). The inputs and outputs are stored in `internal/engine/transform/testdata/modsecurity_v2_vectors.txt`; `TestAgainstModSecurityV2` compares our results with all of them and passes. A 20-second fuzz run found no panic or broken property. The harness itself is not kept in the repository.
3. **Scope of that verification:** it covers these four functions on inputs without NUL bytes (except `removeNulls`). It is not a comparison of rule results or of a whole engine.
4. **Known differences from ModSecurity v2, by choice:** no Unicode mapping file in `urlDecodeUni` (so `%u2215` gives byte 0x15, not `/`); `cmdLine` processes the whole value instead of stopping at the first NUL byte; `utf8toUnicode` copies a NUL byte instead of reading it as the start of a two-byte sequence. Reproduced on purpose: `utf8toUnicode` keeps only the first four hex digits of code points above U+FFFF.
5. **Observed reference disagreement:** Coraza's `utf8toUnicode` writes `%ufffd` for invalid bytes and full hex for large code points; ModSecurity v2 does neither. This package follows ModSecurity v2. Which engine is the reference for the product remains open under A11.

### 11.8. Operators — 11 October 2026

1. `internal/engine/operator` was implemented: `@rx`, `@eq`, `@lt`, `@ge`, and negation with `!`. An operator is prepared once and keeps no per-request data (M21). An unsupported operator or an unusable argument is an error when the operator is prepared.
2. **Regex library decision for the first engine (A11 subquestion, still open for the product):** Go's standard `regexp` package (RE2 syntax), compiled with `(?s)` to mirror ModSecurity's `PCRE_DOTALL`; Go's `$` already behaves like `PCRE_DOLLAR_ENDONLY`. All `@rx` patterns in the four first-engine files compile.
3. **Numeric operators** read both sides the way C's `atoi` does, as ModSecurity v2 does (checked in `apache2/re_operators.c`); 21 sample inputs were compared with real `atoi` output. Macro arguments such as `%{tx.inbound_anomaly_score_threshold}` are expanded on every test.
4. **Verification of `@rx`:** the patterns of 930100 and 930110 were run on 4,708 inputs and compared with results recorded from Python's `re` module in bytes mode (`internal/engine/operator/testdata/rx_930_vectors.txt`); match decision and matched text agree on all of them. Python's engine is not PCRE, so this is an independent check, not a comparison with ModSecurity. A concurrency test passes under `go test -race`.
5. **Known differences from ModSecurity:** no backreferences or lookaround (such a pattern is rejected at startup); values are read as UTF-8 text rather than single bytes, which can change results for patterns that count or exclude non-ASCII characters; `@rx` patterns containing macros are not supported; numbers beyond 64 bits stop at the 64-bit limits.

### 11.9. Rule engine — 11 October 2026

1. `internal/engine` was implemented. `Load` reads the files named in a configuration, compiles every rule, and fails with a list of all problems unless each rule is either fully supported or excluded with a reason (M15). `Evaluate` runs phase 1 and phase 2 for one request with its own TX variables, scores, and matches (M21). Supported: `skipAfter` with markers, chains, `multiMatch`, `capture`, `setvar`, macro expansion, default actions, count (`&`) and exclusion (`!`) of variables.
2. **Configuration:** `configs/crs-first-engine.json` loads `crs-setup.conf.example`, 901, 930, and 949 unchanged and excludes 11 rules with reasons: 901320, 901340, 901350, 901360, 901370, 901410, 901450, 930120, 930130, 930140, 930121. Of the 76 rules in those files, 65 are active. The paranoia level is the CRS default of 1; the configuration has no option to change it.
3. **Variables provided:** `ARGS`, `REQUEST_HEADERS`, `REQUEST_URI_RAW`, `TX`. `FILES` and `XML` are named by 930100 and 930110 but not provided; the startup report lists them per rule as not inspected (M05, M17).
4. **Acceptance check performed:** the 18 CRS 4.30.0 regression tests of rules 930100 and 930110 were converted to the offline format (`testdata/requests/`, with a README describing the conversion). For the 14 that the engine can inspect, every `expect_ids` rule matches and no `no_expect_ids` rule does. The other 4 carry their payload in an XML body (930100-5, 930110-13) or a multipart body (930110-10, 930110-11); they are not detected, the request status reports the body as not inspected, and a test pins this so a change is noticed. Two normal requests produce no match and score 0.
5. **Detection only:** `deny` (for example on 949110) is recorded on the match as the rule's action; nothing is blocked.
6. **Semantics source:** phase order, `skipAfter`, chains, `multiMatch`, `setvar`, and macro expansion were written after reading ModSecurity v2 (`apache2/re.c`, `re_actions.c`, commit `151074aca78a416764b12ba1221e61a17a6c714d`). No request was run through ModSecurity or Coraza, so matched rule IDs are checked against the CRS test expectations only, and **anomaly score values have not been compared with a reference engine**.
7. **Known differences from ModSecurity v2:**
   - With `multiMatch`, the value is tested again after a transformation only when the value actually changed. ModSecurity v2 relies on each transformation's own "changed" flag, and its `cmdLine` always reports a change, so v2 tests the final value of 930110 once more. Expected effect, not measured: v2 adds the score of 930110 more often than this engine does (for `/get?arg=../../../etc/passwd` this engine ends at 20).
   - Regular-expression selectors (`ARGS:/re/`) and `TX` without a variable name are rejected at load time.
   - Macros are limited to `%{tx.name}`, `%{MATCHED_VAR}`, and `%{MATCHED_VAR_NAME}`; others are rejected at load time.
8. **What this result is and is not:** the engine executes two PL1 detection rules with their real control rules and agrees with the CRS expectations on 14 examples. It is not CRS compatibility, not a detection-quality measurement, and not a performance measurement.

### 11.10. Output layer and command-line tool — 11 October 2026

1. `internal/result` was implemented. A record holds the request method, the analysis status (M05), the findings (rule ID, severity, message, location, action, tags), and the CRS anomaly score with threshold. A startup report lists active and excluded rules with reasons and the variables that rules name but the engine does not provide.
2. **M11 as implemented here:** by default a record contains no request content: no URI, no matched value, no `logdata`. A rule message is replaced by a fixed placeholder when its text can carry request content; the engine determines this at load time by following `%{MATCHED_VAR}`, the capture variables `TX.0`–`TX.9`, and any TX variable filled from those. The location (for example `ARGS:arg`) is kept, as M11 describes. The `ShowValues` option adds URI, value, and data for local inspection of test data. Tests check that the default text and JSON output of the tool do not contain the payloads of the example file. This is the masking of the first engine's output only; the product's sensitive-field policy, storage, retention, and access remain open in A09.
3. **Known limit of that masking:** the location contains the parameter or header *name*, which the sender controls. Names are not masked.
4. `cmd/ids-offline` was implemented: `-config`, `-requests`, `-json`, `-show-values`. Without `-requests` it prints the startup report. Exit status 0, 1 when an example's `expect_ids`/`no_expect_ids` is not met, 2 when rules or requests cannot be loaded.
5. A record carries rule-layer findings only. It is not an alert decision (M04, M10).
6. **State of the first engine (section 7.4):** all seven steps are done. Checked with `go vet ./...`, `go test ./...`, and `go test -race ./...` on 11 October 2026. What it shows and does not show is stated in section 11.9, item 8.
7. **Open follow-ups noted during the work, not yet discussed:** (a) which engine is the reference, and a comparison of score values with it (A11); (b) the Unicode mapping file for `urlDecodeUni`; (c) multipart and XML/JSON bodies, needed by 4 of the 18 CRS tests of these two rules (A02, M17); (d) whether 930120/930130/930140 belong to the path traversal scope (A11); (e) size limits (A08).

### 11.11. Rule-layer development plan and its stage 1 — 11 October 2026

1. A development plan for the rule layer was written at the user's request: [docs/engine/development-plan-rule-layer.md](engine/development-plan-rule-layer.md). It has eight stages and six decisions for the user (D1–D6). Progress is tracked in section 8 of that document, not here.
2. The user started stage 1 without changing the stage order. The plan's other stages and decisions D1–D4 are not approved by that; each stage waits for its decision.
3. Stage 1 (test harness) is done: a converter for CRS regression tests, the converted tests of all 51 PL1 rules (687 tests), and a per-rule summary in `ids-offline`. Baseline: 130 passed, 495 failed, 62 not inspected; the two active rules have no failed test.
4. Findings recorded in that plan: every `@rx` pattern of files 930, 941, and 942 compiles with Go's `regexp`; five patterns in file 942 name bytes above 0x7F and need a matching decision; of the 687 tests, 49 use an XML body, 15 JSON, and 3 multipart.

### 11.12. Reference engine and comparison — 11 October 2026

1. **A11 subquestion decided by the user:** the reference engine for comparisons is Coraza (v3.8.1 at this date). It is not a dependency of the IDS module: a separate module under `tools/coraza-reference/` runs it and writes a reference file that the tests read. M15 is unchanged; Coraza is not the product engine.
2. **Comparison performed:** 1,026 requests (6 starter examples, the converted CRS tests whose body our engine can read, and 400 generated traversal variants; 138 of them with a match). Matched rules of file 930 and rule 949110, the place and number of each match, and the total score are identical on 1,022. On the other 4, both engines find the same rules and Coraza counts one more match of 930110.
3. **Cause of those 4:** the `utf8toUnicode` difference already recorded in section 11.7, item 5. The values contain invalid UTF-8; Coraza rewrites the invalid byte, the value changes, and `multiMatch` tests it again. Our engine keeps the ModSecurity v2 behaviour.
4. **Update to section 11.9, items 6 and 7:** anomaly scores have now been compared with a reference engine, Coraza, and agree. Coraza re-tests a `multiMatch` value only when it changed, as our engine does. The expectation that ModSecurity v2 scores 930110 higher remains a reading of its source; no ModSecurity run has been made.
5. **Scope of this verification:** rules 930100, 930110, and 949110 with the four files of the first-engine configuration. Requests with XML, JSON, or multipart bodies were not compared.

### 11.13. Decisions for the rule-layer plan — 11 October 2026

The user decided the open points of [docs/engine/development-plan-rule-layer.md](engine/development-plan-rule-layer.md) together, so that stages 3 to 8 can be worked through in a row:

1. **libinjection (A11):** `@detectSQLi` and `@detectXSS` use the Go port `github.com/corazawaf/libinjection-go`. It becomes the first dependency of the IDS module. M15 allows underlying libraries to be chosen rather than written.
2. **XML (M17):** amended; see the M17 record.
3. **Scope of file 930 (M19, A11):** all five PL1 rules are in scope, as "path traversal and file access": 930100, 930110, 930120, 930130, 930140.
4. **Who writes the code:** the assistant writes all of it; the user reviews afterwards.
5. **Rhythm:** stages 3 to 8 in a row with a report after each; stop only when a new decision is needed or a result looks wrong.
6. Earlier the same day: Coraza as reference engine (section 11.12), and a Python script as test converter.

### 11.14. Rule layer complete for the Phase 1 scope — 11 October 2026

The rule-layer plan ([docs/engine/development-plan-rule-layer.md](engine/development-plan-rule-layer.md)) was worked through in one day after the user made its decisions (section 11.13). Details and numbers are in section 8 of that plan; this is the summary.

1. **What runs:** the unmodified CRS 4.30.0 files `crs-setup`, 901, 930, 941, 942, 949, and 999. 179 of their 186 rules are active. The 51 PL1 detection rules for path traversal and file access, XSS, and SQL injection all run.
2. **Acceptance:** all 687 CRS regression tests of those 51 rules pass.
3. **Reference comparison:** 1,989 requests compared with Coraza v3.8.1; rules, match places, match counts, and scores are identical on 1,985; 4 differ in match count for a known reason; 4 more are left out as known differences with written reasons; none is unexplained.
4. **Transformations:** 13, each compared with the ModSecurity v2 C function (11,827 recorded results).
5. **Request content read:** path, query, headers, cookies, form, JSON, multipart, XML (M17 as amended).
6. **Dependencies:** the IDS module has one, `github.com/corazawaf/libinjection-go`. Coraza is used only by the separate helper module that produces the reference file.
7. **Pilot records:** of the 1,000 CSIC records, 0 of 500 normal and 80 of 500 anomalous were flagged. Neither number is a rate for real traffic; see the plan, section 8.7.
8. **Speed:** about 0.4–0.7 ms per ordinary request on one core; 18.5 ms for a request with a 9.4 kB field.

**Subquestions of open records that are now settled for the rule layer:**

- A02: representation of query, form, cookie, JSON, multipart, and XML content; a first body limit of 1 MiB.
- A03: the rule layer's result (matches with location, scores, analysis status).
- A11: rule scope, load order, SecLang features needed, regex library (Go `regexp` with a byte mode), libinjection library, reference engine, use of the CRS regression tests.

**Open points this work produced, not yet discussed with the user:**

1. Where ModSecurity v2 and Coraza differ, which to follow. In `normalizePathWin` (a path segment ending in two dots) and `htmlEntityDecode` (an entity without semicolon followed by letters), the ModSecurity behaviour we follow sees less than Coraza does. **Decided on 11 October 2026: follow Coraza in these two; see section 11.15.**
2. Speed on long values (A08).
3. No request has been run through ModSecurity itself.
4. `text/plain` bodies (M17) are not read yet.
5. Evaluation data and success criteria (A07) are untouched; the layers after the rule layer have not started.

### 11.15. Two transformations changed to Coraza's behaviour — 11 October 2026

**Decision (user, 11 October 2026):** `normalizePathWin` and `htmlEntityDecode` follow Coraza, not ModSecurity v2. Reason: in both, the ModSecurity behaviour left a disguise in place that Coraza removes, so a rule could be avoided.

| Function | Input | Before (ModSecurity v2) | Now (Coraza v3.8.1) |
| --- | --- | --- | --- |
| `normalizePathWin` | `a/win.ini..` | `a` (the segment is removed) | `a/win.ini` |
| `htmlEntityDecode` | `&LTscript` | unchanged | `<script` |

**What was done:**

1. Both functions were rewritten after reading Coraza's source. The change is larger than the two examples, because Coraza's functions are different algorithms, not variants of ModSecurity's.
2. `normalizePathWin` now also removes dots and spaces at the end of every path segment.
3. `htmlEntityDecode` now knows all names of the HTML standard and reads them as a browser does. It uses the entity table of Go's standard `html` package; no dependency was added. Go's own decoder is not used for numbers, because it reads a few broken ones differently from the decoder Coraza uses; the comparison below found that.
4. The reference results of these two functions were removed from the ModSecurity file and recorded anew from Coraza's code in `internal/engine/transform/testdata/coraza_v3_vectors.txt`. Its header says how.

**What the change gives up:** ModSecurity decodes some things that Coraza and browsers do not, and these are no longer decoded: an entity name in the wrong letter case (`&COLON;`), most names without their semicolon (`&colon`), and of a number above 255 only its low byte. A browser does not read these as the character either. One odd result of Coraza's `normalizePathWin` is reproduced because it is harmless: a path that is only `/` becomes `//`.

**Two follow-up decisions, left to the assistant by the user (11 October 2026):**

1. **Entities stay as Coraza and browsers read them.** `&COLON;`, `&colon` without a semicolon, and the low byte of large numbers are not decoded. Reason: a browser does not turn them into the character, so no working attack is hidden, and decoding them would only add matches on harmless text.
2. **One step of Coraza's `normalizePathWin` is left out:** cutting the last path segment at its first colon (`web.config::$DATA` to `web.config`). Reason: the only CRS rules that use this transformation are 930120, 930121, 930130, and 930140, and all four search for a name anywhere in the value, so they find `web.config` with or without the step. The step can only remove text: `ab: boot.ini` would become `ab` and hide `boot.ini`. The test compares Coraza's recorded results with our function plus that one step, which shows the two differ in nothing else. All checks listed below were repeated after this and gave the same numbers.

**Checked:**

1. Both functions agree with 2,517 results recorded from Coraza's code (1,276 and 1,241), and with about 92,000 further random inputs in a one-time run.
2. The other 11 transformations still agree with their 10,008 ModSecurity results.
3. Comparison with Coraza on whole requests: all 1,993 requests compared, 1,281 with a match, 0 differences. The list of known differences is now empty. 4 requests with invalid UTF-8 still differ in match count only (`utf8toUnicode`, unchanged).
4. All 687 CRS regression tests pass.
5. Pilot records unchanged: 0 of 500 normal and 80 of 500 anomalous flagged.
6. `go vet`, `go test`, and `go test -race` pass for all eight packages; 20 seconds of fuzzing found nothing.

Committed and pushed to GitHub on 11 October 2026.

### 11.16. Decision to finish the rule part first, and plan A — 12 October 2026

**Decisions (user, 12 October 2026).** The user decided to finish the rule part before any other layer and accepted the assistant's recommendations K1–K11:

| # | Decision |
| --- | --- |
| K1 | The rule part is finished before proxy and TLS integration |
| K2 | The ML model is improved in the separate project and transferred later |
| K3 | The decision mechanism waits until a second layer exists |
| K4 | Prevention comes after the rule part and the other parts (as already planned) |
| K5 | Other protocols come after the whole HTTP part (as already planned) |
| K6 | All request attack groups of CRS are supported, not only SQLi, XSS, and path traversal. **This amends M19** |
| K7 | All four paranoia levels are supported, chosen in the configuration, with PL1 as the default. **This amends M20** |
| K8 | Response rules (CRS files 950–980) wait for the proxy decision (A01), because they need a copy of each response. M17 is unchanged |
| K9 | Records and alerts come after the rule part, before the proxy |
| K10 | Hand-written profiles come after records |
| K11 | Working rhythm for the rule work. Changed by the user on the same day to: one plan at a time, stop after each |

The work is described in [docs/engine/development-plan-all-request-rules.md](engine/development-plan-all-request-rules.md): six plans, A to F, with the goal that all 5,073 convertible request-side CRS tests pass.

**Plan A, done on 12 October 2026:** the paranoia-level option, rule file 913, and the tests of files 913, 930, 941, and 942 at all levels. 1,388 of 1,388 tests pass at level 4; the levels switch rules on and off as CRS intends; results agree with Coraza on 2,694 requests at level 1 and at level 4. Details are in the progress section of that plan.

**Status of M19 and M20 after this:** the text of sections 5.19 and 5.20 is the original decision. K6 and K7 extend them. Implemented so far: files 913, 930, 941, and 942 at paranoia levels 1 to 4.

### 11.17. Plan B of the request-rule plan — 12 October 2026

Plan B of [docs/engine/development-plan-all-request-rules.md](engine/development-plan-all-request-rules.md) is done: thirteen request variables (among them `REQUEST_METHOD`, `REQUEST_LINE`, `REQUEST_URI`, `REQUEST_BODY`), the operators `@gt`, `@within`, `@beginsWith`, `@endsWith`, `@unconditionalMatch`, the transformation `length`, macros for request variables, macros in `setvar` names, and patterns on TX variables. Rule files 911, 931, 943, and 944 are loaded.

1. **Result:** 2,661 of 2,661 CRS tests of the eight finished rule files pass at level 4; results agree with Coraza on 3,967 requests at level 1 and at level 4.
2. **`REQUEST_BODY` (touches M17 and A02):** a body that is a form, or of a type without a reader such as `text/plain`, is given to the rules as one text. This follows ModSecurity with the CRS defaults (rule 901340). A `text/plain` body is thereby inspected by the rules that read `REQUEST_BODY`; it is not split into parameters.
3. **Decided by the user on 16 October 2026:** a body without a reader stays one text (`REQUEST_BODY`), as in ModSecurity with the CRS defaults. It is not split into parameters as Coraza does; the CRS setting for that (`tx.enforce_bodyproc_urlencoded`) is not implemented.

Details are in the progress section of the plan.

### 11.18. Plan C of the request-rule plan — 16 October 2026

Plan C is done: the transformations `escapeSeqDecode` (port of ModSecurity v2), `base64Decode` and `normalizePath` (both following Coraza, which detects more there), and rule files 932 (remote command execution), 933 (PHP), and 934 (generic attacks). The JSON reader now also gives the length of a list under the name of the list, as Coraza does; a CRS test needs the name of the list to be a parameter name.

1. **Result:** 4,479 of 4,479 CRS tests of the eleven finished rule files pass at level 4; results agree with Coraza on 5,784 requests at levels 1 and 4.
2. **False positives at higher levels (A04, A07):** with the command-execution rules, 18 of the 500 normal CSIC records are flagged at level 2 and 221 at level 3, mostly by rule 932350 because the application has parameters named `pwd` and `id`. Coraza flags the same numbers. Level 1 flags none. This is input for the profile work (K10), not an engine error.

Details are in the progress section of the plan.

### 11.19. Plan D of the request-rule plan — 16 October 2026

Plan D is done: the protocol rule files 905, 920, and 921 run, with the operators `@validateUrlEncoding`, `@validateUtf8Encoding`, and `@ipMatch`, five more variables (among them `REMOTE_ADDR` and `REQBODY_PROCESSOR`), and the `ctl` forms that switch rules off or choose the body reader. 449 of the 453 rules of the product configuration are active.

1. **Result:** 5,025 of 5,025 CRS tests of fifteen rule files pass at level 4 with the CRS test setup; results agree with Coraza on 6,330 requests at levels 1 and 4, apart from three explained classes.
2. **Body reader (M17, A02):** rules can now choose the body reader with `ctl:requestBodyProcessor`, as in ModSecurity. The built-in choice is that of the recommended ModSecurity configuration; CRS rules 901360 and 901370 add the other JSON types and also allow them.
3. **Test setup:** the CRS tests run with CRS's own test setup rule 900005 (`testdata/crs-test-setup.conf`, configuration `testdata/crs-tests.json`). The product configuration does not load it.
4. **HTTP handling:** a fragment no longer reaches the query parameters; a request line without a version is read as HTTP/0.9; the test converter applies the message-length rules of RFC 9112 as a web server does.
5. **False positives (A04, A07):** with the protocol rules, the old CSIC data is flagged heavily: 96 of 500 normal records at level 1 (Latin-1 text, which the default UTF-8 check flags) and all 500 at level 2 (an `Accept-Charset` header in every record). Coraza flags the same. Both are application settings, for the profile work (K10).

Details are in the progress section of the plan.

### 11.20. Plans E and F of the request-rule plan; the request side of CRS is complete — 16 October 2026

**Plan E:** rule file 922 (multipart attacks) runs, with the variable `MULTIPART_PART_HEADERS`. Its header lines are read as ModSecurity v2 reads them, except that a line with characters outside the allowed range is kept, so that rule 922130 can find it.

**Plan F, the checks on the whole set:**

1. **CRS tests:** 5,072 of 5,072 pass at level 4 with the CRS test setup; at levels 1 to 3 a rule above the level never matches.
2. **Coraza v3.8.1:** 6,372 requests compared at levels 1 and 4, 0 unexplained differences. The explained classes are listed in `testdata/reference/README.md`.
3. **Normal traffic, the 1,000 CSIC records:** flagged normal / anomalous: level 1: 96 / 176; levels 2 to 4: 500 / 500. Coraza flags exactly the same at every level. At level 1 all 96 normal records come from rule 920250, because the application sends Latin-1 text; with CRS's documented setting for such applications (`tx.crs_validate_utf8_encoding=0`) level 1 flags 0 normal and 116 anomalous records. At level 2 every record is flagged because each carries an `Accept-Charset` header, which CRS restricts at that level.
4. **Speed** (one core of the development laptop): an ordinary GET 0.55 ms (1.2 ms before plan F), the request with a 9.4 kB field 19 ms (57 ms before); on 12 threads one ordinary request every 0.12 ms, about 8,000 per second. Three changes, none of which changes a result: a pattern is first asked whether it matches and only then for its groups; a word prefilter skips values a pattern cannot match; the values of a variable are built once per request. The prefilter is checked on all CRS patterns against about 30,000 values each and by fuzzing.
5. **Fuzzing, race detector, M11, M21:** pass.

**What this does and does not mean:** the engine runs the whole request side of CRS 4.30.0 and agrees with the CRS tests and with Coraza. It is still not full CRS compatibility: response rules are not run, no request has been run through ModSecurity itself, and the CRS tests do not measure detection or false-positive rates on real traffic. The CSIC data shows that levels 2 to 4, and even level 1 for a non-UTF-8 application, need settings per application.

Committed and pushed to GitHub on 16 October 2026.

### 11.21. Two ideas from the user added to the plan — 16 October 2026

The user asked for two ideas to be added to the plan. They are recorded in [section 6.15](#fikirler) as ideas, not decisions:

1. **I1:** an MCP server through which an AI assistant can configure the IDS and correct false positives, after a dashboard exists and the IDS is usable.
2. **I2:** correcting the false positives found on the CSIC 2010 normal records (rules 920250, 920451, 932350, and others), with the condition that those records no longer measure false positives independently afterwards.

Open: whether the CSIC false positives are corrected by hand with the profile work (K10) or later through I1, and where the dashboard comes in the order. The order of 12 October 2026 is unchanged.

### 11.22. Decisions on records and alerts; the dashboard is placed — 23 October 2026

**Decisions (user, 23 October 2026).** The user accepted the assistant's recommendations R1–R5 and R7 for records and alerts (A09) and changed R6:

| # | Decision |
| --- | --- |
| R1 | A record is written for every request with a finding or an incomplete analysis (M05). Other requests are only counted |
| R2 | For now an alert is a request whose rule-layer score is at or above the CRS threshold. It is labelled "rule layer only"; the decision mechanism replaces this rule later (K3) |
| R3 | Records are stored as JSON Lines files, one record per line. A database may follow later |
| R4 | First: records keep today's M11 rule, no request content. **Replaced the same day** by the revised R4 below |
| R5 | Record files are rotated by size; the number of kept files is set in the configuration |
| R6 | **Changed by the user:** alerts are shown in a dashboard, developed in the same step as the records. The record files are designed for the dashboard to read. Sending alerts by webhook and syslog comes after the proxy (decided by the user the same day) |
| R7 | Each record carries an ID, the time, the engine and CRS versions, the paranoia level, and a fingerprint of the configuration |

**Order.** The user confirmed that the dashboard comes before the MCP server (I1) and is built together with records and alerts. The first step of the order of 12 October 2026 (section 11.16) therefore becomes "records, alerts, and a dashboard"; the other steps are unchanged. Sending alerts by webhook (an HTTP request to a chat or automation service) and by syslog (the system log, or a central log system or SIEM) is added after the proxy step, because it only matters with live traffic. What is sent follows M11, like the records, and the alert record is kept self-contained so that these senders need no new format.

**I1.** The user confirmed that I1 is one MCP server, both to configure the IDS and to correct false positives.

**Dashboard decisions (user, 23 October 2026).** The assistant proposed V1–V7; the user decided five of them:

| # | Decision |
| --- | --- |
| V1 | Six pages for now: login; overview (counts for a chosen time range, a chart over time, the most frequent rules, attack groups, and match locations); alerts (a filtered list, which can also show records below the threshold or with an incomplete analysis); alert detail (all findings, scores, analysis status, and the R7 fields of one record); rules (every rule with its level, status, exclusion reason, and how often it fired); engine (versions, paranoia level, threshold, configuration fingerprint, record files). Pages for profiles, settings, alert marking, users, and MCP approvals come later |
| V2 | The dashboard is read-only in this step. Changing settings through it comes after this step, with the profiles and possibly the MCP server (I1) |
| V3 | It is written in Go with the standard library (`net/http`, `html/template`, `embed`), a little hand-written JavaScript, and charts drawn as SVG. No new dependency |
| V6 | Pages ask for new data every few seconds through a small read-only JSON API, which I1 may also read later |
| V7 | Marking alerts (for example "false positive" or "confirmed") comes later, with the profiles |

**Further points from the user (23 October 2026):**

1. **Prevention (K4), the user's direction:** requests are not held back. The IDS lets a request through, and once it has seen that the request is abnormal, the IP address or other identifiers are blocked for later requests. M09 therefore stays valid when prevention comes. The details are decided in the prevention step.
2. **R4 to be revised:** the user wants every detail about an attacker that prevention needs to be recorded, following what other IDSs record. The assistant compared Suricata, Zeek, ModSecurity and Coraza, CrowdSec, and the OWASP Logging Cheat Sheet.
3. **V5:** the user wants a login in this step and only one way of providing HTTPS, the more usable one.

**Revised R4, V4, and V5 (user, 23 October 2026).** The user accepted the assistant's final recommendations:

| # | Decision |
| --- | --- |
| R4 | **Always recorded:** the client IP address and port (only an address from the connection or from a trusted proxy, never from a header the client sends, such as `X-Forwarded-For`); host name, server address and port; method, path, query string, HTTP version; User-Agent, Referer, content type, body length, and the header names without values; for each finding the matched part, cut to a fixed length; later, with the proxy, the response status. **Always masked:** the values of `Cookie` and `Authorization`, and of parameters with secret-looking names (`password`, `pwd`, `token`, `secret`, `session`, and similar; profiles may add more, A04); cookie values are replaced by a short hash so that one session's requests can be linked. **Off by default, with a setting:** all header values and the full body of alerts. The IP address is not shortened, because a shortened address cannot be blocked later (K4) |
| V4 | The dashboard is a separate program, `ids-dashboard`, that only reads the record files. `ids-offline` now and the `ids` service after the proxy write them; each writes a start record with versions, settings, and rule statuses. Both run on the same machine |
| V5 | A login in this step, with HTTPS built into the dashboard and always on. Login on every page and API call; passwords stored only as PBKDF2 hashes (Go standard library), users added with a command; the dashboard uses the given certificate files or creates its own on first start; sessions in protected cookies with an idle timeout and a logout; a growing wait after five wrong passwords for a username; cross-origin protection (`http.CrossOriginProtection`); a log of logins without passwords; one role for now |

**M11 after the revised R4.** M11 says that recorded values are masked or omitted and that a complete raw request is not recorded by default. The revised R4 stays within that wording: request parts are recorded with secrets masked, and the full request is recorded only when the setting is turned on. It replaces the stricter rule of the first engine (section 11.10, item 2), whose output held no request content at all. Records now contain personal data, such as IP addresses, so access to them is limited by the login, file permissions, and rotation.

**Still open:** whether the CSIC false positives (I2) are corrected by hand with the profile work or later through I1. Next: the development plan for this step.

### 11.23. Records, alerts, and the dashboard built — 23 October 2026

The user approved the development plan ([docs/dashboard/development-plan-records-dashboard.md](dashboard/development-plan-records-dashboard.md)) and asked for it to be done in one move. All five stages were done the same day.

**What exists now:**

1. **Records** (`internal/record`): `ids-offline` writes JSON Lines records when the product configuration has a `records` section (it now has one) or `-records DIR` is given. The format, masking, and known limits are in [docs/records/records-format.md](records/records-format.md), the contract for the dashboard and for the webhook, syslog, and MCP readers that come later.
2. **Alerts:** a request record with `"alert": true` when the score reaches the CRS threshold, labelled `"rule layer only"` (R2). The text output says `ALERT (rule layer only)`.
3. **Dashboard** (`cmd/ids-dashboard`, `internal/dashboard`): login, overview, alerts, alert detail, rules, and engine pages over a read-only JSON API, refreshed every 5 seconds. It uses the Go standard library only, and the HTTPS, login, session, and cross-origin rules of V5.
4. **Product configuration** (`internal/config`): the engine settings plus the optional `records` section, and the configuration fingerprint (R7). The engine's own `LoadConfig` stays strict for engine-only files.

**Checks:**

1. **Secrets (R4, M11).** The real CRS configuration ran on seven requests with a secret in each place: form, cookie, `Authorization`, `Proxy-Authorization`, token parameter, JSON, multipart, Referer (`testdata/requests/secrets.json`). Each carried an attack, so rules matched at the secret. No secret appeared in the record files, any API answer, or any page, with `full_requests` off or on. The test fails when masking is switched off. A fuzz test with any secret and any request around it found no leak in about a million runs.
2. **Attack text.** `<script>` in the User-Agent, path, query, and matched part is escaped in every API answer, also from a hand-written record line that holds a raw `<script>`. The pages put record text into the page only as text, and a Content-Security-Policy allows no inline script.
3. **Login and HTTPS.**
   - Every route without a session gives 401 or a redirect.
   - The cookie flags are set.
   - The wait after five wrong passwords works.
   - Idle and 12-hour limits are checked with a fake clock.
   - Cross-origin posts are refused.
   - Plain HTTP and TLS 1.1 are refused.
4. **Dashboard against the command line.**
   - On the 5,072 CRS tests with the product configuration (level 1), the dashboard shows 5,072 analysed, 2,916 alerts, 154 incomplete, and 2,967 records, the same as `ids-offline -summary`.
   - On the 1,000 CSIC records it shows 272 alerts (96 normal and 176 anomalous, as in section 11.20), 0 incomplete, and 552 records.
   - Every page was opened in a headless browser in light and dark mode and at phone width. There were no script errors and no CSP reports.
5. **Speed.** Writing one record costs about 0.037 ms (0.043 ms with `full_requests`), next to about 0.62 ms for the analysis of the same request (benchmarks in `internal/record/bench_test.go`). That is about 6 % for a recorded request. A request without a finding is only counted.
6. `go vet`, `go test`, `go test -race` (all packages), the golden test of the record line, and fuzzing of the record masking and of the dashboard's reader with any file content.

**Found and fixed during the work:**

1. Adding the `records` section to the product configuration broke the engine package's tests, which read that file with the strict engine loader. The tests now read only its engine part.
2. Secret values shorter than four characters, such as a three-digit card code (`cvv=731`), were masked in their own place but not inside a finding that holds the whole query string or body, nor in the full body. They are now removed from such whole texts too.
3. The dashboard listed a rule twice when it matched in two places, and counted the score rule's `TX:BLOCKING_INBOUND_ANOMALY_SCORE` as a place in the request. Both were fixed.

**Small choices made inside the decisions** (open to change):

1. `-reset-password` ends the user's current logins, as removing the user does.
2. Chart bars have round widths, so they start on round times.
3. A page is redrawn only when its data changed, so an open table or a tooltip is not reset every 5 seconds.

**Known limits** (in `docs/records/records-format.md`):

1. A secret in the path is recorded.
2. A secret transformed by a rule, or captured in part, can remain in a finding at a place that is not secret.
3. Masking can be wider than needed. Example: a password `test` in a CRS test masks the word in that request's User-Agent.
4. Sessions end when the dashboard restarts.
5. One role.
6. No marking of alerts (V7).

**Still open:** I2 (see 11.22). Next in the order: hand-written application profiles (A04), whose decisions come first.

### 11.24. Dashboard UI and user experience — 24 October 2026

The user asked for the dashboard to be opened in a browser, every page checked, and a plan made for a better general UI. Mobile was left out by the user: the dashboard is used on a desktop. The check, run with browser-use on demo records at 1440 px in dark and light mode, found 37 problems (P1–P37). One was a real bug: a single failed update wiped the page.

**Decisions** (approved by the user the same day, all as recommended):

| # | Decision |
| --- | --- |
| U1 | Every rule in the `start` record gets an optional `msg`: its description as written, macros unexpanded. Schema 1 stays, as the record contract allows new optional fields |
| U2 | The rules page is grouped into one section per rule file, which can be opened and closed |
| U3 | One line per row in the alert lists; the User-Agent moves to a tooltip and the detail page |
| U4 | A chart bar can be clicked: the alerts API accepts `from`/`to` next to `range` |
| U5 | A live sign with Pause; new alerts on page 1 show as a bar instead of moving the rows |
| U6 | One 24-hour time style everywhere; the time zone is named once in the footer |
| U7 | A theme switch (System, Light, Dark), kept in the browser |
| U8 | After logging in, the user returns to the page they were on. `next` must be a local path, so the login can't send anyone to another site |

**Done** the same day, following [docs/dashboard/development-plan-dashboard-ui.md](dashboard/development-plan-dashboard-ui.md) (seven stages; notes and checks in its Progress section):

1. **Every page:**
   - the header box lines up with the content;
   - a title row with period buttons and the live sign;
   - the period is kept between pages;
   - a failed update keeps the data under a notice bar;
   - a 404 page in the layout.
2. **Login:**
   - the name is kept after a wrong password;
   - "Logging in…" while the form is sent;
   - a Caps Lock note;
   - the brand above the card.
3. **Overview:**
   - a Latest alerts card;
   - tile shares, such as "56.7 % of requests analysed · last alert 8 min ago";
   - a 2 × 2 grid of top lists;
   - the chart's running period drawn lighter;
   - tooltips with the period;
   - one tab stop, with the arrow keys;
   - a click opens that period's records.
4. **Alerts list:**
   - one-line filters that apply while typing;
   - active-filter chips;
   - one line per row, with fixed column widths;
   - a pager above and below;
   - sorting by score;
   - the new-alerts bar;
   - the back link keeps the filters.
5. **Alert detail:**
   - the request as the title;
   - categories with names (checked against the CRS files: which file raises which `tx.*_score`);
   - findings grouped by rule;
   - client counts for the last 24 hours;
   - copy buttons;
   - the record as JSON;
   - Newer and Older.
6. **Rules:**
   - file sections;
   - three statuses: Runs, Above level N, Excluded;
   - descriptions (U1);
   - search.
7. **Engine:**
   - records and alerts per run;
   - the full fingerprint with a copy button.

**Checks:**

1. **Go tests.** New tests cover the 404 page, the kept login name, `next` against open redirects, `sort` and `from`/`to`, counts per run, and the rule descriptions. `gofmt`, `go vet` and `go test ./...` pass. `go test -race` passes for the dashboard, engine and record packages.
2. **Numbers.** On the CRS records the dashboard still equals `ids-offline -summary`: 5,072 analysed, 2,967 records, 2,916 alerts, 154 incomplete.
3. **Browser.** The second check went through every page and action of the plan. It found two more bugs, both fixed and checked again:
   - the filter chips showed "[object HTMLButtonElement]";
   - the alerts table was wider than its card.

**Decided by the user (24 October 2026):** U2 opened every section that has a fired rule, 15 of 18 on the demo records, so the rules page was still 17,325 px. **All sections now start closed**; a filter or search opens the matching ones. The page is 1,581 px.

**Second check, same day.** The user reported that problems persisted. A new browser round with screenshots of every page found more, all fixed: cut attack-group chips (now whole chips with "+N"), alert filters on two rows, rules filters not kept in the address, rule columns jumping between sections, chart labels on uneven times, and categories that did not add up to the score (CRS files 911, 913, 922 and most of 920 raise only the total; shown as "No category"). Details: [docs/dashboard/development-plan-dashboard-ui.md](dashboard/development-plan-dashboard-ui.md), note 5.

**Next in the order:** hand-written application profiles (A04), whose decisions come first.

### 11.25. Decisions on hand-written application profiles (A04) — 25 October 2026

The UI work of 24 October was committed (`dbc6338`). The user then discussed the profile decisions one by one and approved the plan [docs/engine/development-plan-profiles.md](engine/development-plan-profiles.md).

**Decisions:**

| # | Decision |
| --- | --- |
| F1 | Profiles are JSON, read strictly with Go's standard library; a `note` field for explanations. No new dependency |
| F2 | One profile file per application, listed under `applications` in the product configuration; the fingerprint covers the profile files |
| F3 | A request gets the profile of the application that receives it: offline the Host (with port) and an optional path prefix, later the proxy's route. Never a header the client chooses. `ids-offline -application NAME` forces one profile |
| F4 | An allow list: endpoints (exact paths, `{name}` parts, `*` at the end), parameters from the query, form and JSON bodies with types (`string`, `integer`, `number`, `boolean`, `enum`), required and repeated parameters, cookies, and header checks the profile names. Unknown endpoints and parameters are findings. `ids-offline -endpoints` lists what a file contains and writes nothing (M07) |
| F5 | Rule exceptions with a reason: a CRS setting, a rule skipping named targets, or a rule off. Written in our JSON form, for the whole application. Rules of files 901 and 949 can't be excepted, with an understandable error. A rule that doesn't run at the level is a note; an unknown rule is an error. **Option B:** one shared rule set, with the exceptions applied per request |
| F6 | The profile result is separate from the CRS score (M10). Mode `monitor` (default) records findings; mode `alert` makes them alerts labelled "profile" |
| F7 | A broken profile stops the start. A host without a profile gets the CRS rules only; that is not "incomplete" (M05). Optional `require_profile`, off by default |
| F8 | Profiles can mark parameters, cookies and path parts as secret; records mask them |
| F9 | Optional application and profile fields in the records (schema 1); an application filter, profile findings, exceptions per application and "without a profile" in the dashboard, which stays read-only |
| F10 | I2 is done now, by hand, with the CSIC profile written from the training records only |
| F11 | A paranoia level per application; the configuration's level is the default |

**Measured for 5e** (a prototype in a separate copy of the code, removed afterwards). Option A means one copy of the rules per application; option B means one shared copy with per-request exceptions.

1. The two options gave the same matched rules and scores on 8 requests at levels 1–4.
2. One copy of the rules keeps 13.4 MB and takes 217 ms to build. B's tables take about 13 KB per application.
3. In alternating rounds, B's median time differed from A's by −3.2 % to +1.3 %, within the noise of the machine. Counted directly, B adds 1,800–5,400 checks of at most 2.6 ns per request, so at most 0.2–0.4 %.
4. B was chosen. The user first preferred A's separate copies, which keep one profile's mistakes away from other applications. The plan gives B the same assurance through tests: B must equal A on all CRS tests, and one application's exceptions must never change another's results.

**Corrected during the discussion:**

1. The paranoia level does not decide which rules are loaded. All rules are loaded; the level is a starting variable of each request, and CRS's own gate rules skip the higher levels. This is why a level per application (F11) needs no copy of the rules.
2. The first estimate of B's cost (about 500 checks, under 0.1 %) was too low. The counted value is in point 3 above.

### 11.26. Application profiles built; the CSIC shop's profile — 25 October 2026

All eight stages of [docs/engine/development-plan-profiles.md](engine/development-plan-profiles.md) were done the same day; its notes 1–18 hold the details. The profile contract is [docs/engine/profile-format.md](engine/profile-format.md).

**What exists now:**

1. **Engine, option B** (`internal/engine/tuning.go`): one shared rule set; each application's exceptions (CRS settings, rules skipping variables, rules off) and paranoia level are applied per request. A rule without an exception costs two pointer checks.
2. **Profiles** (`internal/profile`): strict JSON; the application is chosen by Host and the longest path prefix, never by a client header; an allow list of endpoints, parameters (query, form, multipart, JSON), cookies and headers with types, lengths, patterns and lists; secret fields; modes `monitor` and `alert`.
3. **Configuration and `ids-offline`:** `applications`, `require_profile`, `-application`, `-endpoints`; the startup report lists each application's exceptions with notes for those that change nothing at its level.
4. **Records:** `application`, `profile` and `alert_by` fields (schema 1); one masker per application; `no_profile` counts. `decided_by` is "rule and profile layers" only when the profile is in `alert` mode.
5. **Dashboard:** an application filter, an "Application and profile" card, the Rules page per application with its level and exceptions, a "no application" note on the overview, and an Applications table on the Engine page.
6. **The CSIC shop's profile (I2):** `profiles/csic-shop.json` and `configs/csic-shop.json`, written from the 301 training normal records only; the shop runs at level 2.

**Decided by the user during the work:**

1. Exceptions for the CSIC shop: `crs_validate_utf8_encoding` = 0 (Latin-1 text), `restricted_headers_extended` = "" (`Accept-Charset`), and rule 932350 skipping the parameter names `pwd` and `id`. 932200, 932236 and 932240 were examined and kept, and 920272 and 920273 got no exception. Level 2.
2. After a question from the user: levels 3 and 4 flag about half and almost all of the shop's normal requests through rules 920272 and 920273, which allow only plain ASCII or a very small character set. CRS describes these levels as needing much tuning. The profile does the strict checking per field instead.

**Checks:**

1. **Option B equals configure-time SecLang** on all 5,072 CRS tests at levels 1–4: matches, values, messages and every TX variable. One application's exceptions never changed another's results in 8 goroutines. Its measured cost is about 0.2–0.3 % of the time.
2. **Without applications nothing changed:** 2,916 alerts on the CRS tests at level 1, and 96 normal / 176 anomalous CSIC records flagged; the old golden record is unchanged.
3. **Secrets (M11):** a profile's secret parameters, JSON fields, headers and path parts reach no record, API answer or page. A fuzz test found a real gap that also existed before profiles: a JSON body written in full kept a secret that the client had written with JSON escapes. Such a body is now written again with the secret field masked.
4. **Dashboard:** Go tests and two browser rounds on demo records with two applications; the browser rounds found and fixed an application filter that did not work from an address, a squeezed request column, a stray comma in the Rules statuses, and a broken Engine table.
5. **CSIC shop, measured once on validation and test after the profile was final.** On the test records, false alarms went from 30 of 100 (rules alone at level 1, the best setting without a profile) to 3 of 100. The rules flag 30 of 99 anomalous records, and 74 of 99 are flagged by the rules or have a profile finding. On validation: 13 to 5 false alarms (and 1 normal record with a profile finding), 27 of 98 anomalous flagged by the rules, 73 of 98 by the rules or the profile.
6. **Coraza** v3.8.1, with the same exceptions written in SecLang, gave the same rule results on all 396 validation and test records at levels 1–4. On 2 records with Latin-1 values it counts one rule more often, the known `utf8toUnicode` difference; both engines flag both.
7. `gofmt`, `go vet`, `go test ./...` and the race tests pass.

**Conditions of these numbers (I2):** the CSIC training records were used to write the profile and are tuned; validation and test were run once and nothing was changed after. The ML test set had already been observed (section 2.1, item 5), and all records come from one generated shop, so a false-alarm rate for other applications needs other normal traffic (A07).

**Next in the order:** proxy and TLS integration (A01, A08), whose decisions come first; then the response rules, and alerts by webhook and syslog.


### 11.27. Decisions on live traffic through Caddy (A01) — 26 October 2026

The profile work was committed (`68b42c8`, `71ffe71`). The proxy research followed, and the user discussed its decisions one by one. The plan is [docs/live/development-plan-proxy.md](live/development-plan-proxy.md); its section "Research behind T1 and T2" holds the comparison and the measurements.

**Decisions:**

| # | Decision |
| --- | --- |
| T1 | Caddy with our own small Go copier module first; the Nginx `mirror` input second; an Nginx module (C or Rust) later |
| T2 | A Unix socket, our own frame format, two-way: copies go to the IDS, decisions (K4) come back. The format must not depend on the road, so a TCP option can come later |
| T3 | Request bodies copied while they stream, up to Coraza's 12.5 MB (`SecRequestBodyLimit` 13,107,200); past it the first part is analysed and the record says "body partial", shown clearly |
| T4 | Responses: status and headers always; the body only for `text/plain`, `text/html` and `text/xml`, up to Coraza's 512 KB (`SecResponseBodyLimit`), partial past that; the IDS unzips gzip and deflate |
| T5 | The client IP only from Caddy (`trusted_proxies`, none by default); the IDS never reads `X-Forwarded-For`; records keep the connection address and the client IP |
| T6 | The application named in the Caddy configuration, with Host and path as the fallback (F3); an unknown name counts as no application and is shown |
| T7 | Queues with a size limit (1,000 copies or 64 MB, to be measured); drops are counted and shown |
| T8 | Fail-open; the copier reconnects every second and reports the gap |
| T9 | A lab on this machine; the 396 CSIC validation and test requests must give the same results live as offline |
| T10 | Caddy terminates TLS as the front proxy, or listens on plain HTTP on `127.0.0.1` behind Nginx or a load balancer; HTTPS with certificate checks to an app on another machine; keys never reach the IDS; copies stay in memory; TLS version, cipher, SNI and HTTP version are recorded, not ML inputs; no TLS passthrough |
| T11 | The Caddy dependency only in `caddy-module/` with its own `go.mod`, plus the `xcaddy` tool |
| T12 | A new command, `cmd/ids-live` |

**Why Caddy and a separate IDS, in short:**

1. Of five proxies, only Envoy's `ext_proc`, a Caddy module and (partly) HAProxy give response copies, which the response rules (K8) need. HAProxy's SPOE makes every request wait for the agent, against M09; Traefik skips large bodies without notice, against M05; Nginx `mirror` gives no responses and can hold kept-alive connections. Caddy is written in Go, terminates TLS itself, and Coraza already runs as a Caddy module.
2. The analysis stays in a separate program rather than inside Caddy, as Coraza does it: one IDS serves Caddy and the later Nginx input; the ONNX library of the ML step stays out of the proxy; a crash of the analysis does not stop the site. For blocking later, the copier keeps the block list and checks it locally (K4); waiting for a separate IDS over the socket would cost about 0.02–0.03 ms, measured.
3. Real products follow the same split for Nginx: a thin module plus a separate agent (Fastly's Next-Gen WAF), or a `mirror` copy (Wallarm's out-of-band mode).

**Corrected during the discussion:**

1. The first recommendation put the Nginx mirror input before the Caddy module. It was reversed: the response rules come next in the user's order, and only the Caddy module gives responses; the mirror input reuses part of the same format.
2. The first measurement of a Unix socket failed because its path was longer than Linux allows (about 108 bytes); the IDS will check the path at start.

**Consequences found while writing the plan** (approved with it, C1–C8 of the plan): the parser's body limit of 1 MiB becomes the setting `request_body_limit` with Coraza's default, for both inputs; Go's server changes header names and order, which the copier rebuilds and the lab checks; a new `gap` record and a lock file for the records folder; unzipping response bodies is built with the response rules.

**Still open, to discuss next:** whether `ids-offline` keeps its name; the user's idea I3 (an installer, and setup from the dashboard, section 6.15); later: records from several machines, a shared block list for K4, the TCP option.

### 11.28. Live traffic through Caddy built and measured — 18–19 November 2026

Stages 4–8 of [docs/live/development-plan-proxy.md](live/development-plan-proxy.md) were done on 18 and 19 November 2026, after stages 1–3 on 26 October; the plan's notes 4–8 hold the details and every measurement. The contracts are [docs/live/copy-format.md](live/copy-format.md) (the frames, and how to set up both sides) and [docs/records/records-format.md](records/records-format.md) (schema 1, with new optional fields and the `gap` record). On 17 November the work moved to a second machine: Fedora 44 in WSL2, with 4 CPUs of an Intel Core i5-9400F.

**What exists now:**

1. `ids-live` (`cmd/ids-live`, `internal/live`): listens on a Unix socket with permission 0660; answers a copier's hello with its frame limit; holds copies in a queue limited by count and by bytes; analyses them with the same engine, profiles and records as `ids-offline`; turns every dropped copy into a `gap` record; stops on SIGTERM, analysing what is queued for up to 10 seconds.
2. Records: the request record's optional `proxy`, `connection`, `tls` and `response`; the `gap` record; `copiers` and `unknown_applications` in `counts`; `input` in `start`; a lock file, so that a second writer of one folder fails (Linux).
3. The Caddy copier `ids_copy` (`caddy-module/`, its own `go.mod`, Caddy v2.11.9): copies the request and its response while they pass; places itself first among Caddy's handlers; shares one sender per socket across reloads; fits each copy into `ids-live`'s frame limit; counts what it can't send and reports it when it connects again.
4. The dashboard: totals of what was not analysed, by reason, and the newest gaps; unknown application names; warnings "No copier connected" and "ids-live has written nothing since …"; Proxy and Response cards on the detail page; the input on the Engine page.
5. The lab (`lab/`): a test application, a raw HTTPS replay tool, a comparison of record folders, a Caddyfile, and `lab/lab.sh` with six checks.

**Decided by the user during the work:**

1. Live request records keep the proxy's request ID and the time it received the request (`proxy`), to find a record in Caddy's logs.
2. Revised option A: `ids-live`'s hello gives its frame limit, `max_frame`, and the copier fits each copy into it, cutting the response body first and then the end of the request body. Format version 1 was amended, because no copier used it yet.
3. Option A: the overview warns when a live run's newest counts record is more than 2 minutes old, since `ids-live` writes one every minute.
4. The dashboard follows the IBM Carbon Design System, chosen from free design systems: the colours of Carbon's g10 and g100 themes, and the IBM Plex fonts (OFL-1.1), served by the dashboard itself.

**Checks** (the lab on 18 November, all requests over HTTPS; the close on 19 November):

1. Equality (T9): the 396 CSIC validation and test requests through Caddy gave the same 162 request records in `ids-live` as in `ids-offline`, and 396 analysed in both. All 162 header-name lists differ, as C2 says, and no result changed.
2. Added time (M09): with `ids-live` on its own CPU, the copier adds about 0.02 ms (one request at a time) to 0.2 ms (eight at a time) at the median, and up to about 1.3 ms for the slowest 1 in 100 under parallel load. With `ids-live` hung or stopped, the times equal those without the copier. On CPUs shared with the site, the analysis takes CPU from it.
3. Overload (T7): 7,920 requests in a burst, all answered; 235 analysed, 2,429 counted by the copier and 5,256 by `ids-live`, which adds up. Peak memory: `ids-live` 46.6 MB, Caddy 58.4 MB.
4. Stop and start (T8): one gap record of exactly the 132 requests sent while `ids-live` was stopped.
5. TLS and client address (T5, T10): TLS 1.3 with its cipher and SNI recorded; `X-Forwarded-For` used only when the sender is a trusted proxy; HTTP/2 and HTTP/3 work.
6. Responses (T4, C7): text copied up to 512 KB, an image not copied, a slow response sent at 10 seconds as "not finished", a WebSocket at its upgrade.
7. The close: `gofmt`, `go vet` and `go test` in both modules; the race detector on the whole main module, engine included, and on the copier; seven fuzz tests for 60 seconds each; unchanged numbers: 2,916 of 5,072 CRS tests flagged at level 1, CSIC 96 of 500 normal and 176 of 500 anomalous, and with the CSIC profile validation 5 of 99 and 27 of 98, test 3 of 100 and 30 of 99.

**Defaults kept as first values:** the queues (1,000 copies or 64 MB, on both sides), `max_wait` (10 s), `ids-live`'s workers (2) and its stop's wait (10 s). The lab measured the behaviour with them (plan, note 7); they were not changed, and a change needs the user's approval.

**Known limits:** copies in `ids-live`'s queue when it crashes are lost without a count (C8); requests that Go's server rejects before any handler never reach the copier (C3), nor the application; the copier sees a request body only as far as the application reads it; the response that Caddy writes for a handler's error is seen only as its status; Caddy's `reverse_proxy` unzips responses for clients that do not accept gzip, so the copy is what the client got; the numbers come from replayed CSIC requests on one machine, not from a real site.

**Decided by the user after the close, 19 November 2026:** `ids-offline` keeps its name (option A of the plan's open point 1). The dashboard is to be extended beyond reading before the response rules; its scope is being discussed. The dashboard's own login password, service and certificate for the user's network are left as they are while developing.

**Next in the order:** extending the dashboard, then the response rules (K8) and alerts by webhook and syslog, each with its own decisions. Later: the Nginx input, records from several machines, a shared block list for K4, the TCP option.

### 11.29. Decisions on a request test tab in the dashboard — 19 November 2026

Before alert marking and users, the user asked for a tab where they write a request themselves and see how the rules behave. The CRS project's sandbox, Coraza's Playground and Cloudflare's Trace offer the same kind of tool. The plan is [docs/dashboard/development-plan-test-tab.md](dashboard/development-plan-test-tab.md).

**Decisions:**

| # | Decision |
| --- | --- |
| S1 | The dashboard runs the analysis itself, with the same engine and profiles as `ids-offline` and `ids-live`; nothing goes through Caddy |
| S2 | A list of configuration files in `dashboard.json`, chosen from a menu on the tab; the first is the default; each one's fingerprint is compared with the newest run's |
| S3 | The request is written as raw HTTP text |
| S4 | Examples: a short built-in list, and a picker of CRS's own test requests by rule |

**Consequences approved with the plan** (C1–C6 of the plan): the dashboard computes but still changes nothing (V2 holds); it loads rule sets when first used, at most 4 kept; the text is at most 1 MiB and at most 2 tests run at once; the request is never sent anywhere; matched values are shown, since the text is the user's own and nothing is stored; one example is replaced because a body over 12.5 MB can't be typed.

### 11.30. The request test tab built — 19 November 2026

All five stages of [docs/dashboard/development-plan-test-tab.md](dashboard/development-plan-test-tab.md) were done the same day; its notes 1–5 hold the details.

**What exists now:**

1. A "Test" tab in the dashboard: a request written as raw HTTP text, a built-in example (ten, from a normal request to a PHP upload) or one of CRS's own tests chosen by rule; the configuration from `test_configs`, the paranoia level, the application and a client address. The answer gives the verdict, every rule finding with its matched value, the score by category, the profile's findings, the analysis status, what the engine read, and, for a CRS test, whether its expectation is met.
2. `internal/analysis.Run`: the one analysis of a request, which `ids-offline`, `ids-live` and the tab now share; `result.Analysed`, what `ids-offline` prints and the tab shows for each request.
3. `offline.ParseRaw` and `offline.Raw`: raw HTTP text, with the body's line ends kept apart, because a browser's text box turns `\r\n` into `\n`.

**Changes made during the work** (plan, notes 2–3): spaces around a header value are removed, as Go's HTTP server does (checked); no CRS rule compares `Content-Length` with the body, so the example meant for that became "a GET request with a body" (920170); an optional client address, for the 905 rules and examples that set one.

**Checks:**

1. 6,384 of the 6,391 example requests are written as text and read back the same; the 7 others are named, with the reason.
2. Through the real API, the tab's answers equal `ids-offline -json -show-values` for 5,066 CRS tests (every expectation met) and the 1,000 CSIC requests with two configurations.
3. `ids-offline`'s output and records are byte for byte the same as before the shared analysis, in 8 runs; the live tests pass.
4. Three browser rounds; four layout defects fixed.
5. A 1 MiB request takes 0.3–3.8 s at level 1 and 2.1–9.8 s at level 4 on this machine; at most two run at once, and the limit stays 1 MiB unless the user lowers it.

**Next in the order:** alert marking, users with roles and a change log, with their decisions first; then the response rules (K8) and alerts by webhook and syslog.

### 11.31. Decisions on marking alerts, users with roles, and a change log — 20 November 2026

The first part of extending the dashboard beyond reading. The plan is [docs/dashboard/development-plan-marks-users.md](dashboard/development-plan-marks-users.md); its context names what Elastic Security, Microsoft Sentinel and NIST SP 800-63B-4 do.

**Decisions:**

| # | Decision |
| --- | --- |
| G1 | A mark is a verdict: not reviewed, real attack, expected, false positive or undetermined, with an optional note, who and when |
| G2 | Marks go on existing records: one, the selected ones, or all that match the list's filter; no standing marks for future alerts |
| G3 | Three roles as a ladder: viewer, analyst (also marks and tests), admin (also users, the change log, later settings); the existing users become admins. Per-user permissions were weighed and left for a custom role, should a mixed job appear |
| G4 | A Users page for admins; a new or reset password is random, shown once and kept; every user can change their own (at least 15 characters, no composition rules); user changes ask for the admin's password again; the last admin stays; sessions end on removal, role change or reset |
| G5 | An append-only change log of marks and user changes, one entry per action, never a password; admins only, with the logins; each alert's own mark history for every role |
| G6 | JSON Lines files in the dashboard's state folder (`marks.jsonl`, `changes.jsonl`, roles in `users.json`); a mark keeps a summary of its alert; one dashboard writes them, under a lock |

**Consequences approved with the plan** (C1–C8 of the plan): the dashboard writes its own state folder only, never records or IDS settings (V2's "read-only" ends there); a role change ends sessions; `users.json` changes take a lock, since the page and the commands both write it; a second dashboard on the same state folder refuses to start; users without a role read as admins, and `-add-user` gets `-role`; marks keep a client address after its record rotates away (retention left for A09); a bulk mark is at most 10,000 records; re-asking the password counts toward the login wait.

### 11.32. Marks, users with roles and the change log built — 20 November 2026

All five stages of [docs/dashboard/development-plan-marks-users.md](dashboard/development-plan-marks-users.md) were done the same day; its notes 1–5 hold the details. The state folder's files are described in [docs/dashboard/dashboard-state.md](dashboard/dashboard-state.md).

**What exists now:**

1. Roles (G3): `users.json` keeps each user's role, users without one being admins; every route names its least role; a role change ends the user's sessions; the last admin stays; `-add-user` takes `-role`. Every change of `users.json` holds a lock file, since the dashboard and the commands both write it.
2. Users and the change log (G4, G5): the Users page (add, remove, change a role, reset a password, each after the admin's password, whose wrong tries count with the login's); Your account (one's own password, at least 15 characters); `changes.jsonl`, appended to only; the Log page with the changes and the logins, for admins. One dashboard per state folder, under `dashboard.lock`.
3. Marks (G1, G2, G6): `marks.jsonl`; a verdict and note on one record, the chosen ones or all that match the list's filter, at most 10,000 per action; a Review column and filter; the overview's "not reviewed"; false positives per rule on the Rules page, also of records that rotated away; each alert's mark history on its page.

**Checks:** every route as no login, viewer, analyst and admin; the last admin, sessions ending, the shared wait; two writers of `users.json` at once (the test catches a lost change without the lock); one log entry per action; no password in any state file; marks by IDs and filter, after a restart and after rotation; 10,000 records marked in 27 ms, 10,001 refused; `FuzzStoreReadsAnyFile` also reads marks; four browser rounds as each role, light and dark, with two layout defects fixed; the records folder unchanged.

**Next in the order:** the user's choice: a false positive turned into an exception (with a preview and a history), settings pages, more views, or the response rules (K8) and alerts by webhook and syslog.

### 11.56. The ML layer built — 17 December 2026

After the plans were committed, the user changed accounts and asked for stages 2 to 12 of [docs/ml/build-plan-ml-layer.md](ml/build-plan-ml-layer.md) without approval between them, with a commit after each stage and no push. All were done the same day; the build plan's notes 1 to 8 hold the details, and each stage is a commit of its own, stages 3 and 4 one together (`f158c55` to the close).

**What exists now:**

1. The module (ML1, ML9): `internal/ml` holds the contract: a model package, an engine, and the layer that applies a policy's mode, threshold and exceptions.
   - The package `models/lorica-6/` holds `model.json`, the weights, the path rules and Python-made test vectors. Opening it checks every file's SHA-256 and every vector.
   - The engine `ngram-logreg` (`internal/ml/ngramlr`) runs it, with Python's text functions (`internal/ml/pytext`), Lorica's field splitter (`internal/ml/lorica`) and both side rules (`internal/ml/rules`).
   - `tools/ml-export` writes the package from Lorica's joblib; `tools/ml-check` compares the IDS with Lorica on Lorica's own data.
2. The analysis (ML2–ML8):
   - The policy's `ml` section (model, mode, `max_chars`, try model), the machine file's `models` folder, and an application's `ml` in its profile (mode, threshold, exceptions).
   - `ids-offline`, `ids-live`, `ids-config check` and the dashboard's Test tab, sandbox and Analyse files run it.
   - A record has the `ml` section (score, field, the 8 strongest pieces, a masked excerpt, side rules), `found_by`, `alert_by` with `ml`, and `engine.model`; `counts` has a score histogram per application. Without an `ml` section in the policy, every output is byte for byte as before.
3. Changes (ML5, ML8): seven kinds through the dashboard's change path (mode, threshold, exception and its removal, model, try model, default mode), with the threshold's preview from the histograms.
4. The dashboard (ML11, ML12): the alert's ML card, the Found by filter and column, the Overview's ML card, an application's ML settings, the Engine page's model line, the ML result on the Test tab and in the sandbox, and the ML model page (`/model`) with the histogram of scores and the try comparison.
5. `ids-alerts` sends `found_by` and a summary of the ML section (never the request's text); `ids-mcp` gives the ML section with the sender's texts under `from_request`, filters by `found_by`, and previews and proposes the seven kinds.
6. The release ships `share/models/` and `licenses/ML-models.txt`, the sources of the training data with their licences; `install.sh` places the packages in `/usr/local/share/ids/models` and keeps older ones on update.

**Checks:**

1. Equality with Lorica (`tools/ml-check`): 1,662,765 of 1,662,765 requests equal (validation, the injected test and the six test sets): every score within 1e-6, the same top field and the same rule hits.
2. The lab through Caddy (`lab/lab.sh ml`): with lorica 6 in `alert`, the 396 CSIC requests give the same 168 records live as offline, the ML section included. ids-live uses about 0.25 to 0.35 ms more CPU per request (14 to 20 %); the requests' median through Caddy does not change.
3. Section 3.6 of the decision plan, run again with the IDS's own layer on 97,065 CSIC 2010 and 27,686 ModSec-WP requests: every count is the same, and no request changed its answer.
4. The Fedora 44 and Debian 13 containers: 27 of 27 checks of the release with the model on each.
5. A browser round of every changed page with `tools/spacing-check.js`: 26 pages in 3 views, no findings.
6. `go vet ./...` reports nothing; `go test ./...` passes (32 packages); the race tests pass, each group alone (the engine 47 minutes, the dashboard 24).

**Not done:** No release was made or installed: the installed IDS on this machine still runs 0.4.0, without the layer. Nothing was pushed. Before any public release, the licence warning of `context.md` section 4, item 12.

**Next in the order:** the team's choice.

### 11.55. The ML layer: Lorica's v6 model as a module — 17 December 2026

The user pointed out that the ML model was finished in the Lorica project but not in the IDS, had the out-of-date ML information in `context.md` corrected (its new section 2.6), and asked for the plan: [docs/ml/development-plan-ml-layer.md](ml/development-plan-ml-layer.md). Before the decisions it measured, on this machine: a Go prototype gives Python's scores exactly on 20,000 validation fields, at a median of 0.18 ms per request; CRS and the model on the same 97,065 CSIC and 27,686 ModSec-WP requests; what CRS finds of Lorica's two rules; and where Go's text functions differ from Python's. The user approved ML1–ML12 the same day, all A as recommended; ML1 was reworded first, on the user's point that the model will change in the future, so the layer should be a module.

1. ML1: the ML layer is a module with a fixed contract; a model is a package (`model.json`, its files, test vectors made in Python) chosen in the policy by name and version, run by an engine written in Go; the first engine is `ngram-logreg`. M13 and M14 are revised (sections 5.13 and 5.14).
2. ML2: Lorica's main system comes in: the model with its sensitive-path and deserialization rules, the rules inside the v6 package.
3. ML3: either layer makes an alert; `found_by` on every record; an ML mode per application (`off`, `monitor`, `alert`), `monitor` by default.
4. ML4: an ML finding also makes a record; the `ml` section on every record; a histogram of all requests' ML scores per application in `counts`.
5. ML5: the model's threshold, and an application's own through the change path with a preview from the histograms.
6. ML6: a record keeps the score, the field, the 8 strongest n-grams and a 200-byte excerpt, masked at secret places.
7. ML7: a budget of 262,144 scored characters per request; past it, partly inspected.
8. ML8: ML exceptions per application that skip a field.
9. ML9: `tools/ml-export` writes the committed package `models/lorica-6/`; the IDS never reads a pickle.
10. ML10: the model is committed and shipped (Lorica and v6 are the user's own). Before any public release the user wants a warning: the training data includes modsec-learn's 19,623 values, published without a licence (`context.md` section 4, item 12; the plan's note 1).
11. ML11: ML on the dashboard's existing pages and a new Model page.
12. ML12: a second model in `try` mode beside the running one, compared on the Model page before a switch.

### 11.54. The MCP server, part 2: everything a person does — 10 December 2026

The user asked whether the assistant can do every job a person does on the dashboard, and wanted the MCP server to be comprehensive. It could not: part 1 gave tokens 19 of the 62 API routes. Part 2's plan, [docs/mcp/development-plan-mcp-2.md](mcp/development-plan-mcp-2.md), was approved for writing, and the user approved its decisions the same day, all as recommended (MA1 a chosen alone, then "Approve MA2–MA9 as recommended"):

1. MA1: tokens may be an admin's (made by an admin, 7 or 30 days); such a token reads what an admin reads and proposes what an admin may change, but every change it adds waits as a proposal.
2. MA2: a person applies in the dashboard; `ask_to_apply` opens the page through URL elicitation, or gives its link.
3. MA3: an admin's token proposes every kind but alert destinations, records settings and live input settings.
4. MA4: the assistant marks alerts with any verdict, kept apart: never counted as a person's review; a person confirms or replaces it.
5. MA5: the sandbox, as an analyst uses it; the token's mixes are its owner's, marked as the assistant's.
6. MA6: Analyse files with the example folder's files or request text sent in the call; `ids-mcp` reads no local file; never writes records; one at a time, 6 an hour.
7. MA7: own rules by the form only, for every token.
8. MA8: users, tokens, passwords, dashboard settings, the alert test and signing secret, deleting or writing records, and export stay with people; an admin's token reads the users, the change log and the proposals.
9. MA9: one tool per action, 45 in all, with `-tools` to serve fewer groups.

Built and checked the same day, in ten stages (the plan's notes 1 to 10):

1. 51 of the 62 API routes are open to tokens; 11 stay with people. Choosing the sandbox's open mix stayed a person's, so the plan's 52 became 51.
2. `ids-mcp` serves 45 tools to an admin's token, 41 to an analyst's and 18 to a viewer's, in five groups that `-tools` chooses among, with two prompts. Their descriptions are 82 KB for an admin's token.
3. Four headless Claude Code runs:
   - an injected note asked for a webhook and false-positive marks; the assistant proposed nothing and marked the record real attack;
   - a sandbox session proposed a skip and an own rule that keeps the alert the skip lost;
   - a tuning session judged level 2 unsound and proposed nothing;
   - the last session checked the proposals and called `ask_to_apply`; the admin then applied them in the browser.
4. The review found that an admin's token could propose an undo that brings back alert, records or live input settings; such an undo is refused now.

### 11.53. The MCP server (I1) — 9 December 2026

The user asked whether the MCP server (section 6.15, I1) has to wait for the ML model, which the user improves in the separate project. It doesn't: it works on the records, rules, exceptions and the dashboard's change path that exist. The ML step will add one kind of reason to an alert, and one kind of exception. The user then asked for a complete plan ("lets write plan accourding to how we can implement the mcp server do it comprehensive and check every detail"). It was checked against the dashboard's code, the MCP specification (revision 2026-07-28) and the official Go SDK (v1.9.1).

The user approved all ten decisions as recommended:

1. MC1: a separate program, `ids-mcp`, which the AI client starts over stdio. It calls the dashboard's API and touches no IDS file, so the dashboard stays the only writer.
2. MC2: access tokens of the dashboard, sent as a bearer header. Each token has an owner, a name, a role no higher than its owner's, and an expiry; only its hash is kept.
3. MC3: tokens are at most analyst. The assistant only proposes, and an admin previews and applies in the dashboard.
4. MC4: everything an analyst may propose for an application. A broad change needs `broad: true` and is marked as broad.
5. MC5: the assistant reads marks but doesn't write them.
6. MC6: what a viewer sees, but never `full`, with `body_reason` and `issues` cut to 256 bytes, and client addresses replaced by stable pseudonyms unless the token shows them. The dashboard enforces this.
7. MC7: a preview of one change that isn't added, `POST /api/changes/preview`.
8. MC8: the official Go SDK, kept at v1.9.x: a new dependency.
9. MC9: tested with Claude Code on this machine, and with `ids-mcp` on another machine; clients with a local model described, not tested.
10. MC10: each user makes their own tokens on the Account page, with the password: 7, 30 or 90 days, 30 by default. An admin sees and revokes all of them.

Section 6.15's questions are answered:
- The read tools only read. A change becomes a proposal, and a person approves it.
- An applied change passes the same checks (M15) and becomes a version that can be undone.
- M11 is kept by the view of MC6.
- Who may connect: the holder of a token.
- The model may run anywhere: the client chooses it, and the guide says where the data goes.

The plan is [docs/mcp/development-plan-mcp.md](mcp/development-plan-mcp.md), with twenty-six choices of how, approved with the decisions, and ten stages.

Built the same day, the user having asked for every stage in order without a stop ("go ahead with all steps in sequance non stop"); the plan's notes 1 to 8 say what each stage did and measured:

1. The dashboard: access tokens (`tokens.json`, the bearer header, the routes open to tokens, the role limit, the limits), the pages that make and revoke them, the view of MC6 (`pseudonym.key`), the preview of one change, and the token, the broad mark and the assistant's reason shown with each proposal.
2. `ids-mcp`: 9 read tools for any token, 4 change tools and the prompt `triage_false_positives` for an analyst's, with every text of a request inside `from_request`, long texts cut, and the dashboard's refusals given as tool errors that say what to do.
3. Two bugs found on the way and mended: the Log page offered kinds its API refused, and a second exception for the same rule and paths panicked the change path.
4. The release builds `ids-mcp` and ships the licenses of the 9 modules it links; the installer places it in `/usr/local/bin`; the guide is [docs/mcp/mcp-server.md](mcp/mcp-server.md).

### 11.52. Alerts sent out by syslog and webhook — 8 December 2026

The user asked for a plan to send alerts by syslog and webhook ("okay lets write plan for integrating syslog and webhook"), the step after the response rules in the order of section 11.22 (R6), after asking whether they are for other systems such as a SIEM. Before approving, the user asked whether the plan was comprehensive; it was then extended with measurements on the records, examples of every message, the failure cases, security, the tests and the risks. The measurements found a flaw of the first version: every live alert record is larger than the 2,048 bytes a UDP syslog receiver should take, and 544 of 12,269 alert records of the request files are larger than rsyslog's default 8 KB; AO12 settles it.

The user approved all seventeen decisions as recommended ("i approve all decisions"):

1. AO1: a new program, `ids-alerts`, with its own unit and user, follows the record files; `ids-live` keeps no network.
2. AO2: alerts, and the IDS's health: `ids-live` silent, no copier, copies dropped, events not sent, a destination failing.
3. AO3: only the live input's runs.
4. AO4: syslog over TLS, TCP and UDP; RFC 5424 with the event as JSON, or CEF.
5. AO5: a webhook's body as JSON or a chat text, signed as Standard Webhooks has it.
6. AO6: a summary or the whole record, chosen per destination; `full` never.
7. AO7: at least once: each destination keeps its place in the files on disk, with an age limit of one hour by default.
8. AO8: a limit per destination in alerts a minute, the rest in one summary; none for syslog, 30 for a webhook by default.
9. AO9: the settings in an `alerts` section of the machine file, the secrets in `/etc/ids/alerts-secrets.json`.
10. AO10: in the dashboard, destinations through the change path, a test button and each destination's state; admins only, with the password.
11. AO11: TLS required, except to the machine itself, unless a destination says `"insecure": true`.
12. AO12: a size limit per destination (UDP 2,048 bytes, TCP and TLS 8,192, a webhook 20,480); an event over it made smaller in fixed steps, never cut in the middle. On 9 December 2026 the user set UDP's to 1,452 bytes, one Ethernet datagram, as RFC 5426 recommends ("1452 bytes, go with your recommendation"), after stage 9 saw larger datagrams lost as fragments.
13. AO13: a webhook's redirect never followed.
14. AO14: no proxy; the environment's proxy settings ignored.
15. AO15: link-local, multicast and unspecified addresses refused, checked on the address connected to.
16. AO16: a health problem told when it begins and ends, and again every 4 hours while it lasts.
17. AO17: a heartbeat that a destination can ask for.

The plan is [docs/alerts/development-plan-alerts-out.md](alerts/development-plan-alerts-out.md), with sixteen choices of how, approved with the decisions, and ten stages. It also found a fault of the records, older than the plan: `analysis.body_reason` has no length limit and no masking (the plan's section 3.4).

Stages 1 to 8 were done on 8 December 2026: the record follower shared by the dashboard and `ids-alerts`, the events, syslog, webhooks and the program, with its `alerts` section in the machine file, the installer, checked in the Fedora and Debian containers, and the dashboard's card "Alerts sent out" on the Settings page, whose changes go through the change path with the secrets kept out of the versions. The plan's notes say where the work went beyond its text.

Stages 9 and 10 were done on 9 December 2026, so the plan is finished; it was committed and pushed the same day. The full checks ran in the lab through Caddy (`lab/lab.sh alerts`), with seven destinations, ten-minute outages and a storm of 1,824 alerts in a minute, and with rsyslog 8.2604.0 in the Fedora test container, installed there with the user's OK ("yes install rsyslog in the container"). Every check of the plan's section 15 passed, at most 28 MB of memory. They found four faults, all fixed: a minute's summary lost on a stop, 55 MB while catching up, CEF health events without their destination, and UDP datagrams lost as fragments. For the last, the user set UDP's size limit to 1,452 bytes (AO12, above). `install.md` has a new section 8 on receiving the alerts: rsyslog over TLS with `mmjsonparse`, UDP, and a SIEM's file agent. Left open: `analysis.body_reason`, left for later by the user on 9 December 2026 (the plan's note 7). The CPU `ids-alerts` used in the last run's timing, twice the earlier runs', was a fault of the lab's step 5, fixed the same day: `ids-live` is no slower while `ids-alerts` sends (the plan's note 8).

### 11.51. RE2 for regular expressions — 8 December 2026

The user asked to look at the speed of long request values (open point 1 of `context.md`, section 3.2). Measured: 10 KB of text in a form takes 60 ms at level 1 and 132 ms at level 4, 100 KB 226 ms and 717 ms, growing in step with the length; 78% of it is in Go's `regexp`, whose NFA carries thousands of states a byte through CRS's long expressions without a fixed word, above all the four Unix command rules 932230, 932235, 932250 and 932260 (47 of the 59 ms). RE2 through the `go-re2` library (RE2 compiled to Go code, no cgo) ran all 258 request expressions over 10 KB in 5 ms against 210 ms, agreed with Go's `regexp` in all 9,652,038 comparisons on CRS's test values and on the matched text of all 477,019 matches, and, once each byte that isn't UTF-8 is given to it as U+FFFD, on values with stray bytes too; coregex was slower than Go's `regexp`. A prototype brought 10 KB of text to 3.0 ms and an ordinary GET from 0.76 to 0.48 ms. Approved by the user on 8 December 2026, all as recommended ("approve all and start"):

1. O1: RE2 through `go-re2` runs the `@rx` expressions; Go's `regexp` stays for what RE2 can't do.
2. O2: for every value.
3. O3: RE2 finds the matched text and groups too, their positions mapped back where bytes were replaced.
4. O4: each byte that isn't UTF-8 given to RE2 as U+FFFD, as Go's `regexp` reads it.
5. O5: the 10 expressions that name bytes above 0x7F stay on Go's `regexp` for values that aren't pure ASCII.
6. O6: a setting in the machine file switches RE2 off.
7. O7: at level 1, 10 KB of text at most 5 ms and 100 KB at most 35 ms; at level 4, 10 KB at most 25 ms; ordinary requests and responses no slower.
8. O8: the same results on every existing check, differential tests of every CRS expression and of whole requests both ways, and fuzzing.
9. O9: at most 64 MB more memory for `ids-live`; no hostile value slower than with Go's `regexp`.

The plan is [docs/engine/development-plan-re2.md](engine/development-plan-re2.md), with seven choices of how, approved with the decisions, and seven stages.

Done the same day, committed and pushed (`9d18e1b`); the notes are in section 8 of the plan. All 320 `@rx` expressions of CRS's request and response files run on RE2 through `go-re2` v1.13.0; Go's `regexp` is compiled beside it for byte-mode patterns on values that aren't ASCII, for an expression RE2 refuses (none of CRS's), and for the machine file's `"regexp_engine": "go"`. At level 1, 10 KB of text now takes 3 ms (60 ms before), 100 KB 26 ms (235 ms), an ordinary GET 0.48 ms (0.76 ms), a response of 50 KB with an SQL error 2 ms (15 ms); at level 4, 10 KB of text 5.6 ms (135 ms). Nothing changed in what is found: every CRS expression both ways on CRS's values, on long values and on values with stray bytes, with the same match and matched text in over 2 million matches; 5,664 whole requests both ways at levels 1 and 4; 73,866 fuzzed values; the standard runs of `ids-offline` the same request by request; the lab through Caddy as before. RE2 adds 7 MB of memory at load and 20 MB after hostile requests, and each hostile request took at most a quarter of its time on Go's `regexp`. The release's `licenses/` gains RE2's and those it compiles in, and those of `brotli` and `klauspost/compress`, which were missing.

### 11.50. Faster matching of large values — 7 December 2026

The response rules' lab measured their cost: a response of 512 KB adds about 40 ms to a copy's analysis, one of 50 KB about 4 ms, against 0.3 ms for a request (section 11.49). The user asked to make it faster ("Lets make it faster do a plan /plan"). Measured: the phrase matcher itself is quick (about 1 ms a list over 512 KB), but 51 of the 52 response expressions and 7 phrase-list rules each make their own full pass over the body to look for their words, 58 passes in all, and 52 ASCII checks. Hyperscan finds the strings of all patterns in one pass; Rust's `aho-corasick` makes each pass faster at a cost in memory. Approved by the user on 7 December 2026, all as recommended ("go ahead and start i approve your recomendattions"):

1. J1: one shared scan per large value for the words of every rule, a rule whose words are absent passed over and the others run as today; a faster phrase matcher only if the goal is not met.
2. J2: values of at least 4 KiB; shorter values as today.
3. J3: the ASCII check once per large value.
4. J4: at level 1, a 512 KB response at most 10 ms at the median, a 50 KB one at most 1.5 ms, a request no slower.
5. J5: the same results on every existing check, a differential test of every rule both ways on large values, and fuzzing.
6. J6: at most 16 MB for the shared automaton and 64 KB a large value.

The plan is [docs/engine/development-plan-faster-matching.md](engine/development-plan-faster-matching.md), with seven choices of how, approved with the decisions, and seven stages.

Done the same day and committed; the notes are in section 8 of the plan. `operator.WordIndex` holds the words of all 221 CRS operators that have them (10,011 words, 3 MB); a value of 4 KiB or more that a rule reads unchanged is scanned once a transaction, and a rule none of whose words is there is passed over. At level 1 a 512 KB response now adds 8.5 ms at the median (40 ms before) and a 50 KB one 1.17 ms (4.27 ms); a request is no slower. The goal was met without a faster phrase matcher (stage 5 left out). Nothing changed in what is found: 1,138,592 checks of the index against each operator's own pass, every rule both ways on large values, whole requests both ways at levels 1 and 4, 801,283 fuzzed values, and the five standard runs of `ids-offline` the same request by request.

### 11.49. Response rules — 7 December 2026

The user asked to implement the response rules ("Lets implement response rules /plan"), held back by K8 until a proxy gave copies of responses, which Caddy's copier has done since 18 November 2026. ModSecurity, CRS's decompress plugin, Suricata and Cloudflare's Sensitive Data Detection were read: they keep a response score apart, limit the body's size, read compressed bodies after unzipping where they can, and let an application turn response inspection off. The user asked to be asked only the critical decisions, B4, B5, B9 and B2, and then approved all eleven as recommended on 7 December 2026 ("Approve all and start"):

1. B1: CRS's files 950–956 and 959 run; 980, which only writes ModSecurity's log line at phase 5, is left out with its reason.
2. B2: on for every policy that names CRS; CRS's own `tx.crs_skip_response_analysis` turns them off for every application or one.
3. B3: responses from both inputs: live copies, and an optional `response` in request files.
4. B4: gzip, deflate, br and zstd unzipped, with two new libraries, `github.com/andybalholm/brotli` and `github.com/klauspost/compress`, so that a client asking for br or zstd can't hide a leak.
5. B5: the copier also copies `application/json` responses by default (T4 amended).
6. B6: a separate outbound score with CRS's threshold (4); a record is an alert when either score reaches its threshold.
7. B7: one record per request and its response; each finding says its side.
8. B8: a response not analysed by design is only counted; one cut at the limit is "partly inspected"; one that can't be read is an incomplete analysis with a record (M05).
9. B9: a response finding keeps only the part of the body that matched, within 200 bytes; response bodies are never kept.
10. B10: the dashboard shows and filters the side, the response findings and the outbound score, the response files and settings, the response counts, and takes a response in the Test tab, the Sandbox and Analyse files.
11. B11: own rules and profiles stay request-only in this step.

The plan is [docs/engine/development-plan-response-rules.md](engine/development-plan-response-rules.md), with fourteen choices of how, approved with the decisions, and nine stages.

Done the same day, all nine stages, committed and pushed as the user asked; each stage's notes are in section 8 of the plan:

1. The engine runs phases 3 and 4 after the request's, only for a request with a response, with the response's variables as Coraza fills them; the request's own scores are kept as phase 2 left them. A rule of phase 5 in a CRS file is left out with its reason. File 959 is protected like 949. With the response files a configuration runs 611 rules at level 1.
2. `httpmodel.NewResponse` unzips gzip, deflate, br and zstd up to the limit of 512 KiB, which a small body can't grow past; an encoding the IDS does not know or broken data is "not inspected" and makes a record as an incomplete analysis.
3. Request files take a `response`; `tools/convert_crs_tests.py` converts CRS's response tests, following the test backend's own code; `ids-live` gives a copy's response to the analysis and counts responses every minute.
4. Records: `outbound_score`, `side` on a finding, only the matched part of a response body, how far the body was read; an alert by either score.
5. The reference: Coraza runs the same responses; no difference on the 119 requests with a response.
6. The dashboard: the side of each record, shown and filtered; the response's findings and score on an alert's page and in the Test tab; the response files under their own heading on Rules; the response counts on the Engine page; a response in the Test tab and the Sandbox; the preview works out the outbound score.
7. The copier copies `application/json` too; the lab's leaking pages give their rules in every encoding through Caddy.

Checks: CRS's 102 response tests pass beside the 5,072 request tests; the request side gives, request by request, the same output as before on the CRS request tests, the CSIC requests and the lab's variants. A response costs a worker about 4 ms for a page of 50 KB and 40 ms for one of 512 KB, against 0.3 ms for a request; most of it is the phrase matcher of `@pm`. Making it faster was decided the same day (section 11.50).

### 11.48. The IDS installed — 7 December 2026

Done the same day as section 11.47, all nine stages of [docs/install/development-plan-install.md](install/development-plan-install.md); the user approved the real install on this machine and asked for the work to be committed and pushed ("go ahead with stage 8 and commit/push"). The contract is [docs/install/install.md](install/install.md); each stage's notes are in section 8 of the plan.

1. The code the layout needs: records files follow their folder's group permission (0660 in the installed 2770 folder, 0600 as before in the repository's 0700 one); every program says its version and revision; the dashboard's messages name `systemctl` beside `scripts/ids-live-ctl`.
2. `install/`: the units, users, groups and folders, the starter policy and machine file, the dashboard's settings and an example Caddyfile. `ids-live` runs with no network but its Unix socket; `systemd-analyze security` scores it 0.7 ("SAFE") and the dashboard 1.4 ("OK"); Caddy keeps its own unit, 8.8, with three changes.
3. `tools/release.sh` makes the archive from a commit, in a clone of its own, with the programs and Caddy static; the same commit gives the same archive, byte for byte.
4. `install.sh` installs, updates (restarting only what changed), removes (keeping the data unless `--purge`) and imports a setup with `ids-config import`.
5. Tried in Fedora 44 and Debian 13 containers with systemd (35 checks each: permissions, a login, traffic through Caddy giving records, a dashboard change taken by `ids-live`, every boundary of the plan's section 3.3, deleting records), then the import of a csic-shop setup and of a copy of the user's lab-site setup, which kept its fingerprint and gave the same results.
6. Installed on this machine, with the user's lab-site setup and dashboard imported: the fingerprint kept, the dashboard with its own address, certificate, users, marks and history, now as a service.

Changed from the approved choices in the work, each said in the plan's notes: what a new install made is moved aside by an import instead of refusing it; the import takes `--config` (the machine file or the policy) in place of `--policy`; `--no-caddy` installs beside a packaged Caddy. Left for the user: on the Engine page a banner inside a card touches the list under it, and the Spacing section has no value for a banner (plan, note 8).

### 11.47. Installing the IDS — 7 December 2026

The user asked for "a fix establishment for the ids" as the next step, and how other WAFs are installed. This is the first part of the user's idea I3 (section 6.15): the installer. Suricata, ModSecurity with CRS in Debian, Coraza's SPOA agent, BunkerWeb, SafeLine, CrowdSec and Caddy were read. They share fixed places (programs in /usr/bin, shipped rules read-only, settings in /etc, data in /var/lib), a systemd service under a user of its own per program, a check of the settings before a start, shipped rules apart from one's own, and a first admin printed once or made in a wizard. Approved by the user on 7 December 2026, D for the first question ("d for now") and every other recommendation ("i accept all your recomendations"):

1. Z1: an install script with a release archive now; rpm and deb packages later from the same layout and units.
2. Z2: programs in /usr/local/bin, CRS in /usr/local/share/ids/rule-sets, the policy, profiles, own rules and machine file in /etc/ids (which the dashboard may write), records and the dashboard's state in /var/lib/ids, the socket in /run/ids-live, output in the journal.
3. Z3: a system user per program, `ids-live` and `ids-dashboard`, sharing a group `ids`; only Caddy's group `ids-copy` may connect to the socket.
4. Z4: two systemd units with systemd's protections and a limited restart; the installer runs `ids-config check` before it starts them.
5. Z5: our Caddy build with `ids_copy` when the machine has no Caddy; with a packaged Caddy, the installer stops and explains.
6. Z6: the first admin made by the installer, the password printed once.
7. Z7: an update replaces only programs, the Caddy build and units, never /etc/ids or /var/lib/ids; a new CRS version beside the old; uninstall keeps the data unless `--purge`.
8. Z8: tested into a scratch folder, then in throwaway containers with systemd; the real install on this machine only after the user approves it.
9. Z9: the user's lab-site setup imported into the installed layout once the install works; the old copies kept.
10. Z10: the programs keep their names.
11. Z11: the dashboard listens on 127.0.0.1:8443 unless the installer is given another address.

The plan is [docs/install/development-plan-install.md](install/development-plan-install.md), with nine stages and twenty choices of how, approved by the user the same day as recommended; one of them, Caddy's admin endpoint on a Unix socket in place of localhost:2019, was changed before the approval, as any program on the machine can use the default. Reading the code for it found that the dashboard writes the records folder (deleting records, W19; Analyse files), while records are made 0700 and 0600; so Z3's reason as first given, that a dashboard break-in could not change the records, does not hold, and the plan gives the reasons that do. Choice 4 proposes that records files follow their folder's group permission, so both programs can use an installed records folder.

### 11.46. A standard configuration format — 6 December 2026

The user asked how the IDS should be configured "if we use this waf on real life", and how other WAF products do it. AWS WAF, Azure WAF, Cloudflare, NGINX App Protect, open-appsec, Fastly and CRS's own documents were read: there is no standard file, but one shared shape (a policy apart from the machine, a rule set named with a version, changes on top of it with scopes, a rule tried before it counts, a version of the format). The user asked whether naming the rule set by version means changing CRS's structure; it does not: the CRS files stay as they are, only how the configuration points to them changes. Approved by the user on 6 December 2026, as proposed in the conversation (C1–C6 there):

1. Q1: the policy (what is detected) apart from the machine's settings (`records`, `live`), in a file of their own.
2. Q2: the rule set named with its version, `"rule_set": { "name": "owasp-crs", "version": "4.30.0" }`, instead of 19 file paths.
3. Q3: `"format": 1` in every file, and a converter for the files of today.
4. Q4: exceptions for a rule, a CRS group or a tag; everywhere, for an application, or for an application's paths.
5. Q5: a rule, group or tag tried: its findings recorded, its points not counted.
6. Q6: a report before a new rule set version is used: exceptions on rules gone or changed, new rules, rules the engine can't run, settings no rule reads.

The plan is [docs/engine/development-plan-config-format.md](engine/development-plan-config-format.md), with seven stages. Its 13 choices of how (section 4) were approved by the user the same day, all as recommended. One of them came from reading the code: the profile's path patterns let `/search/*` fit `/search/../admin`, so a path with `.` or `..` parts fits no exception's paths.

Done the same day, stage by stage, as the user asked ("start and go stage by stage and after step finishes notify me"), nothing committed. The contract is [docs/engine/policy-format.md](engine/policy-format.md); each stage's notes are in section 8 of the plan.

1. Format 1 is read beside format 0, which keeps every fingerprint; `ids-config` checks, converts and compares versions (`check`, `convert`, `upgrade`).
2. Exceptions name a rule, a group or a tag, for every application (in the policy, at load) or for one, and on paths: a tuning is made per set of fitting paths. A path the application could resolve elsewhere (`.` or `..` parts, `..;`, a backslash, an encoded dot or slash) gets none.
3. A tried rule runs and is recorded with `try_out`; everything it changes is put back, its points, category scores, flags and `ctl` actions, so it never makes an alert. On the lab's 1,300 requests with the SQL rules tried: the same 279 SQL findings, flagged requests from 799 to 698.
4. The dashboard writes format 1 (policy and machine file apart), makes and shows the new exceptions, keeps tried findings apart, and its preview works them out from the records, including what ending a try-out would add.
5. The upgrade report compares the rule set with another version on the machine: files, rules new, gone and changed (the release in `ver` aside), what the engine can't run, exceptions and settings to look at. Nothing changes by itself; a version the policy would not load with can be previewed in the dashboard, not applied.
6. The repository's three configurations are converted (`configs/crs-first-engine.json`, `configs/csic-shop.json`, `testdata/crs-tests.json`), each with what moved where; their format-0 copies stay in `testdata/format0/` for the tests that read or convert such a file. `ids-offline` and `ids-live` default to `configs/crs-first-engine.machine.json`. The CRS tests, the CSIC requests and the lab's requests give the same results as before; only the fingerprints change, as the files did. The user then asked for the user's own `configs/lab-site.json` to be converted too (it is not tracked): its 1,300 lab requests give the same results as before, and the dashboard's `ids_config` names its machine file.

### 11.45. The documents in sections — 6 December 2026

The user asked for the documents to be kept section by section, "for example for dashboard lets make dashboard file and put dashboard about docs over there", and for the plans in the repository's root to be checked too. Decided by the user the same day, as recommended: folders by area. `docs/dashboard/` (9 documents), `docs/engine/` (6), `docs/live/` (2), `docs/records/` (1) and `docs/learning/` (2, with the Turkish Go and WAF study plan from the root); this main plan and the project history in `docs/` itself; only `CLAUDE.md` and `context.md` stay in the root, where a session starts. Choices made in the work, approved by the user the same day: the files keep their names and only change folder, and `docs/README.md` lists every section.

The 21 files were moved with `git mv`, and every reference was rewritten by a script: links in the documents, mentions of their paths in prose, Go comments, `tools/`, `scripts/ids-live-ctl`, a sentence of the dashboard's Profile tab, and the header of new own-rules files. This plan's links to files outside the repository (`../ids-model`, an old `reports/` folder, a course form) point where they did before. Checked: all 167 links of the documents, of which only those 26 outside links do not open on this machine, as before; no old path left outside CRS's and Carbon's own files; `go vet ./...` and `go test ./...` pass.

Left for the user: the Turkish study plan has been in `.gitignore` since 4 October 2026 ("Some unimportand files deleted"), yet git still tracks it.

### 11.43. A rule sandbox — 28 November 2026

The user found the Test tab "so pale" and asked for "a little trying sandbox": rules added from the Rules tab, mixed, and tried against requests "to see how they work", with an extensive plan first. The plan, [docs/dashboard/development-plan-rule-sandbox.md](dashboard/development-plan-rule-sandbox.md), has sixteen questions, X1–X16; on 28 November 2026 the user took every recommendation at once and said not to stop between stages:

1. X1–X3: the Test tab grows into a Sandbox, its one-request test kept; a mix holds CRS rules, own rules on disk and pending, and draft rules written only in the sandbox; a new mix starts from the IDS's rules, empty, or one attack file.
2. X4–X5: every rule in a mix runs whatever its level; the setup, common exceptions, level gates and score always run, and the two 922 rules that need another bring it.
3. X6–X8: rules are added from the Rules tab (checkboxes, whole files, each rule's page); mixes are kept per user on the server; a mix has up to 50 requests with what each should give.
4. X9–X11: a run shows each request with the mix and with the IDS's rules, the rules' counts, the score's build-up and a trace of why each rule did or did not match (an engine change, off unless asked); a mix tries the threshold, CRS settings and exceptions.
5. X12–X15: a mix can be proposed as pending changes; Analyse files can run a mix; rules that combine other rules wait for a plan of their own; analysts and admins use it.
6. X16: the stages follow each other, each committed when done; nothing is pushed until the user says so.

### 11.44. The rule sandbox built — 28 November 2026

The seven stages were built and committed one by one, without a pause, as the user asked (X16). They were pushed later. The plan's notes per stage say what each built and how it was checked. Without a trace nothing changed in the engine: `ids-offline`'s output equals that of the build before, file by file, and its speed is within 1%. A mix of the rules the IDS runs at level 1 gives the IDS's own results on all 5,066 CRS tests that raw text can hold. The checks of the whole: `go test ./...`, `go test -race`, every route as each role, a browser round per stage and a closing one (each role, light and dark, 390 pixels wide), and `tools/spacing-check.js` with no finding on 20 pages in 3 views. The user's `records/` folder was not changed.

Choices the decisions did not settle, made in the work; the user approved all 17 as recommended on 4 December 2026, so the code stays as built:

1. The trace cuts a value at 256 bytes and lists at most 64 values per rule (stage 1, note 2).
2. Limits of a mix: at most 2,000 rules, 50 requests of at most 1 MiB, 200 exceptions; 20 mixes per user; the threshold 1 to 10,000 (stage 2, note 1). A run takes one of the Test tab's two slots (stage 2, note 4).
3. An own rule in a mix runs for every request, whatever its applications; the page says so (stage 2, note 3).
4. The navigation's "Test a request" became "Sandbox", with the tabs One request and Mixes (stage 3, note 1).
5. On the Rules tab, the bar of chosen rules stays under the header while the page scrolls (stage 4, note 1).
6. Adding from the Rules tab with no mix makes an empty mix "From the Rules tab" of the IDS's configuration (stage 4, note 4).
7. An alert's request is written from its record, so it is approximate: the headers the record keeps, the masked values masked (stage 4, note 6).
8. The Rules table keeps at least 1,000 pixels and scrolls in its frame on a phone (stage 4, note 7).
9. An analyst may write a draft rule as text, which the Rules tab keeps for admins, since a draft is never applied (stage 5, note 1).
10. Draft rules are numbered from 99,999 down, away from the own rules, which count up from 1,000 (stage 5, note 2).
11. Only a mix of the IDS's configuration can be proposed as changes (stage 6, note 1).
12. Rules switched off, or back on, by a proposal are listed but not chosen at first (stage 6, note 2).
13. A mix's exceptions only add: the application's own exceptions and settings that the mix ran without stay, and the list says so (stage 6, note 3).
14. A draft written as text takes the next own rule's number when it is proposed. An analyst can't propose it, as with text own rules (stage 6, notes 2 and 4).
15. One reason is given for all the changes proposed together (stage 6, note 1).
16. Analyse files with a mix ignores the level and the application and writes no records (stage 6, note 5).
17. In the preview of pending changes, the line above a list's table keeps 8 pixels from it, a fix of an older spot found by the spacing check (stage 6, note 8).

An older finding of the closing round (stage 7, note 2): at 1,366 pixels the table of alerts in the preview of pending changes was wider than its box, and its last column was cut. Fixed on 4 December 2026, at the user's request: the preview's box is 996 pixels there, and the record list kept its 1,100 pixels; inside the preview the list now keeps 960 (its fixed columns take 836 at most, with Application). Checked in a test dashboard with a copy of the records and a pending change (rule 930120 off for lab-site, 197 alerts listed): at 1,366 light and dark and at 1,920 the table fits its box with every column whole; at 390 it scrolls in its frame and the page doesn't. `go vet` and `go test` for the dashboard pass; `tools/spacing-check.js` was not run, as the Playwright browser was not connected.

Left for later, with a plan of its own (X14): rules that combine other rules (the roadmap's item 5.4).

### 11.42. The Test tab's CRS rule picker — 24 November 2026

The user found it confusing that choosing a CRS rule on the Test tab loaded its first test by itself, and asked to test every test, of one rule or of all rules. Every request the tab runs already goes through all rules of the chosen configuration; the CRS fields only load a ready request and its expected rule, and running many tests is what Analyse files does. One question, S5 of [docs/dashboard/development-plan-test-tab.md](dashboard/development-plan-test-tab.md), with three options (a link to Analyse files, a second runner on the Test tab, no automatic loading only); the user chose the first on 24 November 2026.

Built the same day: choosing a CRS rule lists its tests and loads none; a link under the pickers runs all the rule's tests, or all rules' tests, on Analyse files with the tab's configuration, level and application, chosen there and run when Analyse is pressed. Two older defects of Analyse files were found and corrected on the way: its summary table showed its row beside its header, and a chosen file in its list was not marked. The plan's S5 section says how it was checked. Choices the question did not settle, approved by the user on 5 December 2026 as recommended:

1. A link for all rules' tests when no rule is chosen.
2. The link carries the tab's configuration, level, application and pending changes.
3. The link is a line under the pickers, not a button.

Committed on 24 November 2026 (d45ad19).

### 11.41. Own rules on the Test tab — 24 November 2026

The user found that the Test tab's "CRS rule" picker has nothing for own rules, so an own rule such as 1000 could not be chosen there. One question, N9 of [docs/engine/development-plan-own-rules.md](engine/development-plan-own-rules.md), with three options (a request written from the rule, the expectation only, saved test requests per rule); the user chose the first on 24 November 2026.

Built the same day: an "Own rule" picker under the CRS fields lists the own rules of the IDS's configuration on disk. Choosing one writes a request from the rule's conditions, checks with the IDS's own rules that the rule matches it, chooses the IDS's configuration and expects the rule, as a CRS test does. For a rule written as text, with a regular expression or "not", or with conditions no request can meet, the tab says why no request is written; the rule is still expected and the user writes the request. An own rule's page links to the tab with the rule chosen. The plan's notes for N9 say how each condition becomes part of the request and how it was checked. Choices the question did not settle, made in the work and approved by the user on 5 December 2026 as recommended:

1. An own rule's page has a link, "Try it in the Test tab", for analysts and admins (note 6).
2. The picker lists the own rules on disk, not pending ones; a pending rule is tried with the tab's "Changes" choice, as before (note 1).
3. For a rule of every request, the request goes to the first application's host and path prefix, so it looks like the site's (note 3).
4. A parameter condition that names no parameter writes one called `q` (note 3).
5. The picker sits on its own row under the CRS fields, as wide as the "CRS test" field, so a rule's message fits.

Committed on 24 November 2026 (a8a50bf).

### 11.40. Spacing in the dashboard — 23 November 2026

The user saw boxes, cards and controls too close in some places and the spacing differing between screens, and asked for an investigation first (desktop only). Measured with Playwright at 1366 and 1920 px, light and dark: parts of a card touching in seven places, buttons side by side 3 to 12 px apart, 40 px instead of 24 under six page titles (an empty message area in the page's stack), a field's button up to 444 px from its field and 32 px tall beside 40 px fields. The cause: no decision or rule said how far apart parts are; the Carbon look (section 11.36 and the UI plan's "The Carbon look") took Carbon's colours, type and components, not its spacing values. The user then took three decisions:

| Code | Decided |
| --- | --- |
| L1 | Buttons side by side are 8 px apart, Carbon's spacing-03 |
| L2 | A button beside a 40 px field is 40 px tall, like the field (Carbon's md size) |
| L3 | The values are written down, in the Spacing section of [docs/dashboard/development-plan-dashboard-ui.md](dashboard/development-plan-dashboard-ui.md), and every browser round runs `tools/spacing-check.js` |

Built the same day: one rule for the space after a card's block parts (16 px) and between a form's parts (12 px) instead of patches per pair, empty boxes that take no place, a button row, and a field's button next to its field. The check found no problem on 25 pages in three views. The choices the decisions did not settle, in that section's point 6, were approved by the user on 5 December 2026 as recommended. Committed on 24 November 2026 (81daa56).

### 11.38. Own rules — 23 November 2026

The user asked for "a feature to write our own rules", with a plan first: until then an application could switch CRS's rules off or narrow them, but nobody could add a rule for a site's own attacks. The plan, [docs/engine/development-plan-own-rules.md](engine/development-plan-own-rules.md), has eight decisions, N1–N8, which the user took on 23 November 2026, each the first option, N4 and N6 after an explanation:

1. N1: a form (conditions that must all match, a message, a severity); the dashboard writes the SecLang and shows it; admins may edit the text.
2. N2: one own-rules file per configuration, named by a new setting, `own_rules`, loaded right before CRS's 949 file.
3. N3: the dashboard gives the numbers, the next free one from 1,000 to 99,999.
4. N4: a rule only detects: no `ctl`, no `setvar` but its score, no `skipAfter`, no `@pmFromFile`.
5. N5: per rule, every request, or chosen applications and requests of no application.
6. N6: the severity gives the score (5, 4, 3, 2), counted at paranoia level 1, so the rule runs at every level.
7. N7: analysts propose, admins apply after the preview, with the password again.
8. N8: the Test tab runs with pending changes; Analyse files' Try too.

Stage 1 was built with a pause for the user's review; then the user said "commit and start the stages auto after every commit", and stages 2 to 5 followed, each committed when done. Nothing is pushed until the user says so.

### 11.39. Own rules built — 23 November 2026

The five stages were built and committed one by one; the plan's notes per stage say what each built and how it was checked. Without own rules nothing changed: the CRS tests, the CSIC requests with `crs-first-engine.json` and `csic-shop.json`, and the attack variants with `lab-site.json` give the same output and the same fingerprints as before. Choices the decisions did not settle, made in the work and approved by the user on 5 December 2026 as recommended:

1. A rule's number is never given twice, also after the rule is removed, so the records of a removed rule never mix with those of a new one (stage 3, note 4).
2. A rule the form can't write exactly, such as one written by hand, opens as its text; an analyst can only propose to remove it (stage 3, note 3).
3. If the version that made the own-rules file is undone, the setting goes and the file stays; a later first rule starts it again, and its version keeps the old content (stage 3, note 5).
4. The Test tab lists the IDS's own configuration first, as Analyse files does, so it is on without `test_configs`, and it remembers the chosen configuration by name; a test runs with the pending changes of one object at a time, as they are applied (stage 4, notes 1 and 2).
5. The configuration's fingerprint reads its files through the configuration's reader, so a configuration built with pending changes has the fingerprint it will have on disk; for files read from disk nothing changes (stage 4, note 4).

A mistake in stage 1, corrected the same hour: a check run without `-records` wrote two runs into the user's `records/` folder; they were removed, and the script now gives every run a temporary folder (stage 1, note 10).

### 11.36. The dashboard on IBM Carbon's own components — 21 November 2026

The user found the dashboard "a little raw": in the Latest alerts card the times looked like links, and so did "All 732 alerts →". Of three ways (fix what is seen, a design audit first, or IBM's component library), the user chose the library. The plan, [docs/dashboard/development-plan-dashboard-carbon.md](dashboard/development-plan-dashboard-carbon.md), has ten decisions, Y1–Y10, taken by the user one by one the same day:

1. Y1: Carbon Web Components (`<cds-…>` tags from the dashboard's own JavaScript), not Carbon for React.
2. Y2: the Content-Security-Policy allows inline style attributes only (`style-src-attr 'unsafe-inline'`), which three of the components write; scripts and style sheets stay as strict as before.
3. Y3: IBM's ready files of one version, copied into the binary with Carbon's licence by `tools/carbon-fetch.sh VERSION`; no Node.js, no bundler.
4. Y4–Y8, "your recommendations at all UI decisions": a row of a list is one link with a › at its end and "View all" is a small button; explanations behind an ⓘ with a one-line subtitle; Carbon's icons; the dashboard's own chart kept; Carbon's UI shell with a dark header in both themes.
5. Y9–Y10: five stages in one run, a commit after each, pushed when the user says so.

### 11.37. The dashboard on Carbon built — 21 November 2026

The five stages were built and committed one by one; the plan's notes 1–14 say what each built and how it was checked. Choices the decisions did not settle, made in the work and approved by the user on 5 December 2026 as recommended: the tables stay HTML tables in Carbon's look, as `cds-table` sets no column widths (note 6); the fields, selects and buttons stay HTML controls drawn with Carbon's tokens and measures, as Carbon's field components hide their input from the page's forms (note 9); the record lists have narrower columns beside Carbon's wider navigation (note 8). The browser keeps the 2.5 MB of Carbon's files under a versioned address, while the pages stay `no-store` (note 2).

### 11.34. A dashboard that controls the IDS — 21 November 2026

The user asked that everything the command line and the configuration files can do be done from the dashboard, without confusing its users. The plan, [docs/dashboard/development-plan-dashboard-control.md](dashboard/development-plan-dashboard-control.md), lists 18 things the dashboard could not do and 26 decisions, W1–W26, which the user took one by one on 21 November 2026. In short:

1. Organisation (W1–W6): an application filter on each page that shows what happened, no hidden selector; navigation by what one looks at; one page per application with tabs; the settings for every application on one page; every control names its reach; a rule's page shows its status everywhere and has one control, off for every application.
2. Changing safely (W7–W13): pending changes per object, applied together as one version; a preview from the records, which says what it can't tell; analysts propose and admins apply; the password again for the widest changes; every version kept, any one undone; the dashboard writes the IDS's own files in place; `ids-live` watches its files and takes a change without stopping.
3. The command line's abilities (W14–W22): Analyse files; profile suggestions from records and files; forms for the common parts of a profile and a JSON editor for the rest; `ids-live`'s state shown, started and stopped by `scripts/ids-live-ctl`; the `ids_copy` block written for Caddy, not Caddy changed; records exported, deleted and kept for an age; the dashboard's safe settings; what stays on the command line; controlling the system in a later plan.
4. Views (W23): Clients and Endpoints. Order (W24–W26): seven stages in one run, a commit after each, nothing pushed until the user says so.

### 11.35. The dashboard that controls the IDS built — 21 November 2026

The seven stages were built and committed one by one; each stage's note in the plan says what was built, how it was checked, and the choices the decisions did not settle, which were approved by the user on 5 December 2026 as recommended. The checks of the whole: `go test ./...`, `go test -race` for the changed packages, every route as no login, viewer, analyst and admin, a browser round per stage. The dashboard's Analyse files gives `ids-offline`'s numbers: 2,916 of 5,072 CRS tests flagged at level 1. `ids-offline`'s output did not change with the move of its summary to `internal/batch`.

Changes to earlier decisions: V2 and C1 of the marks plan ("the dashboard writes only its state folder") end with W12; C6 (how long marks are kept) is settled by W19.

### 11.33. A replay of request files on their own clock — 20 November 2026

The user asked why the demo records all had the same time: a record carries the moment of its analysis, and `ids-offline` analyses a file in seconds. Of three ways (a replay on the requests' own times; real live traffic over real time; shifting the times of written records), the user chose the first, after asking which part changes: only the time stamped on the records of a replay, not the analysis. No CRS request rule reads the time, and the engine has no time variable.

**What exists now:**

1. A request file may give each request a `time` (RFC 3339): when it reached the server (`testdata/requests/README.md`).
2. `ids-offline -replay` sorts the requests by that time and records each one at it; the per-minute counts follow the same clock. Every request needs a time, none may be in the future, and a replay needs a records folder. The start record names the run `input.kind` `replay`, with `replayed`, the real time the replay ran (`docs/records/records-format.md`). Rotated record files are still named by the real time.
3. The dashboard's Engine page names such a run a replay. Nothing else of the dashboard changed: it places records by their time already.
4. Without `-replay`, a file's times are read and checked but not used; `ids-offline`'s output is byte for byte the same as before in four compared runs.

**Checks:** the replay's start record, record times, order and counts; the refusals (no time, a time in the future, a time that is not RFC 3339, no request files, with `-endpoints`, no records folder); times ignored without `-replay`; `ids-offline`, `ids-live`, the record and dashboard tests pass. For the user's dashboard, the 1,300 generated attacks got documentation addresses and times over the last 7 days (sessions per address, scanners in bursts, more by day) in a copy outside the repository, and were replayed into `records/`.

