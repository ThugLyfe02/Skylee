# V3.1 Intelligence Studio

The authenticated `/intelligence` view connects the durable `intelligence.analyze` workflow to a guided user interface. It uses the actual capability registry, owner file vault, consent records and task APIs. Its answer, evidence, computation and timing views contain server-returned data; there are no simulated analyses or progress percentages.

Implementation files:

- `frontend/src/IntelligenceStudio.tsx`: guided form, capability discovery, owner source selection, task admission/polling/cancellation and result inspection.
- `frontend/src/main.tsx`: authenticated routing and explicit analysis-to-chat context selection.
- `frontend/src/style.css`: responsive dark Studio layout, accessible focus and reduced-motion states, and context indicators.

## User flow

1. Sign in using the existing identity flow and open **Intelligence Studio**.
2. Enter a question and select up to 16 combined source files and existing intelligence records. Only files currently marked `ready` can be selected. A question-only analysis is allowed; the result shows when no source passages were included.
3. Choose **Direct analysis**, **Adversarial review**, or **Competing analysis**. These map to the backend values `direct`, `review`, and `dialectic`.
4. Optionally include approved memories and reviewed correction rules. Both require the current `memory` consent. The permission controls remain in Sovereign Lab. Studio form state stays in page memory while navigating there and back, and permissions refresh on return.
5. Optionally provide an explicit formal problem or simulation specification as JSON. The editor checks JSON-object shape, finite numbers, size and nesting. The backend's exact Pydantic schema performs authoritative validation. The live schema is displayed in the advanced section. Simulation additionally requires `simulation` consent.
6. Submit the analysis. The UI keeps an idempotency key for an unchanged request when admission fails or its response is uncertain. A successful admission returns the actual task ID; the UI polls that task and never invents stage completion.
7. Inspect **Answer**, **Evidence**, and **Execution**. The submitted question is retained separately from the current editable form. Evidence shows exact selected passages, citation identifiers, source IDs, authority labels and locators. Execution shows measured stage durations, plan, reported model usage, computation outputs, review record and verification limits.
8. Choose **Continue in workspace** to explicitly include the completed analysis in follow-up chat. The server revalidates the analysis and every source dependency before use.

The included capital-allocation JSON is labeled as a synthetic solver example. Loading it edits the form; it does not run a solver or pretend an uploaded document supplied those assumptions.

## API contract

The form submits through the ordinary durable admission endpoint:

```json
{
  "operation": "intelligence.analyze",
  "idempotency_key": "9329daa1-d31e-451f-b703-6d0b937743f9",
  "payload": {
    "question": "Identify the failure modes of a renewable-lease job queue and state the assumptions behind each recovery control.",
    "source_ids": [],
    "assurance": "review",
    "include_memory": false,
    "include_corrections": false,
    "domain": "distributed_systems",
    "max_tokens": 1536,
    "max_context_units": 12000
  }
}
```

Generate a fresh UUID for each new request. Reuse the same key only when retrying the identical operation and payload. The backend binds the key to canonical input and rejects conflicting reuse.

The optional `formal_problem` is the `LinearProblem` schema, not the wrapper used by the standalone `formal.solve` task. The optional `simulation` uses the `SimulationRequest` schema. Any simulation parents must be selected analysis sources. No Python, shell or SQL execution is accepted by these editors.

The Studio reads:

| Endpoint | Use |
|---|---|
| `GET /v1/sovereign/capabilities` | Confirm operation availability and display its exact schema |
| `GET /v1/files` | List the authenticated owner's files and parse status |
| `GET /v1/sovereign/consents` | Show current optional-use availability |
| `GET /v1/sovereign/tasks` | Recent analyses from the server's bounded owner task list |
| `GET /v1/sovereign/tasks/{id}` | Actual task state, result and bounded failure diagnostics |
| `DELETE /v1/sovereign/tasks/{id}` | Cancel publication and invalidate produced records |
| `GET /v1/sovereign/records/{id}` | Reauthorize a selected analysis before presenting its chat context |

Server admission remains authoritative. UI checks are usability checks, not an authorization boundary. An unavailable operation disables submission; a manual refresh rechecks the registry after a backend update.

## Follow-up context boundary

Only an `intelligence.analysis` record is accepted by the new guided follow-up path. The browser stores the selected UUID in App state and optionally in the URL as `?intelligence_record=...`; raw questions, responses, bearer credentials and source passages never enter that URL. A UUID does not grant access. Reloaded links require authentication again, and the backend enforces ownership and source liveness.

Chat sends `intelligence_record_ids` as an explicit list with at most eight entries. The UI rechecks the record kind before enabling submission, exposes **Remove** and **Clear all**, and disables external inference whenever analysis context is selected. Removing a selection changes subsequent requests; it cannot retract an already delivered answer. Starting a new conversation clears the explicitly selected analysis context.

All authentication and Studio drafts stay in page memory. No localStorage, sessionStorage, background clipboard capture or automatic prompt-draft transmission was added. Sign-out unmounts the workspace components and clears their state. Operational presence uses the existing content-free `workspace` route category while Studio is visible; it does not publish the question text.

## Failure and cancellation behavior

- Polling backs off after transport failures and pauses while Studio is not the visible view. Its notice states that the durable server job may still be running.
- The UI reports only server states such as `queued`, `running`, `complete`, `failed` and `cancelled`.
- Successful results are shown only after the task reports `complete` and returns its result. There is no local synthesized answer on a failed request.
- Failed jobs can expose the controller version, completed/failed stage categories and measured durations. The UI does not classify a stage observation as proof of root cause.
- A cancellation notice says isolated work may continue to its deadline, while publication is cancelled. It does not claim immediate termination of every remote execution.
- Previously completed results may become unavailable after permission, consent or source withdrawal. Reopening a result fetches the authoritative owner task endpoint again.
- Native downloads export the exact returned task record as JSON. An export is a deliberate copy and cannot be recalled through later database revocation.

## Validation

`npm run build` runs the TypeScript checker and Vite production bundler against the integrated console. This completed successfully during construction. Browser interaction against a running API, actual authentication, live source withdrawal, worker execution and end-to-end SSE require the connected stack and were not exercised by a static build.

Deployment verification should cover keyboard navigation, narrow displays, permission changes while Studio is hidden, denied/withdrawn result reads, interrupted admission with identical idempotent retry, cancellation races, slow polling connections, and follow-up context deletion. The visible source and timing labels report what the server measured; no latency or answer-quality benchmark is inferred from this UI.
