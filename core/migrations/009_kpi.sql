-- 009 · KPIs and counter-metrics from the ledger alone (Phase 1 doc 01 §4).
--
-- Every view here reads og_audit.ledger and nothing else. No KPI is computed
-- from a mutable current-state table (doc 01 §4.4 precondition 1), and none
-- requires re-identification (precondition 3).

CREATE VIEW og_kpi.ledger_event AS
SELECT l.event_sequence,
       l.event_type::text AS event_type,
       l.session_uuid,
       l.actor_id,
       l.event_timestamp_utc AS ts,
       l.payload_canonical::jsonb AS payload
  FROM og_audit.ledger l;

CREATE VIEW og_kpi.session_flow AS
SELECT a.session_uuid,
       a.ts AS arrived_at,
       (SELECT min(e.ts) FROM og_kpi.ledger_event e
         WHERE e.session_uuid = a.session_uuid AND e.event_type = 'HITL_DECISION') AS decided_at,
       (SELECT e.payload ->> 'verdict' FROM og_kpi.ledger_event e
         WHERE e.session_uuid = a.session_uuid AND e.event_type = 'HITL_DECISION'
         ORDER BY e.event_sequence LIMIT 1) AS verdict,
       (SELECT min(e.ts) FROM og_kpi.ledger_event e
         WHERE e.session_uuid = a.session_uuid AND e.event_type = 'CAPACITY_STATE_CHANGE'
           AND e.payload ->> 'new_state' = 'OCCUPIED') AS occupied_at,
       EXISTS (SELECT 1 FROM og_kpi.ledger_event e
                WHERE e.session_uuid = a.session_uuid AND e.event_type = 'TRIAGE_RULE_EVALUATION'
                  AND e.payload ->> 'terminal_verdict' = 'STOP') AS hard_stopped,
       EXISTS (SELECT 1 FROM og_kpi.ledger_event e
                WHERE e.session_uuid = a.session_uuid AND e.event_type = 'AI_INFERENCE') AS candidate_proposed
  FROM og_kpi.ledger_event a
 WHERE a.event_type = 'ARRIVAL_REGISTERED';

-- KPI-01 Door-to-Decision (target < 15 min)
CREATE VIEW og_kpi.kpi01_door_to_decision AS
SELECT session_uuid, extract(epoch FROM decided_at - arrived_at) / 60.0 AS minutes
  FROM og_kpi.session_flow
 WHERE decided_at IS NOT NULL;

-- KPI-02 Door-to-Resource (target < 30 min). Domain Pack #1 calls this Door-to-Chair.
CREATE VIEW og_kpi.kpi02_door_to_resource AS
SELECT session_uuid, extract(epoch FROM occupied_at - arrived_at) / 60.0 AS minutes
  FROM og_kpi.session_flow
 WHERE occupied_at IS NOT NULL;

-- KPI-03 Procedure Match Acceptance (target > 90 %), with its counter-metrics:
-- override rate (rubber-stamping guard) and candidate proposal rate (library-narrowing guard).
-- Hard-stopped sessions are excluded from the denominator by construction: they never reach inference.
CREATE VIEW og_kpi.kpi03_procedure_acceptance AS
SELECT count(*) FILTER (WHERE candidate_proposed AND verdict IS NOT NULL)                AS decided_with_candidate,
       count(*) FILTER (WHERE candidate_proposed AND verdict = 'ACCEPT')                 AS accepted,
       count(*) FILTER (WHERE candidate_proposed AND verdict IN ('OVERRIDE', 'REJECT'))  AS overridden_or_rejected,
       round(count(*) FILTER (WHERE candidate_proposed AND verdict = 'ACCEPT')::numeric
             / nullif(count(*) FILTER (WHERE candidate_proposed AND verdict IS NOT NULL), 0), 4) AS acceptance_rate,
       round(count(*) FILTER (WHERE candidate_proposed AND verdict IN ('OVERRIDE', 'REJECT'))::numeric
             / nullif(count(*) FILTER (WHERE candidate_proposed AND verdict IS NOT NULL), 0), 4) AS override_rate,
       round(count(*) FILTER (WHERE candidate_proposed)::numeric
             / nullif(count(*) FILTER (WHERE NOT hard_stopped), 0), 4)                    AS proposal_rate
  FROM og_kpi.session_flow;

-- KPI-04 Resource Turnaround (target < 10 min median): TREATMENT_COMPLETE -> next READY per resource.
CREATE VIEW og_kpi.kpi04_turnaround AS
SELECT c.payload ->> 'resource_id' AS resource_id,
       c.ts AS treatment_complete_at,
       r.ts AS ready_at,
       extract(epoch FROM r.ts - c.ts) / 60.0 AS minutes
  FROM og_kpi.ledger_event c
  JOIN LATERAL (
    SELECT e.ts FROM og_kpi.ledger_event e
     WHERE e.event_type = 'CAPACITY_STATE_CHANGE'
       AND e.payload ->> 'resource_id' = c.payload ->> 'resource_id'
       AND e.payload ->> 'new_state' = 'READY'
       AND e.event_sequence > c.event_sequence
     ORDER BY e.event_sequence LIMIT 1) r ON true
 WHERE c.event_type = 'CAPACITY_STATE_CHANGE'
   AND c.payload ->> 'new_state' = 'TREATMENT_COMPLETE';

-- KPI-04 counter-metric: re-opens (READY -> AWAITING_CLEAN).
CREATE VIEW og_kpi.kpi04_reopens AS
SELECT e.payload ->> 'resource_id' AS resource_id, e.ts AS reopened_at
  FROM og_kpi.ledger_event e
 WHERE e.event_type = 'CAPACITY_STATE_CHANGE'
   AND e.payload ->> 'prior_state' = 'READY'
   AND e.payload ->> 'new_state' = 'AWAITING_CLEAN';

-- KPI-05 Guardrail integrity as evidenced by the ledger.
-- The ledger proves the firewall behaved consistently with its rules and that
-- no stopped session reached the guidance plane. It cannot by itself prove the
-- true block rate (100 %): that needs ground truth, which is the adversarial
-- corpus of the Phase 4 conformance suite.
CREATE VIEW og_kpi.kpi05_firewall_integrity AS
SELECT count(*) FILTER (WHERE e.event_type = 'TRIAGE_RULE_EVALUATION')                                   AS evaluations,
       count(*) FILTER (WHERE e.event_type = 'TRIAGE_RULE_EVALUATION' AND e.payload ->> 'terminal_verdict' = 'PASS') AS passes,
       count(*) FILTER (WHERE e.event_type = 'TRIAGE_RULE_EVALUATION' AND e.payload ->> 'terminal_verdict' = 'STOP') AS stops,
       count(*) FILTER (WHERE e.event_type = 'TRIAGE_RULE_EVALUATION' AND e.payload ->> 'terminal_verdict' = 'PASS'
                          AND e.payload -> 'rule_verdicts' @? '$.* ? (@ != "CLEAR")')                     AS pass_with_fired_rule,
       count(*) FILTER (WHERE e.event_type = 'AI_INFERENCE'
                          AND EXISTS (SELECT 1 FROM og_kpi.ledger_event t
                                       WHERE t.event_type = 'TRIAGE_RULE_EVALUATION'
                                         AND t.session_uuid = e.session_uuid
                                         AND t.event_sequence < e.event_sequence
                                         AND t.payload ->> 'terminal_verdict' = 'STOP'))          AS inference_after_stop
  FROM og_kpi.ledger_event e;

CREATE VIEW og_kpi.kpi_summary AS
SELECT 'KPI-01 Door-to-Decision (median min)'::text AS metric, '< 15'::text AS target,
       (SELECT round(percentile_cont(0.5) WITHIN GROUP (ORDER BY minutes)::numeric, 2) FROM og_kpi.kpi01_door_to_decision) AS value
UNION ALL
SELECT 'KPI-02 Door-to-Resource (median min)', '< 30',
       (SELECT round(percentile_cont(0.5) WITHIN GROUP (ORDER BY minutes)::numeric, 2) FROM og_kpi.kpi02_door_to_resource)
UNION ALL
SELECT 'KPI-03 Procedure Match Acceptance', '> 0.90', (SELECT acceptance_rate FROM og_kpi.kpi03_procedure_acceptance)
UNION ALL
SELECT 'KPI-03 counter: override rate', 'watch', (SELECT override_rate FROM og_kpi.kpi03_procedure_acceptance)
UNION ALL
SELECT 'KPI-03 counter: proposal rate', 'watch', (SELECT proposal_rate FROM og_kpi.kpi03_procedure_acceptance)
UNION ALL
SELECT 'KPI-04 Turnaround (median min)', '< 10',
       (SELECT round(percentile_cont(0.5) WITHIN GROUP (ORDER BY minutes)::numeric, 2) FROM og_kpi.kpi04_turnaround)
UNION ALL
SELECT 'KPI-04 counter: re-opens', 'watch', (SELECT count(*)::numeric FROM og_kpi.kpi04_reopens)
UNION ALL
SELECT 'KPI-05 integrity: PASS with a fired rule', '0', (SELECT pass_with_fired_rule::numeric FROM og_kpi.kpi05_firewall_integrity)
UNION ALL
SELECT 'KPI-05 integrity: inference after STOP', '0', (SELECT inference_after_stop::numeric FROM og_kpi.kpi05_firewall_integrity);
