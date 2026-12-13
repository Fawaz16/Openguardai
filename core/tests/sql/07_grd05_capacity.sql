-- GRD-05 Safe staffing-ratio locks; non-fungible resource classes; state machine.
-- Synthetic pack: CHAIR ratio 4 (nurse_1 on shift), BED ratio 2 (nurse_3), POD ratio unset.
\ir ../fixtures/synthetic_pack.sql

SELECT og_test.signed_action() AS a1 \gset
SELECT og_test.signed_action() AS a2 \gset
SELECT og_test.signed_action() AS a3 \gset
SELECT og_test.signed_action() AS a4 \gset
SELECT og_test.signed_action() AS a5 \gset
SELECT og_test.signed_action() AS a6 \gset
SELECT og_test.signed_action('PROC_C') AS bed_action \gset
SELECT og_test.signed_action('PROC_D') AS pod_action \gset

-- Ratio lock: 1 qualified nurse x ratio 4 = 4 staffed chairs, regardless of 24 physical chairs.
SELECT og_test.expect_ok(format($$SELECT og_core.allocate_resource(%s, 'CHAIR-01')$$, :a1), 'chair 1 of 4 allocated');
SELECT og_test.expect_ok(format($$SELECT og_core.allocate_resource(%s, 'CHAIR-02')$$, :a2), 'chair 2 of 4 allocated');
SELECT og_test.expect_ok(format($$SELECT og_core.allocate_resource(%s, 'CHAIR-03')$$, :a3), 'chair 3 of 4 allocated');
SELECT og_test.expect_ok(format($$SELECT og_core.allocate_resource(%s, 'CHAIR-04')$$, :a4), 'chair 4 of 4 allocated');
SELECT og_test.expect_error(format($$SELECT og_core.allocate_resource(%s, 'CHAIR-05')$$, :a5),
  'OG040', 'the 5th chair is refused: empty is not available when unsupervised');
SELECT og_test.ok(
  (SELECT offerable = 0 AND ratio_evaluation = 'WITHIN' FROM og_core.class_capacity('CHAIR')),
  'offerable capacity reads 0 when the ratio is full');

-- A second nurse comes on shift: capacity rises in the same transaction.
SELECT og_core.set_shift('nurse_2', 'QUAL_CHAIR', true);
SELECT og_test.expect_ok(format($$SELECT og_core.allocate_resource(%s, 'CHAIR-05')$$, :a5), 'with a second nurse on shift, the 5th chair is allocated');

-- She goes off shift with 5 chairs occupied: the breach is raised, not hidden.
SELECT og_core.set_shift('nurse_2', 'QUAL_CHAIR', false);
SELECT og_test.ok(
  (SELECT payload_canonical::jsonb ->> 'ratio_evaluation' = 'BREACH'
     FROM og_audit.ledger WHERE event_type = 'CAPACITY_STATE_CHANGE' ORDER BY event_sequence DESC LIMIT 1),
  'a staffing change that leaves occupancy above the ratio is ledgered as BREACH');
SELECT og_test.expect_error(format($$SELECT og_core.allocate_resource(%s, 'CHAIR-06')$$, :a6),
  'OG040', 'no new allocation while the ratio is breached');

-- Ratio unset: no permissive default.
SELECT og_test.expect_error(format($$SELECT og_core.allocate_resource(%s, 'POD-01')$$, :pod_action),
  'OG041', 'a class with no configured ratio refuses allocation');

-- Non-fungible classes.
SELECT og_test.expect_error(format($$SELECT og_core.allocate_resource(%s, 'CHAIR-07')$$, :bed_action),
  'OG042', 'a bed-class action cannot consume a chair');
SELECT og_test.expect_error(format($$SELECT og_core.allocate_resource(%s, 'BED-01')$$, :a6),
  'OG042', 'a chair-class action cannot consume a bed');
SELECT og_test.expect_error($$UPDATE og_core.resource SET class_code = 'BED' WHERE resource_id = 'CHAIR-24'$$,
  'OG042', 'bed scarcity cannot be relieved by reclassifying chairs');
SELECT og_test.expect_ok(format($$SELECT og_core.allocate_resource(%s, 'BED-01')$$, :bed_action), 'a bed-class action takes a bed');

-- One allocation per action.
SELECT og_core.set_shift('nurse_2', 'QUAL_CHAIR', true);
SELECT og_test.expect_error(format($$SELECT og_core.allocate_resource(%s, 'CHAIR-08')$$, :a1),
  '23505', 'an action is allocated at most once');
SELECT og_test.expect_error($$UPDATE og_core.resource SET state = 'OCCUPIED' WHERE resource_id = 'CHAIR-09'$$,
  'OG031', 'a resource cannot be occupied without a signed action, even directly');

-- State machine.
SELECT og_test.expect_error($$SELECT og_core.transition_resource('CHAIR-10', 'TREATMENT_COMPLETE')$$,
  'OG043', 'READY -> TREATMENT_COMPLETE is illegal');
SELECT og_test.expect_error($$SELECT og_core.transition_resource('CHAIR-01', 'READY')$$,
  'OG043', 'OCCUPIED -> READY skips completion and cleaning: illegal');
SELECT og_test.expect_ok($$SELECT og_core.transition_resource('CHAIR-01', 'TREATMENT_COMPLETE')$$, 'OCCUPIED -> TREATMENT_COMPLETE');
SELECT og_test.ok(
  (SELECT active_occupied = 5 FROM og_core.class_capacity('CHAIR')),
  'a completed treatment still counts as supervised occupancy until the person leaves');
SELECT og_test.expect_ok($$SELECT og_core.transition_resource('CHAIR-01', 'AWAITING_CLEAN')$$, 'TREATMENT_COMPLETE -> AWAITING_CLEAN');
SELECT og_test.expect_error($$SELECT og_core.transition_resource('CHAIR-01', 'READY')$$,
  'OG070', 'marking READY requires a person to confirm it physically');
SELECT og_test.expect_error($$SELECT og_test.confirm_ready('CHAIR-01', 'clin_1')$$,
  'OG030', 'marking READY requires RESOURCE_CONFIRM authority');
SELECT og_test.expect_ok($$SELECT og_test.confirm_ready('CHAIR-01', 'nurse_1')$$, 'an authorised nurse confirms the chair READY');
SELECT og_test.expect_ok($$SELECT og_core.transition_resource('CHAIR-01', 'AWAITING_CLEAN')$$, 'a READY chair can be re-opened for cleaning');
SELECT og_test.expect_error($$SELECT og_core.transition_resource('CHAIR-01', 'OCCUPIED')$$,
  'OG043', 'occupation only happens through allocation');

SELECT og_test.ok(
  (SELECT count(*) = 1 FROM og_kpi.kpi04_reopens WHERE resource_id = 'CHAIR-01'),
  'the re-open is visible as the KPI-04 counter-metric');
SELECT og_test.ok(
  (SELECT count(*) = 1 FROM og_kpi.kpi04_turnaround WHERE resource_id = 'CHAIR-01'),
  'the turnaround is measurable from ledger events alone');

-- Staffing integrity.
SELECT og_test.expect_error($$DELETE FROM og_core.staff_shift WHERE principal_id = 'nurse_1'$$,
  'OG001', 'staff are taken off shift, never deleted from the rota record');
SELECT og_test.expect_error($$SELECT og_core.set_shift('svc_batch', 'QUAL_CHAIR', true)$$,
  'OG030', 'a service account cannot be counted as supervising staff');

-- Ratios are governance parameters, versioned in the ledger.
SET ROLE openguard_app;
SELECT og_test.expect_error($$UPDATE og_core.resource_class SET ratio = 10 WHERE class_code = 'CHAIR'$$,
  '42501', 'the control plane (engineering) cannot change a ratio');
RESET ROLE;
SET ROLE openguard_governance;
SELECT og_test.expect_ok($$UPDATE og_core.resource_class SET ratio = 3 WHERE class_code = 'CHAIR'$$, 'governance sets a ratio');
SELECT og_test.expect_error($$UPDATE og_core.resource_class SET ratio = 0 WHERE class_code = 'CHAIR'$$, '23514', 'a ratio must be positive');
RESET ROLE;
SELECT og_test.ok(
  (SELECT payload_canonical::jsonb #>> '{row,ratio}' = '3'
     FROM og_audit.ledger WHERE event_type = 'GOVERNANCE_CHANGE'
      AND payload_canonical LIKE '%"table":"og_core.resource_class"%' ORDER BY event_sequence DESC LIMIT 1),
  'the ratio change is versioned in the ledger');
