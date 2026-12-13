-- 008 · Capacity, resource state machine and staffing ratio locks (GRD-05).
--
-- Capacity is bounded by STAFFED capacity, never by physical capacity:
--
--     active_occupied(class) <= on_shift_qualified_staff(class) * ratio(class)
--
-- "Active occupied" counts OCCUPIED and TREATMENT_COMPLETE: a person whose
-- treatment has finished is still in the resource and still under supervision.
--
-- Concurrency: every allocation and every staffing change locks its resource
-- class row FOR UPDATE before evaluating the ratio. Concurrent allocations are
-- serialised per class, so they cannot jointly breach the lock. The check runs
-- in a trigger, so it binds every write path.
--
-- State machine (doc 01 §1.4, §4.4):
--   READY -> OCCUPIED -> TREATMENT_COMPLETE -> AWAITING_CLEAN -> READY
--   READY -> AWAITING_CLEAN   (re-open: the KPI-04 counter-metric)
-- AWAITING_CLEAN -> READY requires an authenticated human holding
-- RESOURCE_CONFIRM: the physical-confirmation requirement of doc 01 §4.3.

CREATE TABLE og_core.resource (
  resource_id      text PRIMARY KEY CHECK (resource_id ~ '^[A-Za-z0-9_.-]{1,64}$'),
  class_code       text NOT NULL REFERENCES og_core.resource_class,
  state            text NOT NULL DEFAULT 'READY'
                   CHECK (state IN ('READY', 'OCCUPIED', 'TREATMENT_COMPLETE', 'AWAITING_CLEAN')),
  session_uuid     uuid   REFERENCES og_core.session,
  action_id        bigint REFERENCES og_core.action,
  state_changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  CHECK ((state IN ('OCCUPIED', 'TREATMENT_COMPLETE')) = (action_id IS NOT NULL)),
  CHECK ((action_id IS NULL) = (session_uuid IS NULL))
);
COMMENT ON TABLE og_core.resource IS
  'Current-state projection for operations. KPIs never read it: they are computed from '
  'CAPACITY_STATE_CHANGE ledger events (doc 01 §4.4).';

-- One allocation per action, ever.
CREATE TABLE og_core.allocation (
  action_id    bigint PRIMARY KEY REFERENCES og_core.action,
  resource_id  text   NOT NULL REFERENCES og_core.resource,
  allocated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TRIGGER allocation_append_only
  BEFORE UPDATE OR DELETE ON og_core.allocation
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();

CREATE TABLE og_core.staff_shift (
  principal_id  text PRIMARY KEY REFERENCES og_core.principal,
  qualification text NOT NULL CHECK (qualification ~ '^[A-Z][A-Z0-9_]{0,39}$'),
  on_shift      boolean NOT NULL,
  changed_at    timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- Capacity of one class as the database sees it now.
CREATE FUNCTION og_core.class_capacity(p_class text)
RETURNS TABLE (class_code text, active_occupied integer, on_shift_qualified integer,
               ratio integer, offerable integer, ratio_evaluation text)
LANGUAGE sql STABLE SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
  SELECT c.class_code,
         x.active,
         x.staff,
         c.ratio,
         CASE WHEN c.ratio IS NULL THEN 0 ELSE greatest(0, x.staff * c.ratio - x.active) END,
         CASE WHEN c.ratio IS NULL THEN 'UNSET'
              WHEN x.active <= x.staff * c.ratio THEN 'WITHIN'
              ELSE 'BREACH' END
    FROM og_core.resource_class c
   CROSS JOIN LATERAL (
     SELECT (SELECT count(*) FROM og_core.resource r
              WHERE r.class_code = c.class_code
                AND r.state IN ('OCCUPIED', 'TREATMENT_COMPLETE'))::integer AS active,
            (SELECT count(*) FROM og_core.staff_shift s
              WHERE s.qualification = c.staff_qualification AND s.on_shift)::integer AS staff
   ) x
   WHERE c.class_code = p_class
$$;

CREATE FUNCTION og_core.guard_resource() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_ratio     integer;
  v_cap       record;
  v_action    og_core.action;
  v_principal text;
BEGIN
  IF TG_OP = 'INSERT' THEN
    NEW.state := 'READY';
    NEW.action_id := NULL;
    NEW.session_uuid := NULL;
    NEW.state_changed_at := clock_timestamp();
    RETURN NEW;
  END IF;

  IF NEW.resource_id <> OLD.resource_id OR NEW.class_code <> OLD.class_code THEN
    RAISE EXCEPTION USING ERRCODE = 'OG042',
      MESSAGE = 'a resource''s identity and class are immutable: resource classes are non-fungible';
  END IF;

  IF NOT ((OLD.state = 'READY'              AND NEW.state = 'OCCUPIED')
       OR (OLD.state = 'OCCUPIED'           AND NEW.state = 'TREATMENT_COMPLETE')
       OR (OLD.state = 'TREATMENT_COMPLETE' AND NEW.state = 'AWAITING_CLEAN')
       OR (OLD.state = 'AWAITING_CLEAN'     AND NEW.state = 'READY')
       OR (OLD.state = 'READY'              AND NEW.state = 'AWAITING_CLEAN')) THEN
    RAISE EXCEPTION USING ERRCODE = 'OG043',
      MESSAGE = format('illegal resource transition %s -> %s', OLD.state, NEW.state);
  END IF;

  IF NEW.state = 'OCCUPIED' THEN
    -- Serialise with every other allocation and staffing change for this class.
    SELECT c.ratio INTO v_ratio FROM og_core.resource_class c WHERE c.class_code = NEW.class_code FOR UPDATE;
    IF v_ratio IS NULL THEN
      RAISE EXCEPTION USING ERRCODE = 'OG041',
        MESSAGE = format('ratio for class %s is unset; there is no permissive default', NEW.class_code);
    END IF;

    IF NEW.action_id IS NULL THEN
      RAISE EXCEPTION USING ERRCODE = 'OG031', MESSAGE = 'allocation requires a committed, signed action';
    END IF;
    SELECT * INTO v_action FROM og_core.action WHERE action_id = NEW.action_id;
    IF NOT FOUND THEN
      RAISE EXCEPTION USING ERRCODE = 'OG031', MESSAGE = format('no action %s', NEW.action_id);
    END IF;
    IF v_action.required_resource_class <> NEW.class_code THEN
      RAISE EXCEPTION USING ERRCODE = 'OG042',
        MESSAGE = format('action %s requires a %s; resource %s is a %s',
                         v_action.action_id, v_action.required_resource_class, NEW.resource_id, NEW.class_code);
    END IF;
    IF og_core.is_stopped(v_action.session_uuid) THEN
      RAISE EXCEPTION USING ERRCODE = 'OG011', MESSAGE = 'session is hard-stopped';
    END IF;

    SELECT * INTO v_cap FROM og_core.class_capacity(NEW.class_code);
    IF v_cap.active_occupied + 1 > v_cap.on_shift_qualified * v_ratio THEN
      RAISE EXCEPTION USING ERRCODE = 'OG040',
        MESSAGE = format('allocating %s would breach the %s ratio lock: %s active, %s qualified staff on shift, ratio %s',
                         NEW.resource_id, NEW.class_code, v_cap.active_occupied, v_cap.on_shift_qualified, v_ratio),
        HINT = 'A resource without a supervising member of staff within the ratio is not available capacity.';
    END IF;
    NEW.session_uuid := v_action.session_uuid;

  ELSIF NEW.state = 'TREATMENT_COMPLETE' THEN
    NEW.action_id    := OLD.action_id;
    NEW.session_uuid := OLD.session_uuid;

  ELSIF NEW.state = 'AWAITING_CLEAN' THEN
    NEW.action_id    := NULL;
    NEW.session_uuid := NULL;

  ELSIF NEW.state = 'READY' THEN
    v_principal := og_core.current_principal();
    IF v_principal IS NULL THEN
      RAISE EXCEPTION USING ERRCODE = 'OG070',
        MESSAGE = 'marking a resource READY requires an authenticated person to confirm it physically';
    END IF;
    IF NOT og_core.has_authority(v_principal, 'RESOURCE_CONFIRM') THEN
      RAISE EXCEPTION USING ERRCODE = 'OG030',
        MESSAGE = format('principal %s does not hold RESOURCE_CONFIRM', v_principal);
    END IF;
    NEW.action_id    := NULL;
    NEW.session_uuid := NULL;
  END IF;

  NEW.state_changed_at := clock_timestamp();
  RETURN NEW;
END
$$;
CREATE TRIGGER resource_guard
  BEFORE INSERT OR UPDATE ON og_core.resource
  FOR EACH ROW EXECUTE FUNCTION og_core.guard_resource();
CREATE TRIGGER resource_no_delete
  BEFORE DELETE ON og_core.resource
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();

CREATE FUNCTION og_core.ledger_resource() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_cap record;
BEGIN
  IF TG_OP = 'INSERT' THEN
    PERFORM og_audit.append_event('GOVERNANCE_CHANGE', NULL, og_core.actor(),
      jsonb_build_object('table', 'og_core.resource', 'operation', 'INSERT', 'row', to_jsonb(NEW)));
    RETURN NULL;
  END IF;
  SELECT * INTO v_cap FROM og_core.class_capacity(NEW.class_code);
  PERFORM og_audit.append_event('CAPACITY_STATE_CHANGE', coalesce(NEW.session_uuid, OLD.session_uuid), og_core.actor(),
    jsonb_build_object(
      'change',             'RESOURCE_STATE',
      'resource_id',        NEW.resource_id,
      'resource_class',     NEW.class_code,
      'prior_state',        OLD.state,
      'new_state',          NEW.state,
      'action_id',          coalesce(NEW.action_id, OLD.action_id),
      'actor',              og_core.actor(),
      'ratio_evaluation',   v_cap.ratio_evaluation,
      'active_occupied',    v_cap.active_occupied,
      'on_shift_qualified', v_cap.on_shift_qualified,
      'ratio',              v_cap.ratio));
  RETURN NULL;
END
$$;
CREATE TRIGGER resource_ledger
  AFTER INSERT OR UPDATE ON og_core.resource
  FOR EACH ROW EXECUTE FUNCTION og_core.ledger_resource();

-- Staffing changes lock the affected classes first, so a member of staff
-- going off shift and a concurrent allocation cannot both pass on stale counts.
CREATE FUNCTION og_core.guard_staff_shift() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF (SELECT kind FROM og_core.principal WHERE principal_id = NEW.principal_id) IS DISTINCT FROM 'HUMAN' THEN
    RAISE EXCEPTION USING ERRCODE = 'OG030', MESSAGE = 'only a human principal can be rostered';
  END IF;
  PERFORM 1
     FROM og_core.resource_class c
    WHERE c.staff_qualification IN (NEW.qualification, CASE WHEN TG_OP = 'UPDATE' THEN OLD.qualification END)
    ORDER BY c.class_code
      FOR UPDATE;
  NEW.changed_at := clock_timestamp();
  RETURN NEW;
END
$$;
CREATE TRIGGER staff_shift_guard
  BEFORE INSERT OR UPDATE ON og_core.staff_shift
  FOR EACH ROW EXECUTE FUNCTION og_core.guard_staff_shift();
CREATE TRIGGER staff_shift_no_delete
  BEFORE DELETE ON og_core.staff_shift
  FOR EACH ROW EXECUTE FUNCTION og_core.forbid_mutation();

-- Every staffing change re-evaluates every affected ratio in the same
-- transaction, and ledgers the result. If staff leave while resources are
-- occupied beyond the new limit, the evaluation records BREACH: the system
-- raises, it does not resolve (doc 01 §2.2). New allocations are refused
-- until the ratio is restored.
CREATE FUNCTION og_core.ledger_staff_shift() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_classes jsonb;
BEGIN
  SELECT coalesce(jsonb_agg(to_jsonb(cap) ORDER BY cap.class_code COLLATE "C"), '[]'::jsonb)
    INTO v_classes
    FROM og_core.resource_class c
   CROSS JOIN LATERAL og_core.class_capacity(c.class_code) cap
   WHERE c.staff_qualification IN (NEW.qualification, CASE WHEN TG_OP = 'UPDATE' THEN OLD.qualification END);

  PERFORM og_audit.append_event('CAPACITY_STATE_CHANGE', NULL, og_core.actor(),
    jsonb_build_object(
      'change',        'STAFFING',
      'principal_id',  NEW.principal_id,
      'qualification', NEW.qualification,
      'prior_on_shift', CASE WHEN TG_OP = 'UPDATE' THEN OLD.on_shift END,
      'on_shift',      NEW.on_shift,
      'actor',         og_core.actor(),
      'ratio_evaluation',
        CASE WHEN EXISTS (SELECT 1 FROM jsonb_array_elements(v_classes) e
                           WHERE e ->> 'ratio_evaluation' = 'BREACH') THEN 'BREACH' ELSE 'WITHIN' END,
      'classes',       v_classes));
  RETURN NULL;
END
$$;
CREATE TRIGGER staff_shift_ledger
  AFTER INSERT OR UPDATE ON og_core.staff_shift
  FOR EACH ROW EXECUTE FUNCTION og_core.ledger_staff_shift();

-- ---------------------------------------------------------------------------
-- Control-plane entry points
-- ---------------------------------------------------------------------------
CREATE FUNCTION og_core.allocate_resource(p_action_id bigint, p_resource_id text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  INSERT INTO og_core.allocation (action_id, resource_id) VALUES (p_action_id, p_resource_id);
  UPDATE og_core.resource SET state = 'OCCUPIED', action_id = p_action_id, session_uuid = NULL
   WHERE resource_id = p_resource_id;
END
$$;

CREATE FUNCTION og_core.transition_resource(p_resource_id text, p_new_state text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF p_new_state = 'OCCUPIED' THEN
    RAISE EXCEPTION USING ERRCODE = 'OG043', MESSAGE = 'use og_core.allocate_resource() to occupy a resource';
  END IF;
  UPDATE og_core.resource SET state = p_new_state WHERE resource_id = p_resource_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION USING ERRCODE = 'OG043', MESSAGE = format('unknown resource %s', p_resource_id);
  END IF;
END
$$;

CREATE FUNCTION og_core.set_shift(p_principal text, p_qualification text, p_on_shift boolean) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  UPDATE og_core.staff_shift
     SET qualification = p_qualification, on_shift = p_on_shift
   WHERE principal_id = p_principal;
  IF NOT FOUND THEN
    INSERT INTO og_core.staff_shift (principal_id, qualification, on_shift)
    VALUES (p_principal, p_qualification, p_on_shift);
  END IF;
END
$$;
