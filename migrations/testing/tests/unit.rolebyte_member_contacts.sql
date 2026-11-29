-- Unit test: a member's contacts for the papers they prepare (position, work phone, work
-- e-mail). An administrator sets them on a member of the tenant (user_contacts_set) and the
-- access list reads them; a person sets and reads their own in one workspace (self_contacts_get,
-- self_contacts_set), and a service reads an active member's (member_contacts_get); the same
-- person in two workspaces has two sets; every value is trimmed and may be empty; each field
-- takes 100 characters and not 101; a phone is digits and spaces with at most one leading +; an
-- e-mail has one @ with something before it and a dot after it; control and direction-changing
-- characters are refused; a refusal names the field and the reason (too_long or invalid) as
-- data and never echoes a value; an unchanged set writes nothing; the history says that the
-- contacts changed and never what they say; the people list carries none; a member of another
-- tenant, a revoked member and a service are not found; revoking clears all three, in the same
-- act, and says so in a line without values; only the register's own role may run the
-- procedures.
--   psql -v ON_ERROR_STOP=1 -f migrations/testing/tests/unit.rolebyte_member_contacts.sql

CREATE OR REPLACE FUNCTION pg_temp.rb(p_proc text, p_in jsonb) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE
    v jsonb;
BEGIN
    EXECUTE format('CALL rolebyte.%I($1, NULL::jsonb)', p_proc) INTO v USING p_in;
    RETURN v;
END $$;

-- The call must succeed; returns its data.
CREATE OR REPLACE FUNCTION pg_temp.ok(p_proc text, p_in jsonb, p_why text) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE
    v jsonb := pg_temp.rb(p_proc, p_in);
BEGIN
    IF v->>'result' IS DISTINCT FROM 'success' THEN
        RAISE EXCEPTION '% failed: %', p_why, v;
    END IF;
    RETURN v->'data';
END $$;

-- The call must be refused with this code; returns the refusal.
CREATE OR REPLACE FUNCTION pg_temp.refused(p_proc text, p_in jsonb, p_code text, p_why text) RETURNS jsonb
LANGUAGE plpgsql AS $$
DECLARE
    v jsonb := pg_temp.rb(p_proc, p_in);
BEGIN
    IF v->>'result' IS DISTINCT FROM 'error' OR v->>'code' IS DISTINCT FROM p_code THEN
        RAISE EXCEPTION '% should be refused with %, got %', p_why, p_code, v;
    END IF;
    RETURN v;
END $$;

-- The refusal names this field and this reason, as data, and says nothing of the value sent.
CREATE OR REPLACE FUNCTION pg_temp.names(p_refusal jsonb, p_field text, p_reason text, p_sent text, p_why text) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
    IF p_refusal->>'field' IS DISTINCT FROM p_field OR p_refusal->>'reason' IS DISTINCT FROM p_reason THEN
        RAISE EXCEPTION '% should name % and %, got %', p_why, p_field, p_reason, p_refusal;
    END IF;
    IF length(p_sent) > 3 AND position(p_sent IN p_refusal::text) > 0 THEN
        RAISE EXCEPTION '% echoed the value in its refusal: %', p_why, p_refusal;
    END IF;
END $$;

CREATE OR REPLACE FUNCTION pg_temp.c(p_pos text, p_phone text, p_email text) RETURNS jsonb
LANGUAGE sql AS $$
    SELECT jsonb_build_object('position', p_pos, 'phone', p_phone, 'email', p_email);
$$;

-- The contacts the access list reads for a member.
CREATE OR REPLACE FUNCTION pg_temp.listed(p_tenant text, p_user text) RETURNS jsonb
LANGUAGE sql AS $$
    SELECT m->'contacts'
      FROM jsonb_array_elements((SELECT po FROM (SELECT pg_temp.rb('access_list', jsonb_build_object('tenantId', p_tenant)) po) x)->'data'->'members') m
     WHERE m->>'id' = p_user;
$$;

CREATE OR REPLACE FUNCTION pg_temp.lines(p_user text) RETURNS integer
LANGUAGE sql AS $$
    SELECT count(*)::integer FROM rolebyte.event WHERE user_id = p_user AND kind = 'contactsChanged';
$$;

-- The three contacts as stored.
CREATE OR REPLACE FUNCTION pg_temp.stored(p_user text) RETURNS jsonb
LANGUAGE sql AS $$
    SELECT jsonb_build_object('position', contact_position, 'phone', contact_phone, 'email', contact_email)
      FROM rolebyte.user_account WHERE id = p_user;
$$;

DO $$
DECLARE
    v_s       text[] := ARRAY(SELECT 'sub:' || util.generate_ulid() FROM generate_series(1, 6));
    v_ta      text;
    v_tb      text;
    v_admin   text;
    v_anna    text;
    v_anna_b  text;
    v_third   text;
    v_machine text;
    v         jsonb;
    v_r       jsonb;
    v_empty   jsonb := pg_temp.c('', '', '');
    v_val     text;
    v_event   jsonb;
BEGIN
    -- ---------------------------------------------------------------- fixture
    v := pg_temp.ok('tenant_open', jsonb_build_object('actor', 'op:test', 'name', 'Contacts A',
        'administrator', jsonb_build_object('subjectKey', v_s[1], 'displayName', 'Admin A')), 'open A');
    v_ta := v->'tenant'->>'id';
    v_admin := v->'administrator'->>'id';
    v := pg_temp.ok('tenant_open', jsonb_build_object('actor', 'op:test', 'name', 'Contacts B',
        'administrator', jsonb_build_object('subjectKey', v_s[2], 'displayName', 'Admin B')), 'open B');
    v_tb := v->'tenant'->>'id';
    -- Anna works in both workspaces; a third person only in A and has never signed in.
    v_anna   := pg_temp.ok('user_invite', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'subjectKey', v_s[3],
        'displayName', 'Anna Kalniņa'), 'invite Anna to A')->>'id';
    v_anna_b := pg_temp.ok('user_invite', jsonb_build_object('actor', v_s[2], 'tenantId', v_tb, 'subjectKey', v_s[3],
        'displayName', 'Anna Kalniņa'), 'invite Anna to B')->>'id';
    v_third  := pg_temp.ok('user_invite', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'subjectKey', v_s[4],
        'displayName', 'Trešais Cilvēks'), 'invite a third person')->>'id';
    v_machine := pg_temp.ok('user_invite', jsonb_build_object('actor', 'op:test', 'tenantId', v_ta,
        'subjectKey', 'svc:unit-contacts-machine', 'displayName', 'Machine'), 'connect a service')->>'id';
    -- Anna has signed in to both workspaces; the third person has not.
    UPDATE rolebyte.user_account SET status = 'active' WHERE id IN (v_anna, v_anna_b);

    -- (1) A member starts with no contacts, and the list says so.
    IF pg_temp.listed(v_ta, v_anna) IS DISTINCT FROM v_empty THEN
        RAISE EXCEPTION 'a new member should list empty contacts, got %', pg_temp.listed(v_ta, v_anna);
    END IF;

    -- (2) An administrator sets them: kept as typed (diacritics too), trimmed, and the list reads them.
    v := pg_temp.ok('user_contacts_set', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_anna,
        'contacts', pg_temp.c('  Tāmētāja ', ' +371 20 000 001', 'anna.kalnina@paraugsmetals.lv ')), 'set the contacts');
    IF (v->>'changed')::boolean IS NOT TRUE OR v->>'userId' IS DISTINCT FROM v_anna THEN
        RAISE EXCEPTION 'setting contacts should say it changed the member: %', v;
    END IF;
    IF pg_temp.listed(v_ta, v_anna) IS DISTINCT FROM
       pg_temp.c('Tāmētāja', '+371 20 000 001', 'anna.kalnina@paraugsmetals.lv') THEN
        RAISE EXCEPTION 'the list should read the contacts as kept, got %', pg_temp.listed(v_ta, v_anna);
    END IF;

    -- (3) One history line, under the administrator, about the member, with no value in it.
    IF pg_temp.lines(v_anna) <> 1 THEN
        RAISE EXCEPTION 'setting contacts should write one history line, wrote %', pg_temp.lines(v_anna);
    END IF;
    SELECT jsonb_build_object('actor', actor, 'tenant', tenant_id, 'payload', payload) INTO v_event
      FROM rolebyte.event WHERE user_id = v_anna AND kind = 'contactsChanged';
    IF v_event IS DISTINCT FROM jsonb_build_object('actor', v_s[1], 'tenant', v_ta, 'payload', '{"cleared":false}'::jsonb) THEN
        RAISE EXCEPTION 'the history line should name the administrator and say only that contacts were set: %', v_event;
    END IF;
    -- Only this test's two companies: other tests share the database, and a generated identifier can hold any digits.
    IF EXISTS (SELECT 1 FROM rolebyte.event WHERE tenant_id IN (v_ta, v_tb)
                                             AND (payload::text LIKE '%20 000 001%' OR payload::text LIKE '%20000001%' OR payload::text LIKE '%paraugsmetals%'
                                                  OR payload::text LIKE '%Tāmētāja%')) THEN
        RAISE EXCEPTION 'a contact value reached the history';
    END IF;

    -- (4) The same contacts again change nothing and write nothing.
    v := pg_temp.ok('user_contacts_set', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_anna,
        'contacts', pg_temp.c('Tāmētāja', '+371 20 000 001', 'anna.kalnina@paraugsmetals.lv')), 'set them again');
    IF (v->>'changed')::boolean IS NOT FALSE OR pg_temp.lines(v_anna) <> 1 THEN
        RAISE EXCEPTION 'unchanged contacts should change and write nothing: % / % lines', v, pg_temp.lines(v_anna);
    END IF;

    -- (5) The same person in another workspace has contacts of their own.
    IF pg_temp.stored(v_anna_b) IS DISTINCT FROM v_empty THEN
        RAISE EXCEPTION 'the other workspace''s contacts should be untouched, got %', pg_temp.stored(v_anna_b);
    END IF;
    v := pg_temp.ok('self_contacts_set', jsonb_build_object('tenantId', v_tb, 'subjectKey', v_s[3],
        'contacts', pg_temp.c('Vadītāja', '20000002', 'anna@citsuznemums.lv')), 'Anna sets her contacts in B');
    IF pg_temp.stored(v_anna) IS DISTINCT FROM pg_temp.c('Tāmētāja', '+371 20 000 001', 'anna.kalnina@paraugsmetals.lv')
       OR pg_temp.stored(v_anna_b) IS DISTINCT FROM pg_temp.c('Vadītāja', '20000002', 'anna@citsuznemums.lv') THEN
        RAISE EXCEPTION 'each workspace should keep its own contacts: % / %', pg_temp.stored(v_anna), pg_temp.stored(v_anna_b);
    END IF;

    -- (6) A person reads and sets their own; the line is under their own name.
    v := pg_temp.ok('self_contacts_get', jsonb_build_object('tenantId', v_ta, 'subjectKey', v_s[3]), 'Anna reads her own in A');
    IF v->>'position' IS DISTINCT FROM 'Tāmētāja' OR v->>'phone' IS DISTINCT FROM '+371 20 000 001'
       OR v->>'email' IS DISTINCT FROM 'anna.kalnina@paraugsmetals.lv' THEN
        RAISE EXCEPTION 'a person should read their own contacts in this workspace: %', v;
    END IF;
    v := pg_temp.ok('self_contacts_set', jsonb_build_object('tenantId', v_ta, 'subjectKey', v_s[3],
        'contacts', pg_temp.c('Tāmētāja', '20000001', 'anna.kalnina@paraugsmetals.lv')), 'Anna changes her phone');
    IF (v->>'changed')::boolean IS NOT TRUE THEN
        RAISE EXCEPTION 'a changed phone should say it changed: %', v;
    END IF;
    SELECT jsonb_build_object('actor', actor, 'payload', payload) INTO v_event
      FROM rolebyte.event WHERE user_id = v_anna AND kind = 'contactsChanged' AND actor = v_s[3];
    IF v_event IS DISTINCT FROM jsonb_build_object('actor', v_s[3], 'payload', '{"cleared":false}'::jsonb) THEN
        RAISE EXCEPTION 'the line should be under the person''s own name: %', v_event;
    END IF;
    v := pg_temp.ok('self_contacts_get', jsonb_build_object('tenantId', v_ta, 'subjectKey', v_s[3]), 'Anna reads them again');
    IF v->>'phone' IS DISTINCT FROM '20000001' THEN
        RAISE EXCEPTION 'the phone should read as changed: %', v;
    END IF;

    -- (7) A service reads an active member's contacts through member_contacts_get.
    v := pg_temp.ok('member_contacts_get', jsonb_build_object('tenantId', v_ta, 'subjectKey', v_s[3]), 'read for a paper');
    IF v->>'position' IS DISTINCT FROM 'Tāmētāja' OR v->>'phone' IS DISTINCT FROM '20000001'
       OR v->>'email' IS DISTINCT FROM 'anna.kalnina@paraugsmetals.lv' THEN
        RAISE EXCEPTION 'the paper''s read should answer the three: %', v;
    END IF;
    IF (SELECT count(*) FROM jsonb_object_keys(v)) <> 3 THEN
        RAISE EXCEPTION 'the paper''s read should answer exactly three keys: %', v;
    END IF;

    -- (8) The people list carries no contact of anyone.
    v := pg_temp.ok('user_list', jsonb_build_object('tenantId', v_ta), 'the people list');
    IF EXISTS (SELECT 1 FROM jsonb_array_elements(v->'users') u
                WHERE u ? 'contacts' OR u ? 'position' OR u ? 'phone' OR u ? 'email')
       OR v::text LIKE '%paraugsmetals%' OR v::text LIKE '%20000001%' THEN
        RAISE EXCEPTION 'the people list should carry no contact: %', v;
    END IF;

    -- (9) Each field takes 100 characters and not 101; the refusal names the field and says too_long.
    v := pg_temp.ok('user_contacts_set', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_anna,
        'contacts', pg_temp.c(repeat('ā', 100), repeat('1', 100), repeat('e', 91) || '@' || repeat('d', 5) || '.lv')),
        'three fields at the limit');
    IF char_length(pg_temp.stored(v_anna)->>'position') <> 100 OR char_length(pg_temp.stored(v_anna)->>'phone') <> 100
       OR char_length(pg_temp.stored(v_anna)->>'email') <> 100 THEN
        RAISE EXCEPTION '100 characters should be kept in each field: %', pg_temp.stored(v_anna);
    END IF;
    v_r := pg_temp.refused('user_contacts_set', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_anna,
        'contacts', pg_temp.c(repeat('ā', 101), '', '')), 'membership:invalid', '101 characters of position');
    PERFORM pg_temp.names(v_r, 'position', 'too_long', repeat('ā', 101), '101 characters of position');
    v_r := pg_temp.refused('user_contacts_set', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_anna,
        'contacts', pg_temp.c('', repeat('1', 101), '')), 'membership:invalid', '101 digits of phone');
    PERFORM pg_temp.names(v_r, 'phone', 'too_long', repeat('1', 101), '101 digits of phone');
    v_r := pg_temp.refused('user_contacts_set', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_anna,
        'contacts', pg_temp.c('', '', repeat('e', 92) || '@' || repeat('d', 5) || '.lv')), 'membership:invalid', '101 characters of e-mail');
    PERFORM pg_temp.names(v_r, 'email', 'too_long', repeat('e', 92), '101 characters of e-mail');
    IF char_length(pg_temp.stored(v_anna)->>'position') <> 100 THEN
        RAISE EXCEPTION 'a refusal should change nothing: %', pg_temp.stored(v_anna);
    END IF;

    -- (10) The e-mail's shape: the first is kept, the others refused naming the e-mail.
    PERFORM pg_temp.ok('user_contacts_set', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_anna,
        'contacts', pg_temp.c('', '', 'anna.kalnina@paraugsmetals.lv')), 'a good e-mail');
    FOREACH v_val IN ARRAY ARRAY['anna.kalnina', 'anna@', '@paraugsmetals.lv', 'a@b', 'a@@b.lv', 'a b@c.lv', 'a@b..lv', 'a@.lv', 'a@b.',
                                 'a@b' || chr(10) || '.lv']
    LOOP
        v_r := pg_temp.refused('user_contacts_set', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_anna,
            'contacts', pg_temp.c('', '', v_val)), 'membership:invalid', 'e-mail ' || v_val);
        PERFORM pg_temp.names(v_r, 'email', 'invalid', v_val, 'e-mail ' || v_val);
    END LOOP;
    IF pg_temp.stored(v_anna)->>'email' IS DISTINCT FROM 'anna.kalnina@paraugsmetals.lv' THEN
        RAISE EXCEPTION 'the refused e-mails should change nothing: %', pg_temp.stored(v_anna);
    END IF;

    -- (11) The phone's shape: the first two are kept, the others refused naming the phone.
    PERFORM pg_temp.ok('user_contacts_set', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_anna,
        'contacts', pg_temp.c('', '+371 20 000 001', '')), 'a phone with a plus');
    PERFORM pg_temp.ok('user_contacts_set', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_anna,
        'contacts', pg_temp.c('', '20000001', '')), 'a phone with digits');
    FOREACH v_val IN ARRAY ARRAY['tel. 2000', '20+0001', '++371 2000', '+', '+ ', '20-000-001', '(371) 2000', '2000a']
    LOOP
        v_r := pg_temp.refused('user_contacts_set', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_anna,
            'contacts', pg_temp.c('', v_val, '')), 'membership:invalid', 'phone ' || v_val);
        PERFORM pg_temp.names(v_r, 'phone', 'invalid', v_val, 'phone ' || v_val);
    END LOOP;
    IF pg_temp.stored(v_anna)->>'phone' IS DISTINCT FROM '20000001' THEN
        RAISE EXCEPTION 'the refused phones should change nothing: %', pg_temp.stored(v_anna);
    END IF;

    -- (12) Control and direction-changing characters are refused, in each field.
    FOREACH v_val IN ARRAY ARRAY['Tāmē' || chr(10) || 'tāja', 'Tāmē' || chr(9) || 'tāja', 'Tāmē' || chr(7) || 'tāja',
                                 'Tāmē' || chr(8238) || 'tāja', 'Tāmē' || chr(8294) || 'tāja', 'Tāmē' || chr(133) || 'tāja',
                                 'Tāmē' || chr(8232) || 'tāja']
    LOOP
        v_r := pg_temp.refused('user_contacts_set', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_anna,
            'contacts', pg_temp.c(v_val, '', '')), 'membership:invalid', 'position with a control character');
        PERFORM pg_temp.names(v_r, 'position', 'invalid', v_val, 'position with a control character');
    END LOOP;

    -- (13) A value that is not text, or a missing one, is refused naming it; contacts not an object too.
    v_r := pg_temp.refused('user_contacts_set', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_anna,
        'contacts', '{"position":"a","phone":5,"email":""}'::jsonb), 'membership:invalid', 'a phone that is a number');
    PERFORM pg_temp.names(v_r, 'phone', 'invalid', 'zzzz', 'a phone that is a number');
    v_r := pg_temp.refused('user_contacts_set', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_anna,
        'contacts', '{"position":"a","phone":""}'::jsonb), 'membership:invalid', 'no e-mail key');
    PERFORM pg_temp.names(v_r, 'email', 'invalid', 'zzzz', 'no e-mail key');
    PERFORM pg_temp.refused('user_contacts_set', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_anna,
        'contacts', '"text"'::jsonb), 'membership:invalid', 'contacts as text');
    PERFORM pg_temp.refused('user_contacts_set', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_anna),
        'membership:invalid', 'no contacts');
    PERFORM pg_temp.refused('user_contacts_set', jsonb_build_object('tenantId', v_ta, 'userId', v_anna,
        'contacts', v_empty), 'membership:invalid', 'no actor');
    PERFORM pg_temp.refused('self_contacts_set', jsonb_build_object('tenantId', v_ta, 'subjectKey', v_s[3]),
        'membership:invalid', 'a person''s own with no contacts');
    PERFORM pg_temp.refused('self_contacts_get', jsonb_build_object('tenantId', v_ta), 'membership:invalid', 'no subject');
    PERFORM pg_temp.refused('member_contacts_get', jsonb_build_object('subjectKey', v_s[3]), 'membership:invalid', 'no tenant');
    -- A person's own refusal names the field the same way.
    v_r := pg_temp.refused('self_contacts_set', jsonb_build_object('tenantId', v_ta, 'subjectKey', v_s[3],
        'contacts', pg_temp.c('', 'tel. 2000', '')), 'membership:invalid', 'a person''s own bad phone');
    PERFORM pg_temp.names(v_r, 'phone', 'invalid', 'tel. 2000', 'a person''s own bad phone');

    -- (14) Emptied fields are saved as none.
    PERFORM pg_temp.ok('user_contacts_set', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_anna,
        'contacts', v_empty), 'clear them');
    IF pg_temp.stored(v_anna) IS DISTINCT FROM v_empty THEN
        RAISE EXCEPTION 'cleared contacts should be empty: %', pg_temp.stored(v_anna);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM rolebyte.event WHERE user_id = v_anna AND kind = 'contactsChanged'
                    AND payload = '{"cleared":true}'::jsonb) THEN
        RAISE EXCEPTION 'clearing should write a line saying cleared';
    END IF;

    -- (15) Not found: another tenant's member, an unknown member, a service, a person who is not an
    --      active member of that workspace; and the other workspace's administrator cannot reach them.
    PERFORM pg_temp.refused('user_contacts_set', jsonb_build_object('actor', v_s[2], 'tenantId', v_tb, 'userId', v_anna,
        'contacts', v_empty), 'membership:not_found', 'A''s member through B');
    PERFORM pg_temp.refused('user_contacts_set', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', util.generate_ulid(),
        'contacts', v_empty), 'membership:not_found', 'an unknown member');
    PERFORM pg_temp.refused('self_contacts_get', jsonb_build_object('tenantId', v_tb, 'subjectKey', v_s[4]),
        'membership:not_found', 'a person who is not a member of B');
    PERFORM pg_temp.refused('self_contacts_set', jsonb_build_object('tenantId', v_tb, 'subjectKey', v_s[4],
        'contacts', v_empty), 'membership:not_found', 'a person who is not a member of B sets');
    PERFORM pg_temp.refused('self_contacts_get', jsonb_build_object('tenantId', v_ta, 'subjectKey', v_s[4]),
        'membership:not_found', 'a member who has not signed in');
    PERFORM pg_temp.refused('self_contacts_set', jsonb_build_object('tenantId', v_ta, 'subjectKey', v_s[4],
        'contacts', v_empty), 'membership:not_found', 'a member who has not signed in sets');
    PERFORM pg_temp.refused('member_contacts_get', jsonb_build_object('tenantId', v_tb, 'subjectKey', v_s[4]),
        'membership:not_found', 'the paper''s read of another workspace''s member');
    PERFORM pg_temp.refused('member_contacts_get', jsonb_build_object('tenantId', v_ta, 'subjectKey', 'svc:unit-contacts-machine'),
        'membership:not_found', 'the paper''s read of a service');
    PERFORM pg_temp.refused('self_contacts_set', jsonb_build_object('tenantId', v_ta, 'subjectKey', 'svc:unit-contacts-machine',
        'contacts', v_empty), 'membership:not_found', 'a service sets its own');
    IF pg_temp.stored(v_third) IS DISTINCT FROM v_empty OR pg_temp.stored(v_anna_b) IS DISTINCT FROM
       pg_temp.c('Vadītāja', '20000002', 'anna@citsuznemums.lv') THEN
        RAISE EXCEPTION 'the refused calls should change nothing';
    END IF;
    -- A service is given no contacts by an administrator either: the account is found and refused.
    v_r := pg_temp.rb('user_contacts_set', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_machine,
        'contacts', pg_temp.c('x', '', '')));
    IF v_r->>'result' IS DISTINCT FROM 'error' THEN
        RAISE EXCEPTION 'a service should be given no contacts: %', v_r;
    END IF;

    -- (16) Revoking clears all three in the same act, with one line that says so and no value.
    PERFORM pg_temp.ok('user_contacts_set', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_anna,
        'contacts', pg_temp.c('Tāmētāja', '20000001', 'anna.kalnina@paraugsmetals.lv')), 'set before revoking');
    PERFORM pg_temp.ok('user_revoke', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_anna), 'revoke Anna in A');
    IF pg_temp.stored(v_anna) IS DISTINCT FROM v_empty THEN
        RAISE EXCEPTION 'a revoked member should keep no contacts: %', pg_temp.stored(v_anna);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM rolebyte.event WHERE user_id = v_anna AND kind = 'contactsChanged'
                    AND payload = '{"cleared":true,"revoked":true}'::jsonb) THEN
        RAISE EXCEPTION 'revoking should write a line saying the contacts were cleared';
    END IF;
    IF EXISTS (SELECT 1 FROM rolebyte.event WHERE payload::text LIKE '%20000001%' OR payload::text LIKE '%paraugsmetals%') THEN
        RAISE EXCEPTION 'a contact value reached the history';
    END IF;
    PERFORM pg_temp.refused('member_contacts_get', jsonb_build_object('tenantId', v_ta, 'subjectKey', v_s[3]),
        'membership:not_found', 'the paper''s read of a revoked member');
    PERFORM pg_temp.refused('self_contacts_get', jsonb_build_object('tenantId', v_ta, 'subjectKey', v_s[3]),
        'membership:not_found', 'a revoked member reads their own');
    PERFORM pg_temp.refused('self_contacts_set', jsonb_build_object('tenantId', v_ta, 'subjectKey', v_s[3],
        'contacts', pg_temp.c('Tāmētāja', '', '')), 'membership:not_found', 'a revoked member sets their own');
    PERFORM pg_temp.refused('user_contacts_set', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_anna,
        'contacts', pg_temp.c('Tāmētāja', '', '')), 'membership:not_found', 'an administrator sets a revoked member''s');
    IF pg_temp.stored(v_anna) IS DISTINCT FROM v_empty THEN
        RAISE EXCEPTION 'no contacts should be written on a revoked member: %', pg_temp.stored(v_anna);
    END IF;
    -- Her other workspace is not touched by the revoking in this one.
    IF pg_temp.stored(v_anna_b) IS DISTINCT FROM pg_temp.c('Vadītāja', '20000002', 'anna@citsuznemums.lv') THEN
        RAISE EXCEPTION 'revoking in A should leave B''s contacts: %', pg_temp.stored(v_anna_b);
    END IF;
    -- A member with no contacts writes no line when revoked.
    PERFORM pg_temp.ok('user_revoke', jsonb_build_object('actor', v_s[1], 'tenantId', v_ta, 'userId', v_third), 'revoke the third person');
    IF pg_temp.lines(v_third) <> 0 THEN
        RAISE EXCEPTION 'revoking a member with no contacts should write no contacts line, wrote %', pg_temp.lines(v_third);
    END IF;

    -- (17) Only the register's own role may run the procedures.
    FOREACH v_val IN ARRAY ARRAY['user_contacts_set', 'self_contacts_get', 'self_contacts_set', 'member_contacts_get']
    LOOP
        IF NOT has_function_privilege('rolebyte_public', 'rolebyte.' || v_val || '(jsonb, jsonb)', 'EXECUTE') THEN
            RAISE EXCEPTION 'the register''s role may not run rolebyte.%', v_val;
        END IF;
        IF has_function_privilege('public', 'rolebyte.' || v_val || '(jsonb, jsonb)', 'EXECUTE') THEN
            RAISE EXCEPTION 'every role may run rolebyte.%', v_val;
        END IF;
    END LOOP;

    -- (18) The table's own rules hold whatever a procedure did.
    BEGIN
        UPDATE rolebyte.user_account SET contact_phone = 'tel. 2000' WHERE id = v_admin;
        RAISE EXCEPTION 'a bad phone was accepted by the table';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        UPDATE rolebyte.user_account SET contact_email = 'nobody' WHERE id = v_admin;
        RAISE EXCEPTION 'a bad e-mail was accepted by the table';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        UPDATE rolebyte.user_account SET contact_position = repeat('x', 101) WHERE id = v_admin;
        RAISE EXCEPTION 'a position of 101 characters was accepted by the table';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        UPDATE rolebyte.user_account SET contact_position = 'a' || chr(8238) || 'b' WHERE id = v_admin;
        RAISE EXCEPTION 'a direction override was accepted by the table';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    UPDATE rolebyte.user_account SET contact_phone = '+371 20 000 001', contact_email = 'a@b.lv', contact_position = 'Tāmētāja'
     WHERE id = v_admin;

    RAISE NOTICE 'PASS unit.rolebyte_member_contacts';
END $$;
