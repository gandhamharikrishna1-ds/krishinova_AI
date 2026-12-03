-- KrishiNova farmer dashboard: identity, farm relationships, and private reads.
-- This migration does not delete, rewrite, or guess ownership for existing events.

-- Fail before making schema or bucket changes if the existing detector schema,
-- bucket, RLS state, or legacy write permissions are not present.
do $$
declare
    missing_columns text[];
    incompatible_columns text[];
begin
    if to_regclass('public.threat_events') is null then
        raise exception 'public.threat_events must exist before applying the farmer dashboard migration.';
    end if;

    if not exists (
        select 1
        from pg_class c
        join pg_namespace n on n.oid = c.relnamespace
        where n.nspname = 'public'
          and c.relname = 'threat_events'
          and c.relkind in ('r', 'p')
    ) then
        raise exception 'public.threat_events must be a table or partitioned table.';
    end if;

    select array_agg(required.column_name)
    into missing_columns
    from (values
        ('id'),
        ('threat_class'),
        ('confidence'),
        ('detected_at'),
        ('created_at'),
        ('image_path'),
        ('source')
    ) as required(column_name)
    where not exists (
        select 1
        from information_schema.columns c
        where c.table_schema = 'public'
          and c.table_name = 'threat_events'
          and c.column_name = required.column_name
    );

    if missing_columns is not null then
        raise exception 'public.threat_events is missing detector columns: %', missing_columns;
    end if;

    if not exists (
        select 1
        from information_schema.columns c
        where c.table_schema = 'public'
          and c.table_name = 'threat_events'
          and c.column_name = 'id'
          and (c.column_default is not null or c.is_identity = 'YES')
    ) then
        raise exception 'public.threat_events.id must generate its own value because the detector does not supply one.';
    end if;

    select array_agg(c.column_name)
    into incompatible_columns
    from information_schema.columns c
    where c.table_schema = 'public'
      and c.table_name = 'threat_events'
      and (
          (c.column_name in ('threat_class', 'image_path', 'source')
              and c.data_type not in ('text', 'character varying', 'character'))
          or (c.column_name = 'confidence'
              and c.data_type not in ('numeric', 'real', 'double precision'))
          or (c.column_name in ('detected_at', 'created_at')
              and c.data_type not in ('timestamp with time zone', 'timestamp without time zone'))
      );

    if incompatible_columns is not null then
        raise exception 'public.threat_events has incompatible detector column types: %', incompatible_columns;
    end if;

    if exists (
        select 1
        from information_schema.columns c
        where c.table_schema = 'public'
          and c.table_name = 'threat_events'
          and c.column_name in ('farm_id', 'camera_source_id', 'zone_id')
          and (c.is_nullable = 'NO' or c.column_default is not null)
    ) then
        raise exception 'Existing threat_events association columns must be nullable and have no default to preserve unassigned legacy records.';
    end if;

    if exists (
        select 1
        from information_schema.columns c
        where c.table_schema = 'public'
          and c.table_name = 'threat_events'
          and c.column_name in ('farm_id', 'camera_source_id', 'zone_id')
          and c.data_type <> 'uuid'
    ) then
        raise exception 'Existing threat_events farm_id, camera_source_id, and zone_id columns must be UUIDs.';
    end if;

    if exists (
        select 1
        from (values
            ('farmer_profiles'),
            ('farms'),
            ('farm_zones'),
            ('camera_sources'),
            ('camera_source_credentials')
        ) as dashboard_table(table_name)
        join pg_class c on c.oid = to_regclass('public.' || dashboard_table.table_name)
        where c.relkind not in ('r', 'p')
    ) then
        raise exception 'A dashboard table name is already occupied by a non-table relation; inspect the existing public schema before continuing.';
    end if;

    select array_agg(format('%s.%s expected %s', expected.table_name, expected.column_name, expected.data_type))
    into incompatible_columns
    from (values
        ('farmer_profiles', 'id', 'uuid'),
        ('farmer_profiles', 'full_name', 'text'),
        ('farmer_profiles', 'email', 'text'),
        ('farmer_profiles', 'created_at', 'timestamp with time zone'),
        ('farms', 'id', 'uuid'),
        ('farms', 'owner_id', 'uuid'),
        ('farms', 'name', 'text'),
        ('farms', 'created_at', 'timestamp with time zone'),
        ('farm_zones', 'id', 'uuid'),
        ('farm_zones', 'farm_id', 'uuid'),
        ('farm_zones', 'name', 'text'),
        ('farm_zones', 'location', 'text'),
        ('farm_zones', 'status', 'text'),
        ('farm_zones', 'created_at', 'timestamp with time zone'),
        ('camera_sources', 'id', 'uuid'),
        ('camera_sources', 'farm_id', 'uuid'),
        ('camera_sources', 'name', 'text'),
        ('camera_sources', 'source_type', 'text'),
        ('camera_sources', 'is_active', 'boolean'),
        ('camera_sources', 'last_seen_at', 'timestamp with time zone'),
        ('camera_sources', 'created_at', 'timestamp with time zone'),
        ('camera_source_credentials', 'camera_source_id', 'uuid'),
        ('camera_source_credentials', 'credential_hash', 'text'),
        ('camera_source_credentials', 'created_at', 'timestamp with time zone')
    ) as expected(table_name, column_name, data_type)
    join pg_class existing_table
      on existing_table.oid = to_regclass('public.' || expected.table_name)
    left join information_schema.columns existing_column
      on existing_column.table_schema = 'public'
     and existing_column.table_name = expected.table_name
     and existing_column.column_name = expected.column_name
    where existing_column.column_name is null
       or existing_column.data_type <> expected.data_type;

    if incompatible_columns is not null then
        raise exception 'Existing dashboard tables have incompatible/missing columns: %', incompatible_columns;
    end if;

    if to_regclass('storage.objects') is null
       or not exists (
            select 1
            from pg_class c
            join pg_namespace n on n.oid = c.relnamespace
            where n.nspname = 'storage'
              and c.relname = 'objects'
              and c.relrowsecurity
       ) then
        raise exception 'storage.objects must exist with RLS enabled before applying farmer image policies.';
    end if;

    if to_regclass('storage.buckets') is null
       or not exists (
            select 1 from storage.buckets where id = 'threat_images'
       ) then
        raise exception 'The existing threat_images Storage bucket must exist.';
    end if;

    if not has_schema_privilege('anon', 'public', 'USAGE') then
        raise exception 'anon needs existing USAGE on the public schema for the legacy detector insert path.';
    end if;

    if not has_schema_privilege('authenticated', 'public', 'USAGE') then
        raise exception 'authenticated needs existing USAGE on the public schema for dashboard queries.';
    end if;

    if not has_table_privilege('authenticated', 'storage.objects', 'SELECT') then
        raise exception 'authenticated needs existing SELECT permission on storage.objects for private signed snapshots; no global grant was added.';
    end if;

    if not has_table_privilege('anon', 'public.threat_events', 'INSERT')
       or not exists (
            select 1
            from pg_policies p
            where p.schemaname = 'public'
              and p.tablename = 'threat_events'
              and p.permissive = 'PERMISSIVE'
              and p.cmd in ('INSERT', 'ALL')
              and (p.roles @> array['anon']::name[] or p.roles @> array['public']::name[])
       ) then
        raise exception 'The existing anonymous threat_events insert grant and permissive policy must remain available for the current detector.';
    end if;

    if pg_get_serial_sequence('public.threat_events', 'id') is not null
       and not has_sequence_privilege(
            'anon',
            pg_get_serial_sequence('public.threat_events', 'id'),
            'USAGE'
       ) then
        raise exception 'anon needs USAGE on the threat_events.id sequence because the current detector does not supply event IDs.';
    end if;

    if not has_table_privilege('anon', 'storage.objects', 'INSERT')
       or not exists (
            select 1
            from pg_policies p
            where p.schemaname = 'storage'
              and p.tablename = 'objects'
              and p.permissive = 'PERMISSIVE'
              and p.cmd in ('INSERT', 'ALL')
              and (p.roles @> array['anon']::name[] or p.roles @> array['public']::name[])
       ) then
        raise exception 'The existing anonymous Storage insert grant and permissive policy must remain available for the current detector.';
    end if;
end;
$$;

create table if not exists public.farmer_profiles (
    id uuid primary key references auth.users (id) on delete cascade,
    full_name text not null,
    email text not null,
    created_at timestamptz not null default now()
);

create table if not exists public.farms (
    id uuid primary key default gen_random_uuid(),
    owner_id uuid not null references auth.users (id) on delete cascade,
    name text not null,
    created_at timestamptz not null default now()
);

create table if not exists public.farm_zones (
    id uuid primary key default gen_random_uuid(),
    farm_id uuid not null references public.farms (id) on delete cascade,
    name text not null,
    location text,
    status text not null default 'secure'
        check (status in ('secure', 'monitoring', 'moderate', 'critical')),
    created_at timestamptz not null default now()
);

create table if not exists public.camera_sources (
    id uuid primary key default gen_random_uuid(),
    farm_id uuid not null references public.farms (id) on delete cascade,
    name text not null,
    source_type text not null default 'opencv',
    is_active boolean not null default true,
    last_seen_at timestamptz,
    created_at timestamptz not null default now(),
    unique (id, farm_id)
);

-- This table is backend-only. Store a hash of each camera credential, never its
-- plaintext token. Do not grant browser roles access to it.
create table if not exists public.camera_source_credentials (
    camera_source_id uuid primary key references public.camera_sources (id) on delete cascade,
    credential_hash text not null,
    created_at timestamptz not null default now()
);

-- Nullable additions preserve all current records. Existing rows deliberately
-- remain unassigned until an operator verifies their farm ownership.
alter table public.threat_events
    add column if not exists farm_id uuid references public.farms (id) on delete set null,
    add column if not exists camera_source_id uuid references public.camera_sources (id) on delete set null,
    add column if not exists zone_id uuid references public.farm_zones (id) on delete set null;

create index if not exists threat_events_farm_detected_at_idx
    on public.threat_events (farm_id, detected_at desc);
create index if not exists farms_owner_id_idx
    on public.farms (owner_id);
create index if not exists farm_zones_farm_id_idx
    on public.farm_zones (farm_id);
create index if not exists camera_sources_farm_id_idx
    on public.camera_sources (farm_id);

-- Composite unique indexes let threat events prove that their camera and zone
-- belong to the same farm recorded on the event.
create unique index if not exists farm_zones_id_farm_id_key
    on public.farm_zones (id, farm_id);
create unique index if not exists camera_sources_id_farm_id_key
    on public.camera_sources (id, farm_id);

do $$
begin
    if not exists (
        select 1
        from pg_constraint
        where conrelid = 'public.threat_events'::regclass
          and conname = 'threat_events_camera_source_farm_id_fkey'
    ) then
        alter table public.threat_events
            add constraint threat_events_camera_source_farm_id_fkey
            foreign key (camera_source_id, farm_id)
            references public.camera_sources (id, farm_id)
            not valid;
    end if;

    if not exists (
        select 1
        from pg_constraint
        where conrelid = 'public.threat_events'::regclass
          and conname = 'threat_events_zone_farm_id_fkey'
    ) then
        alter table public.threat_events
            add constraint threat_events_zone_farm_id_fkey
            foreign key (zone_id, farm_id)
            references public.farm_zones (id, farm_id)
            not valid;
    end if;
end;
$$;

create or replace function public.create_farmer_account_rows()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
    farmer_name text;
    registered_farm_name text;
begin
    farmer_name := nullif(btrim(new.raw_user_meta_data ->> 'full_name'), '');
    registered_farm_name := nullif(btrim(new.raw_user_meta_data ->> 'farm_name'), '');

    if farmer_name is null or registered_farm_name is null or new.email is null then
        raise exception 'Farmer name, farm name, and email are required.';
    end if;

    insert into public.farmer_profiles (id, full_name, email)
    values (new.id, farmer_name, new.email);

    insert into public.farms (owner_id, name)
    values (new.id, registered_farm_name);

    return new;
end;
$$;

drop trigger if exists on_auth_user_created_farmer_dashboard on auth.users;
create trigger on_auth_user_created_farmer_dashboard
    after insert on auth.users
    for each row execute function public.create_farmer_account_rows();
revoke all on function public.create_farmer_account_rows() from public, anon, authenticated;

alter table public.farmer_profiles enable row level security;
alter table public.farms enable row level security;
alter table public.farm_zones enable row level security;
alter table public.camera_sources enable row level security;
alter table public.camera_source_credentials enable row level security;
alter table public.threat_events enable row level security;

drop policy if exists farmer_profiles_select_own on public.farmer_profiles;
create policy farmer_profiles_select_own
    on public.farmer_profiles for select to authenticated
    using (id = (select auth.uid()));
drop policy if exists farmer_profiles_update_own on public.farmer_profiles;
create policy farmer_profiles_update_own
    on public.farmer_profiles for update to authenticated
    using (id = (select auth.uid()))
    with check (id = (select auth.uid()));

drop policy if exists farms_select_own on public.farms;
create policy farms_select_own
    on public.farms for select to authenticated
    using (owner_id = (select auth.uid()));
drop policy if exists farms_update_own on public.farms;
create policy farms_update_own
    on public.farms for update to authenticated
    using (owner_id = (select auth.uid()))
    with check (owner_id = (select auth.uid()));

drop policy if exists farm_zones_select_own on public.farm_zones;
create policy farm_zones_select_own
    on public.farm_zones for select to authenticated
    using (exists (
        select 1 from public.farms f
        where f.id = farm_zones.farm_id and f.owner_id = (select auth.uid())
    ));
drop policy if exists farm_zones_manage_own on public.farm_zones;
create policy farm_zones_manage_own
    on public.farm_zones for all to authenticated
    using (exists (
        select 1 from public.farms f
        where f.id = farm_zones.farm_id and f.owner_id = (select auth.uid())
    ))
    with check (exists (
        select 1 from public.farms f
        where f.id = farm_zones.farm_id and f.owner_id = (select auth.uid())
    ));

drop policy if exists camera_sources_select_own on public.camera_sources;
create policy camera_sources_select_own
    on public.camera_sources for select to authenticated
    using (exists (
        select 1 from public.farms f
        where f.id = camera_sources.farm_id and f.owner_id = (select auth.uid())
    ));
drop policy if exists camera_sources_manage_own on public.camera_sources;
create policy camera_sources_manage_own
    on public.camera_sources for all to authenticated
    using (exists (
        select 1 from public.farms f
        where f.id = camera_sources.farm_id and f.owner_id = (select auth.uid())
    ))
    with check (exists (
        select 1 from public.farms f
        where f.id = camera_sources.farm_id and f.owner_id = (select auth.uid())
    ));

-- Restrictive policies keep older permissive policies from widening access.
drop policy if exists farmer_profiles_restrict_owner on public.farmer_profiles;
create policy farmer_profiles_restrict_owner
    on public.farmer_profiles as restrictive for all to authenticated
    using (id = (select auth.uid()))
    with check (id = (select auth.uid()));

drop policy if exists farms_restrict_owner on public.farms;
create policy farms_restrict_owner
    on public.farms as restrictive for all to authenticated
    using (owner_id = (select auth.uid()))
    with check (owner_id = (select auth.uid()));

drop policy if exists farm_zones_restrict_owner on public.farm_zones;
create policy farm_zones_restrict_owner
    on public.farm_zones as restrictive for all to authenticated
    using (exists (
        select 1 from public.farms f
        where f.id = farm_zones.farm_id and f.owner_id = (select auth.uid())
    ))
    with check (exists (
        select 1 from public.farms f
        where f.id = farm_zones.farm_id and f.owner_id = (select auth.uid())
    ));

drop policy if exists camera_sources_restrict_owner on public.camera_sources;
create policy camera_sources_restrict_owner
    on public.camera_sources as restrictive for all to authenticated
    using (exists (
        select 1 from public.farms f
        where f.id = camera_sources.farm_id and f.owner_id = (select auth.uid())
    ))
    with check (exists (
        select 1 from public.farms f
        where f.id = camera_sources.farm_id and f.owner_id = (select auth.uid())
    ));

drop policy if exists farmer_events_select_own on public.threat_events;
create policy farmer_events_select_own
    on public.threat_events for select to authenticated
    using (farm_id is not null and exists (
        select 1 from public.farms f
        where f.id = threat_events.farm_id and f.owner_id = (select auth.uid())
    ) and (
        camera_source_id is null
        or exists (
            select 1 from public.camera_sources c
            where c.id = threat_events.camera_source_id
              and c.farm_id = threat_events.farm_id
        )
    ) and (
        zone_id is null
        or exists (
            select 1 from public.farm_zones z
            where z.id = threat_events.zone_id
              and z.farm_id = threat_events.farm_id
        )
    ));

-- Restrictive read policies AND with any pre-existing permissive policies.
-- This prevents an older broad read policy from exposing another farmer's rows.
drop policy if exists farmer_events_restrict_owner_reads on public.threat_events;
create policy farmer_events_restrict_owner_reads
    on public.threat_events as restrictive for select to public
    using (
        (select auth.uid()) is not null
        and farm_id is not null
        and exists (
            select 1 from public.farms f
            where f.id = threat_events.farm_id and f.owner_id = (select auth.uid())
        )
        and (
            camera_source_id is null
            or exists (
                select 1 from public.camera_sources c
                where c.id = threat_events.camera_source_id
                  and c.farm_id = threat_events.farm_id
            )
        )
        and (
            zone_id is null
            or exists (
                select 1 from public.farm_zones z
                where z.id = threat_events.zone_id
                  and z.farm_id = threat_events.farm_id
            )
        )
    );

-- Keep the existing anonymous detector insert workflow operational while
-- preventing it from assigning farmer, camera, or zone ownership.
drop policy if exists farmer_events_restrict_unassigned_anon_inserts on public.threat_events;
create policy farmer_events_restrict_unassigned_anon_inserts
    on public.threat_events as restrictive for insert to anon
    with check (
        farm_id is null
        and camera_source_id is null
        and zone_id is null
    );

-- Authenticated dashboard users have no event-write workflow. This also
-- prevents any older authenticated insert grant/policy from accepting events.
drop policy if exists farmer_events_restrict_no_authenticated_inserts on public.threat_events;
create policy farmer_events_restrict_no_authenticated_inserts
    on public.threat_events as restrictive for insert to authenticated
    with check (false);

drop policy if exists farmer_credentials_no_browser_access on public.camera_source_credentials;
revoke all on public.camera_source_credentials from anon, authenticated;
grant all on public.camera_source_credentials to service_role;

revoke all on public.farmer_profiles, public.farms, public.farm_zones,
    public.camera_sources, public.camera_source_credentials
    from public, anon, authenticated;
grant select on public.farmer_profiles to authenticated;
grant update (full_name) on public.farmer_profiles to authenticated;
grant select on public.farms to authenticated;
grant update (name) on public.farms to authenticated;
grant select, insert, update, delete on public.farm_zones to authenticated;
grant select, insert, update, delete on public.camera_sources to authenticated;
grant select on public.threat_events to authenticated;
revoke select on public.threat_events from public, anon;
revoke insert, update, delete on public.threat_events from authenticated;
-- Preserve the detector's insert path for anon without granting writes to PUBLIC.
revoke insert, update, delete on public.threat_events from public;
revoke update, delete on public.threat_events from anon;
grant insert on public.threat_events to anon;

-- A private bucket disables anonymous/public object reads without changing the
-- current detector's insert path. The current detector's old flat object paths
-- will not be visible to farmers; new backend uploads must use <farm-uuid>/...
update storage.buckets
set public = false
where id = 'threat_images';

drop policy if exists farmer_threat_images_select_own on storage.objects;
create policy farmer_threat_images_select_own
    on storage.objects for select to authenticated
    using (
        bucket_id = 'threat_images'
        and exists (
            select 1 from public.farms f
            where f.id::text = split_part(storage.objects.name, '/', 1)
              and f.owner_id = (select auth.uid())
        )
    );

-- As with event rows, this restrictive rule neutralizes any broad existing
-- SELECT policy for this bucket while leaving other storage buckets unchanged.
drop policy if exists farmer_threat_images_restrict_owner_reads on storage.objects;
create policy farmer_threat_images_restrict_owner_reads
    on storage.objects as restrictive for select to public
    using (
        bucket_id <> 'threat_images'
        or (
            (select auth.uid()) is not null
            and exists (
                select 1 from public.farms f
                where f.id::text = split_part(storage.objects.name, '/', 1)
                  and f.owner_id = (select auth.uid())
            )
        )
    );
