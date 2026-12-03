-- Authenticated farmers may provision a camera only for a farm they own.
-- Plaintext camera tokens never enter the database.
do $$
begin
    if to_regclass('public.camera_sources') is null
       or to_regclass('public.camera_source_credentials') is null
       or to_regclass('public.farms') is null then
        raise exception 'Apply migrations 001 and 002 before camera provisioning.';
    end if;

    if not exists (
        select 1
        from pg_class index_relation
        join pg_namespace index_schema on index_schema.oid = index_relation.relnamespace
        join pg_index index_metadata on index_metadata.indexrelid = index_relation.oid
        where index_schema.nspname = 'public'
          and index_relation.relname = 'camera_source_credentials_hash_key'
          and index_metadata.indrelid = 'public.camera_source_credentials'::regclass
          and index_metadata.indisunique
          and index_metadata.indisvalid
          and index_metadata.indisready
          and index_metadata.indnkeyatts = 1
          and index_metadata.indnatts = 1
          and index_metadata.indpred is null
          and index_metadata.indexprs is null
          and pg_get_indexdef(index_relation.oid, 1, true) = 'credential_hash'
    ) then
        raise exception 'Apply migration 002 and verify its unique credential-hash index before camera provisioning.';
    end if;
end;
$$;

create or replace function public.provision_camera_source(
    p_farm_id uuid,
    p_name text,
    p_credential_hash text,
    p_camera_id uuid
)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
    farmer_id uuid := auth.uid();
    new_camera_id uuid;
    camera_name text := nullif(btrim(p_name), '');
begin
    if farmer_id is null then
        raise exception 'An authenticated farmer session is required.'
            using errcode = '42501';
    end if;

    if camera_name is null or length(camera_name) > 120 then
        raise exception 'Camera name must contain between 1 and 120 characters.'
            using errcode = '22023';
    end if;

    if p_credential_hash is null
       or p_credential_hash !~ '^[0-9a-f]{64}$' then
        raise exception 'Camera credential hash must be a SHA-256 hex digest.'
            using errcode = '22023';
    end if;

    if not exists (
        select 1
        from public.farms f
        where f.id = p_farm_id
          and f.owner_id = farmer_id
    ) then
        raise exception 'The selected farm does not belong to the authenticated farmer.'
            using errcode = '42501';
    end if;

    if p_camera_id is null then
        insert into public.camera_sources (farm_id, name, source_type)
        values (p_farm_id, camera_name, 'opencv')
        returning id into new_camera_id;
    else
        select c.id into new_camera_id
        from public.camera_sources c
        where c.id = p_camera_id
          and c.farm_id = p_farm_id
          and exists (
              select 1
              from public.farms f
              where f.id = c.farm_id
                and f.owner_id = farmer_id
          );

        if new_camera_id is null then
            raise exception 'The selected camera does not belong to the authenticated farmer.'
                using errcode = '42501';
        end if;
    end if;

    insert into public.camera_source_credentials (camera_source_id, credential_hash)
    values (new_camera_id, p_credential_hash)
    on conflict (camera_source_id)
    do update set credential_hash = excluded.credential_hash;

    return new_camera_id;
end;
$$;

revoke all on function public.provision_camera_source(uuid, text, text, uuid)
    from public, anon, authenticated;
grant execute on function public.provision_camera_source(uuid, text, text, uuid)
    to authenticated;
