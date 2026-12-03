-- Camera ingestion credentials must resolve to exactly one registered source.
-- This does not change or remove the detector's existing anonymous policies.
do $$
begin
    if to_regclass('public.camera_source_credentials') is null then
        raise exception 'Apply 001_farmer_dashboard.sql before creating the camera credential index.';
    end if;

    if exists (
        select 1
        from public.camera_source_credentials
        group by credential_hash
        having count(*) > 1
    ) then
        raise exception 'Duplicate camera credential hashes exist; resolve them before applying migration 002.';
    end if;

    if exists (
        select 1
        from pg_class index_relation
        join pg_namespace index_schema on index_schema.oid = index_relation.relnamespace
        join pg_index index_metadata on index_metadata.indexrelid = index_relation.oid
        where index_schema.nspname = 'public'
          and index_relation.relname = 'camera_source_credentials_hash_key'
          and (
              index_metadata.indrelid <> 'public.camera_source_credentials'::regclass
              or not index_metadata.indisunique
              or not index_metadata.indisvalid
              or not index_metadata.indisready
              or index_metadata.indnkeyatts <> 1
              or index_metadata.indnatts <> 1
              or index_metadata.indpred is not null
              or index_metadata.indexprs is not null
              or pg_get_indexdef(index_relation.oid, 1, true) <> 'credential_hash'
          )
    ) then
        raise exception 'The camera_source_credentials_hash_key name is already used by an incompatible index.';
    end if;
end;
$$;

create unique index if not exists camera_source_credentials_hash_key
    on public.camera_source_credentials (credential_hash);
