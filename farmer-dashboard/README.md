# KrishiNova AI Farmer Dashboard

Responsive React + Vite dashboard with Supabase email/password authentication, authenticated routes, owner-scoped farm queries, private signed snapshots, profile/farm settings, monitoring-zone creation, and secure camera credential provisioning.

## Run locally

Prerequisites: Node.js 20.19+ (or 22.12+) and npm.

```powershell
cd "C:\Users\G Hari\OneDrive\Desktop\krishinova AI\farmer-dashboard"
npm install
Copy-Item .env.example .env.local
```

Set `VITE_SUPABASE_URL` and `VITE_SUPABASE_ANON_KEY` in `.env.local` using the project's public URL and publishable/anon key, then:

```powershell
npm run dev -- --host 0.0.0.0
```

### Live cameras over local Wi-Fi

The detector supports the laptop webcam (the default, unchanged single-camera mode) and one optional Android phone running the IP Webcam app. The phone's annotated MJPEG feed is read from the root `.env` `/video` URL, with automatic reconnect and separate detection/event tracking from the laptop. Both use the existing YOLO models and trusted Supabase detection-ingestion function. The stream and health endpoints validate the signed-in Supabase access token, then query `camera_sources` using the public key and that same user token. Existing RLS policies restrict results to cameras on the farmer's own farm. Do not configure a service-role key or shared stream password for this server.

The stream uses HTTPS because the Supabase bearer token travels over Wi-Fi. Install `mkcert` on the detector laptop and run these commands from the repository root, replacing the example address with the laptop's Wi-Fi IPv4 address:

```powershell
mkcert -install
New-Item -ItemType Directory -Force .\certs | Out-Null
mkcert -cert-file .\certs\camera.pem -key-file .\certs\camera-key.pem 192.168.1.50 localhost 127.0.0.1
mkcert -CAROOT
```

Install the generated `rootCA.pem` certificate (never the `rootCA-key.pem` private key) into the trusted root store of each viewing device using a secure method. On mobile devices, use mkcert's documented trust setup for that OS/browser. The certificate must include the laptop's Wi-Fi IP address.

Add these values to the detector's protected root `.env`, preserving any existing Supabase and trusted-ingestion settings:

```text
KRISHINOVA_CAMERA_ALLOWED_ORIGINS=http://<laptop-wifi-ip>:5173,http://localhost:5173
KRISHINOVA_CAMERA_TLS_CERTFILE=certs/camera.pem
KRISHINOVA_CAMERA_TLS_KEYFILE=certs/camera-key.pem
KRISHINOVA_CAMERA_STREAM_PORT=8765
```

Use the detector's existing `SUPABASE_URL` and public `SUPABASE_KEY` values. The latter must be the project's publishable/anon key; the server rejects recognized service-role keys. Do not put secret keys or camera tokens in the dashboard environment.

#### Add one Android IP Webcam source

1. Connect the phone and laptop to the same trusted Wi-Fi. In the IP Webcam app, start its server and note the phone's displayed address and port. Set the environment variable below in the **root** `.env`; append `/video` to that displayed server address. The IP address is not stored in code. Keep any camera authentication details out of source control and the frontend.

   ```text
   KRISHINOVA_MOBILE_CAMERA_URL=http://<phone-wifi-ip>:8080/video
   ```

2. In dashboard **Farm settings**, register exactly two camera sources, named for example `Laptop webcam` and `Android IP Webcam`. Copy each returned camera ID and token immediately. In the protected root `.env`, keep the existing laptop token in `KRISHINOVA_CAMERA_TOKEN` and add the phone's token under `KRISHINOVA_MOBILE_CAMERA_TOKEN`. Set both source IDs, plus the trusted ingestion URL:

   ```text
   KRISHINOVA_INGEST_URL=https://<project-ref>.supabase.co/functions/v1/detection-ingest
   KRISHINOVA_CAMERA_TOKEN=<laptop-camera-token>
   KRISHINOVA_LAPTOP_CAMERA_ID=<laptop-camera-uuid>
   KRISHINOVA_MOBILE_CAMERA_TOKEN=<android-camera-token>
   KRISHINOVA_MOBILE_CAMERA_ID=<android-camera-uuid>
   KRISHINOVA_MOBILE_CAMERA_URL=http://<phone-wifi-ip>:8080/video
   ```

   `KRISHINOVA_CAMERA_TOKEN` and the laptop ID identify the existing laptop source; the mobile token and ID must come from the separate Android source. Dual-camera mode requires both tokens and the trusted ingestion URL so each event is assigned through its own camera credential. Keep all six values in the ignored, protected root `.env`; never add them to `farmer-dashboard/.env.local`, any `VITE_*` setting, or source control. The detector reconnects with a bounded 1-to-30-second backoff after phone or IP Webcam server interruptions. Leave `KRISHINOVA_MOBILE_CAMERA_URL` empty or unset for the existing default laptop-only mode.

3. Start the detector and dashboard as described below. On the dashboard's Live Camera page, choose either registered source. Trust the detector laptop's HTTPS certificate on the viewing device; the phone's IP Webcam URL is used only by the detector and is never exposed to the browser.

In `farmer-dashboard/.env.local`, configure the HTTPS address:

```text
VITE_CAMERA_API_URL=https://<laptop-wifi-ip>:8765
```

Start each service in its own PowerShell window:

```powershell
# Repository root: runs detection, alert sounds, existing Supabase ingestion,
# and the authenticated HTTPS camera stream on the same webcam capture.
.\.venv\Scripts\python.exe krishinova_detection_v2.py
```

```powershell
# farmer-dashboard directory: makes Vite reachable to devices on the Wi-Fi.
npm run dev -- --host 0.0.0.0
```

Open `http://<laptop-wifi-ip>:5173`, sign in, and select an active OpenCV camera source. If Windows Firewall prompts, allow the Vite dashboard port and Python stream port only on the private network. Do not port-forward either service or expose them to the public internet. The browser reports missing configuration, inactive/unauthorized cameras, unavailable server, and missing frames in the Live Camera panel. `/api/health?camera_id=<camera-uuid>` uses the same farmer-session and RLS authorization as the stream.

The stream revalidates the farmer session every minute; signing out or losing camera access closes it. Stop the detector with `Q` in its video window or Ctrl+C. Image-review mode (`--image`) does not start the webcam server.

Apply [`supabase/migrations/001_farmer_dashboard.sql`](./supabase/migrations/001_farmer_dashboard.sql) in the Supabase SQL Editor **before** registering dashboard accounts. Then apply migrations `002_unique_camera_credentials.sql` and `003_camera_source_provisioning.sql` in that order to enable camera registration and credential rotation. In Supabase Authentication settings, configure email confirmation and allowed redirect URLs for the local Vite origin and deployed dashboard. Use only a publishable/anon key in the browser. Never use a service-role or secret key in any `VITE_*` setting.

For production, deploy the contents of this folder as its own frontend app and configure the same public environment variables in the hosting provider. The dashboard is separate from the project root; the detector's existing anonymous workflow remains its default unless its opt-in trusted-ingestion settings are configured.

## Existing event and image data: required ownership step

The repository does not include a schema dump for the live Supabase project, and this implementation has not connected to that database. The detector's current insert payload shows `threat_class`, `confidence`, `detected_at`, `created_at`, `image_path`, and `source`; it does **not** write a farmer, farm, or camera ID. Its uploaded object names use `krishinova/YYYY/MM/DD/...`, which do not identify a farm. Before applying the migration, inspect the live table and existing policies in Supabase:

```sql
select column_name, data_type, is_nullable
from information_schema.columns
where table_schema = 'public' and table_name = 'threat_events'
order by ordinal_position;

select policyname, roles, cmd, qual, with_check
from pg_policies
where schemaname in ('public', 'storage')
  and tablename in ('threat_events', 'objects')
order by schemaname, tablename, policyname;

select n.nspname, c.relname, c.relrowsecurity
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
where (n.nspname = 'storage' and c.relname = 'objects')
   or (n.nspname = 'public' and c.relname = 'threat_events');

select grantee, privilege_type
from information_schema.role_table_grants
where table_schema = 'storage' and table_name = 'objects'
  and grantee in ('anon', 'authenticated')
order by grantee, privilege_type;
```

Confirm `detected_at` exists; check whether the three nullable association columns or the composite constraint/index names already exist; and review all policies/grants before applying the migration. `storage.objects` RLS must already be enabled (the migration fails rather than enabling it globally). It does not change `storage.objects` table grants. The migration preserves all event rows and does not guess their ownership.

Migration `001` runs a read-only preflight before its schema or bucket changes. It fails unless the existing event table has compatible detector columns and a generated `id`, existing association columns are nullable UUIDs without defaults, any pre-existing dashboard tables have the expected columns, the `threat_images` bucket and Storage RLS exist, the expected schema/table/sequence privileges already support the dashboard and legacy detector, authenticated users already have Storage `SELECT`, and the legacy detector still has anonymous `INSERT` grants and permissive policies for both event rows and Storage objects. This intentionally does not create global Storage grants or replace legacy detector policies. If the preflight fails, inspect the reported prerequisite and current policy definitions; do not make a blanket grant or policy change just to get past it.

The migration intentionally requires the current anonymous detector write path to remain functional. If the inspection confirms its equivalent grants or policies are absent, apply only the missing legacy prerequisites below; do not drop or replace policies that already work:

```sql
grant insert on table public.threat_events to anon;
grant insert on table storage.objects to anon;

create policy "krishinova_events_anon_insert"
on public.threat_events
for insert
to anon
with check (
    threat_class in ('Bird', 'Cow', 'Buffalo', 'Domestic pig', 'Wild boar')
    and confidence between 0 and 1
    and image_path is not null
    and source in ('COCO', 'YOLO-World')
);

create policy "krishinova_images_anon_insert"
on storage.objects
for insert
to anon
with check (
    bucket_id = 'threat_images'
    and name like 'krishinova/%'
);
```

Only create a policy if an equivalent policy is absent and that policy name is unused. If authenticated users do not already have `SELECT` on `storage.objects`, review existing Storage policies and grant it only if private signed snapshots are required; RLS policies must continue to constrain access. Do not grant `SELECT` to `anon` or change Storage table privileges globally to bypass the migration preflight.

The registration form sends Supabase user metadata `full_name` and `farm_name`; the auth trigger reads those same keys and creates a profile and first farm. Configure Supabase email-confirmation and redirect settings separately.

After signing in, use **Farm settings** to save the farmer and farm names, add/view zones, and register/view camera sources. Zone writes use the existing authenticated owner-scoped RLS policies. Camera registration calls the `provision_camera_source` SQL function added by migration `003`; it verifies farm ownership, creates the camera, and stores only a SHA-256 token hash in `camera_source_credentials`. The browser generates a random 256-bit token and displays it once after provisioning. Copy it immediately into the detector's protected environment. **Rotate token** replaces the stored hash and immediately invalidates the previous token. The plaintext token is not persisted by the dashboard.

The overview, alerts, charts, and event stream show database events only. An empty farm shows an explicit no-camera/no-real-events setup status; registering a camera does not mean the detector is connected or that live video is available.

The migration adds nullable relationship columns and does not delete or guess ownership for existing records. After registration, an administrator must audit the old detector configuration, camera location/owner, event timestamps, and image paths, then map only verifiable rows:

```sql
-- Review unmapped records. Do not run a broad UPDATE assigning all rows to one farmer.
select id, threat_class, detected_at, image_path, source, farm_id
from public.threat_events
where farm_id is null
order by detected_at;

-- After independently verifying a specific event belongs to this farm:
update public.threat_events
set farm_id = '<verified-farm-uuid>'
where id = '<verified-event-id>'
  and farm_id is null;
```

The first query assumes the existing table has an `id` column; inspect its actual primary key and adjust that review/update query if needed. No SQL can determine the correct owner from the existing detector payload alone. Unmapped events remain preserved but are not returned to any farmer. Existing flat-path images stay private and cannot be signed by a farmer until they are verified and migrated to a farm-prefixed object path, for example `<farm-uuid>/<camera-uuid>/<event-id>.jpg`, with the corresponding `image_path` updated.

The detector's legacy anonymous insert payload omits all three association fields. The migration's restrictive insert policy therefore permits its existing anonymous event inserts only when `farm_id`, `camera_source_id`, and `zone_id` are null. Those records stay hidden from farmers. The detector also has an opt-in trusted transport; its existing legacy workflow remains the default. Composite foreign keys enforce that any associated camera and zone belong to the same event farm; invalid legacy associations are excluded from farmer reads and need review before constraint validation.

Anonymous inserts are still not a secure ingestion system. Anyone with the public Supabase key may submit events satisfying the detector's existing class/confidence/source checks, and may upload arbitrary objects under the detector's permitted `krishinova/` prefix. This allows unassigned event spam, storage abuse/cost, and poisoning of future unmapped-event review. The migration's policy prevents these anonymous events from being attributed to a farm; it does not prevent abuse or attach a real camera identity. Keep the legacy detector policy and workflow until the trusted path below is configured and tested. **Do not enable private farmer-facing event ingestion just by assigning a default farm.**

### Opt-in trusted camera ingestion

The optional Supabase Edge Function at `supabase/functions/detection-ingest` authenticates a high-entropy per-camera bearer token. It looks up only the token's SHA-256 hash, resolves camera and farm IDs on the server, validates any zone against that farm, writes a farm-prefixed image, then inserts the event with server-assigned relationships. The service-role key exists only in the Edge Function environment. The detector's current Supabase Storage/PostgREST path remains the default; set both trusted-mode variables below to select the new path. Partial or invalid configuration disables persistence rather than falling back to anonymous writes.

1. Review and apply migrations `001`, `002`, then `003` manually after the schema/policy preflight above. Check for duplicate credential hashes before applying `002`:

   ```sql
   select credential_hash, count(*)
   from public.camera_source_credentials
   group by credential_hash
   having count(*) > 1;
   ```

2. In the authenticated dashboard, open **Farm settings** and register a camera. Copy the newly issued token into the camera's protected environment. The dashboard provisions the camera/hash through the owner-checking SQL function; do not insert plaintext credentials into SQL or source control. The **Rotate token** action immediately invalidates the prior credential.

3. Deploy the function using the Supabase CLI. Supabase Edge Functions provide `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` in their server environment; confirm they are available for the project. If your deployment requires explicit configuration, set them only as backend function secrets, never as frontend `VITE_*` variables or committed files.

   ```powershell
   supabase functions deploy detection-ingest --no-verify-jwt
   ```

   `--no-verify-jwt` is required because the endpoint validates its own per-camera bearer token. Protect this endpoint with provider-level rate limits and monitor storage usage; rotate a token immediately if a camera is compromised.

4. Configure the detector's protected `.env` with:

   ```text
   KRISHINOVA_INGEST_URL=https://<project-ref>.supabase.co/functions/v1/detection-ingest
   KRISHINOVA_CAMERA_TOKEN=<per-camera-random-token>
   ```

   The camera token is sent as the `Authorization: Bearer` credential and is the detector's only trusted-ingestion credential. The detector does not need or send a Supabase API key; the service-role key remains exclusive to the Edge Function environment. The Python detector's existing anonymous mode remains unchanged when neither URL nor camera token is set. When both are set, invalid or incomplete trusted-mode configuration disables persistence rather than silently falling back to anonymous writes. Confirm successful authenticated test events and private farm-prefixed snapshots for two test accounts before switching production cameras.

5. After the new path is tested, switch all cameras, verify no legacy client depends on anonymous writes, and only then revoke the old anon insert grant/policies for `public.threat_events` and `storage.objects`. Do not remove those policies as part of this staged setup.

Migration `001` makes only `threat_images` private, adds owner-only restrictive read policies, and prevents anonymous event inserts from setting farm/camera/zone links. It intentionally retains the detector's anonymous insert workflow and does not alter global Storage grants. Existing restrictive policies are rerunnable by this migration; pre-existing policies should still be reviewed as part of backend cutover.

After confirming no existing rows have invalid associations, validate the new composite constraints in Supabase:

```sql
select e.id, e.farm_id, e.camera_source_id, e.zone_id
from public.threat_events e
left join public.camera_sources c
  on c.id = e.camera_source_id and c.farm_id = e.farm_id
left join public.farm_zones z
  on z.id = e.zone_id and z.farm_id = e.farm_id
where (e.camera_source_id is not null and c.id is null)
   or (e.zone_id is not null and z.id is null);

-- Run only when the query above returns no rows.
alter table public.threat_events
  validate constraint threat_events_camera_source_farm_id_fkey;
alter table public.threat_events
  validate constraint threat_events_zone_farm_id_fkey;
```

These are manual operator actions; no SQL was run against the live project. Never bulk-assign old `farm_id` values without independent evidence identifying the correct farm.

## Integration boundary

- **Authentication and profile/farm creation:** Supabase Auth. A database trigger creates the farmer profile and first farm from registration metadata.
- **Privacy:** `farmer_profiles`, `farms`, `farm_zones`, `camera_sources`, `threat_events`, and `storage.objects` are protected with RLS/policies. Event and image reads are owner-scoped in the database; browser filtering is only presentation.
- **Empty state:** Charts, alerts, event stream, and history use only database events. When none exist, the dashboard shows a clear no-real-events setup status instead of illustrative detections.
- **Live cameras:** The detector exposes authenticated HTTPS MJPEG streams from the laptop webcam and, when configured, the Android IP Webcam feed. Each stream has its own registered camera ID, capture state, detection tracker, and trusted ingestion credential. The dashboard lets the farmer select either source and retries an interrupted stream. Configure `VITE_CAMERA_API_URL` and trust the local TLS certificate on each viewer device.
- **System health:** The detector currently exposes no health endpoint. Implement an authenticated health endpoint returning JSON and set `VITE_HEALTH_API_URL` to its full URL; the browser sends the current Supabase bearer token. Until configured, detector/repellent health is reported as unavailable.
- **Sound deterrent:** A real, authenticated backend command is required. The dashboard control is intentionally disabled until that service exists.

## Build

```powershell
npm run build
npm run preview
```

## Two-account privacy verification

After applying the migration and confirming two test users each have a separate `farms` row:

1. Use the trusted backend or SQL editor to create one event and one private `<farm-uuid>/...` snapshot for each farm.
2. Sign in as farmer A. Confirm the dashboard returns only A's event and A can create a signed URL for A's image.
3. Sign in as farmer B. Confirm A's event is absent and B cannot create a signed URL for A's image (including with a direct PostgREST/Storage request using B's own access token).
4. Confirm unmapped legacy events and old flat-path images are not exposed to either user.

Do not treat UI-only filtering as a privacy test. Run these checks against Supabase with real authenticated tokens and review the deployed RLS and Storage policies.
