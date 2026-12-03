import { getSupabaseSetupError, supabase } from "../lib/supabase.js";

const IMAGE_BUCKET = "threat_images";

function requireSupabase() {
  if (!supabase) throw getSupabaseSetupError();
  return supabase;
}

export async function getFarmerDashboard(userId) {
  const client = requireSupabase();
  const [profileResult, farmResult, zonesResult, camerasResult, eventsResult] = await Promise.all([
    client.from("farmer_profiles").select("id, full_name, email").eq("id", userId).single(),
    client
      .from("farms")
      .select("id, name, created_at")
      .eq("owner_id", userId)
      .order("created_at", { ascending: true })
      .limit(1)
      .maybeSingle(),
    client.from("farm_zones").select("id, farm_id, name, location, status").order("name"),
    client
      .from("camera_sources")
      .select("id, farm_id, name, source_type, is_active, created_at")
      .order("created_at", { ascending: true }),
    client
      .from("threat_events")
      .select("*")
      .order("detected_at", { ascending: false })
      .limit(100),
  ]);

  const errors = [
    profileResult.error,
    farmResult.error,
    zonesResult.error,
    camerasResult.error,
    eventsResult.error,
  ].filter(Boolean);
  if (errors.length) {
    throw new Error(`Could not load farm data: ${errors.map((error) => error.message).join("; ")}`);
  }

  const farm = farmResult.data;
  const zones = (zonesResult.data ?? []).filter((zone) => zone.farm_id === farm?.id);
  const cameras = (camerasResult.data ?? []).filter((camera) => camera.farm_id === farm?.id);
  const zonesById = new Map(zones.map((zone) => [zone.id, zone]));
  const events = (eventsResult.data ?? [])
    .filter((event) => event.farm_id === farm?.id)
    .map((event) => ({
      ...event,
      zone_name: event.zone_name || event.zone || zonesById.get(event.zone_id)?.name || null,
    }));
  const eventsWithSnapshots = await Promise.all(
    events.map(async (event) => {
      const path = event.image_path;
      if (!path) return { ...event, snapshot_url: null, snapshot_unavailable: "No snapshot was saved." };
      if (!farm || !path.startsWith(`${farm.id}/`)) {
        return {
          ...event,
          snapshot_url: null,
          snapshot_unavailable: "This older snapshot has not been moved to a private farm folder.",
        };
      }

      const { data, error } = await client.storage.from(IMAGE_BUCKET).createSignedUrl(path, 300);
      if (error) throw new Error(`Could not open a threat snapshot: ${error.message}`);
      return { ...event, snapshot_url: data.signedUrl, snapshot_unavailable: null };
    }),
  );

  return {
    profile: profileResult.data,
    farm,
    zones,
    cameras,
    events: eventsWithSnapshots,
  };
}

export async function updateFarmerSettings({ userId, fullName, farmId, farmName }) {
  const client = requireSupabase();
  const [profileResult, farmResult] = await Promise.all([
    client.from("farmer_profiles").update({ full_name: fullName.trim() }).eq("id", userId),
    client.from("farms").update({ name: farmName.trim() }).eq("id", farmId),
  ]);
  if (profileResult.error || farmResult.error) {
    throw new Error(
      [profileResult.error?.message, farmResult.error?.message].filter(Boolean).join("; "),
    );
  }
}

export async function createFarmZone({ farmId, name, location }) {
  const client = requireSupabase();
  const { data, error } = await client
    .from("farm_zones")
    .insert({
      farm_id: farmId,
      name: name.trim(),
      location: location.trim() || null,
    })
    .select("id, farm_id, name, location, status")
    .single();
  if (error) throw error;
  return data;
}

function createCameraToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function hashCameraToken(token) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function provisionCameraSource({ farmId, name, cameraId = null }) {
  const client = requireSupabase();
  const token = createCameraToken();
  const credentialHash = await hashCameraToken(token);
  const { data: registeredCameraId, error } = await client.rpc("provision_camera_source", {
    p_farm_id: farmId,
    p_name: name.trim(),
    p_credential_hash: credentialHash,
    p_camera_id: cameraId,
  });
  if (error) throw error;
  if (typeof registeredCameraId !== "string") {
    throw new Error("Camera registration did not return a valid camera ID.");
  }
  return { cameraId: registeredCameraId, token };
}

export async function loadBackendStatus(accessToken) {
  const url = import.meta.env.VITE_HEALTH_API_URL?.trim();
  if (!url) return { configured: false };

  if (!accessToken) throw new Error("A signed-in Supabase session is required to check backend status.");
  const response = await fetch(url, {
    headers: {
      Accept: "application/json",
      Authorization: `Bearer ${accessToken}`,
    },
  });
  if (!response.ok) throw new Error(`Backend status request failed (${response.status}).`);
  const status = await response.json();
  if (typeof status !== "object" || status === null) {
    throw new Error("The configured status endpoint returned an invalid response.");
  }
  return { configured: true, status };
}

export async function getAuthorizedCameraStream(accessToken) {
  const url = import.meta.env.VITE_CAMERA_AUTH_URL?.trim();
  if (!url) return null;
  if (!accessToken) throw new Error("A signed-in Supabase session is required to authorize a camera stream.");

  const response = await fetch(url, {
    headers: {
      Accept: "application/json",
      Authorization: `Bearer ${accessToken}`,
    },
  });
  if (!response.ok) throw new Error(`Camera authorization failed (${response.status}).`);
  const result = await response.json();
  if (typeof result?.stream_url !== "string") {
    throw new Error("The camera authorization endpoint must return a stream_url string.");
  }
  const streamUrl = new URL(result.stream_url, url);
  const isLocalHttp = streamUrl.protocol === "http:" &&
    ["localhost", "127.0.0.1", "[::1]"].includes(streamUrl.hostname);
  if (streamUrl.protocol !== "https:" && !isLocalHttp) {
    throw new Error("The camera endpoint must return an HTTPS playback URL.");
  }
  return streamUrl.href;
}

export function getCameraApiBaseUrl() {
  const configuredUrl = import.meta.env.VITE_CAMERA_API_URL?.trim();
  if (!configuredUrl) return "";
  const url = new URL(configuredUrl);
  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    url.pathname !== "/" ||
    url.search ||
    url.hash
  ) {
    throw new Error("VITE_CAMERA_API_URL must be an HTTPS origin without credentials, paths, or query values.");
  }
  return url.href.replace(/\/+$/, "");
}

function requireCameraRequest(accessToken, cameraId) {
  if (!accessToken) throw new Error("A signed-in Supabase session is required to view the camera.");
  if (!cameraId) throw new Error("Select an active OpenCV camera source first.");
  const baseUrl = getCameraApiBaseUrl();
  if (!baseUrl) throw new Error("Configure VITE_CAMERA_API_URL to the detector laptop's camera server.");
  return baseUrl;
}

async function checkCameraResponse(response, operation) {
  if (response.ok) return;
  let message = `${operation} failed (${response.status}).`;
  if (response.status === 401) message = "Your session expired. Sign in again to view the camera.";
  if (response.status === 403) message = "This camera is inactive or is not assigned to your farm.";
  if (response.status === 503) message = "Camera authorization is unavailable. Check the detector server configuration.";
  const error = new Error(message);
  error.status = response.status;
  throw error;
}

export async function getCameraHealth(accessToken, cameraId, signal) {
  const baseUrl = requireCameraRequest(accessToken, cameraId);
  const url = new URL("/api/health", baseUrl);
  url.searchParams.set("camera_id", cameraId);
  const response = await fetch(url, {
    headers: {
      Accept: "application/json",
      Authorization: `Bearer ${accessToken}`,
    },
    signal,
  });
  await checkCameraResponse(response, "Camera health check");
  const health = await response.json();
  if (!["ready", "waiting_for_frame"].includes(health?.status)) {
    throw new Error("The camera server returned an invalid health status.");
  }
  return health;
}

export async function openCameraMjpegStream(accessToken, cameraId, signal) {
  const baseUrl = requireCameraRequest(accessToken, cameraId);
  const response = await fetch(
    new URL(`/api/cameras/${encodeURIComponent(cameraId)}/stream`, baseUrl),
    {
      headers: {
        Accept: "multipart/x-mixed-replace",
        Authorization: `Bearer ${accessToken}`,
      },
      signal,
    },
  );
  await checkCameraResponse(response, "Camera stream connection");
  if (!response.body || !response.headers.get("content-type")?.startsWith("multipart/x-mixed-replace")) {
    throw new Error("The camera server did not return an MJPEG stream.");
  }
  return response;
}

function findBytes(buffer, needle) {
  outer: for (let index = 0; index <= buffer.length - needle.length; index += 1) {
    for (let offset = 0; offset < needle.length; offset += 1) {
      if (buffer[index + offset] !== needle[offset]) continue outer;
    }
    return index;
  }
  return -1;
}

function appendBytes(left, right) {
  const result = new Uint8Array(left.length + right.length);
  result.set(left);
  result.set(right, left.length);
  return result;
}

export async function consumeMjpegStream(response, imageElement, signal, onFrame) {
  const reader = response.body.getReader();
  const headerSeparator = new Uint8Array([13, 10, 13, 10]);
  const lineBreak = new Uint8Array([13, 10]);
  let buffered = new Uint8Array(0);
  let activeObjectUrl = "";
  let framesReceived = 0;
  const decoder = new TextDecoder();

  try {
    while (!signal.aborted) {
      const { done, value } = await reader.read();
      if (done) break;
      buffered = appendBytes(buffered, value);

      while (true) {
        if (buffered.length >= 2 && buffered[0] === 13 && buffered[1] === 10) {
          buffered = buffered.slice(2);
        }
        const separatorIndex = findBytes(buffered, headerSeparator);
        if (separatorIndex < 0) break;
        const headers = decoder.decode(buffered.slice(0, separatorIndex));
        const contentLength = headers.match(/^Content-Length:\s*(\d+)\s*$/im);
        if (!contentLength) throw new Error("The camera sent an invalid MJPEG frame header.");
        const frameLength = Number(contentLength[1]);
        if (!Number.isSafeInteger(frameLength) || frameLength < 4 || frameLength > 5 * 1024 * 1024) {
          throw new Error("The camera sent a frame outside the allowed size.");
        }
        const frameStart = separatorIndex + headerSeparator.length;
        const frameEnd = frameStart + frameLength;
        if (buffered.length < frameEnd + lineBreak.length) break;

        const frame = buffered.slice(frameStart, frameEnd);
        if (
          frame[0] !== 0xff ||
          frame[1] !== 0xd8 ||
          frame[frame.length - 2] !== 0xff ||
          frame[frame.length - 1] !== 0xd9
        ) {
          throw new Error("The camera server sent an invalid JPEG frame.");
        }
        buffered = buffered.slice(frameEnd + lineBreak.length);
        const nextObjectUrl = URL.createObjectURL(new Blob([frame], { type: "image/jpeg" }));
        const previousObjectUrl = activeObjectUrl;
        activeObjectUrl = nextObjectUrl;
        imageElement.src = nextObjectUrl;
        if (previousObjectUrl) window.setTimeout(() => URL.revokeObjectURL(previousObjectUrl), 1000);
        framesReceived += 1;
        onFrame();
      }
    }
  } finally {
    reader.releaseLock();
  }

  if (!signal.aborted && framesReceived === 0) {
    throw new Error("The camera stream ended before sending a frame.");
  }
}
