const ALLOWED_CLASSES = new Set([
  "Bird",
  "Cow",
  "Buffalo",
  "Domestic pig",
  "Wild boar",
]);
const ALLOWED_SOURCES = new Set(["COCO", "YOLO-World"]);
const MAX_IMAGE_BYTES = 5 * 1024 * 1024;
const MAX_REQUEST_BYTES = 7 * 1024 * 1024;

class HttpError extends Error {
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }

  status: number;
}

function jsonResponse(status: number, body: Record<string, string>) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

async function readBoundedBody(request: Request) {
  if (!request.body) throw new HttpError(400, "A JSON request body is required.");
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_REQUEST_BYTES) {
      await reader.cancel();
      throw new HttpError(413, "Request body exceeds the allowed size.");
    }
    chunks.push(value);
  }

  const body = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(body);
}

function requiredEnvironment(name: string) {
  const value = Deno.env.get(name);
  if (!value) throw new HttpError(503, "Trusted ingestion is not configured.");
  return value;
}

function serviceHeaders(serviceKey: string) {
  return {
    apikey: serviceKey,
    authorization: `Bearer ${serviceKey}`,
  };
}

function toImageBytes(value: unknown) {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > Math.ceil((MAX_IMAGE_BYTES * 4) / 3) + 4 ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)
  ) {
    throw new HttpError(400, "A valid base64 JPEG image is required.");
  }

  let binary: string;
  try {
    binary = atob(value);
  } catch {
    throw new HttpError(400, "A valid base64 JPEG image is required.");
  }
  if (binary.length > MAX_IMAGE_BYTES) {
    throw new HttpError(413, "Image exceeds the allowed size.");
  }

  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  if (bytes.length < 3 || bytes[0] !== 0xff || bytes[1] !== 0xd8 || bytes[2] !== 0xff) {
    throw new HttpError(400, "Image content must be a JPEG.");
  }
  return bytes;
}

function safeObjectPathPart(path: string) {
  return path.split("/").map(encodeURIComponent).join("/");
}

Deno.serve(async (request: Request) => {
  if (request.method !== "POST") {
    return jsonResponse(405, { error: "Only POST is supported." });
  }

  try {
    if (!request.headers.get("content-type")?.toLowerCase().startsWith("application/json")) {
      throw new HttpError(415, "Content-Type must be application/json.");
    }

    const projectUrl = requiredEnvironment("SUPABASE_URL").replace(/\/+$/, "");
    const serviceKey = requiredEnvironment("SUPABASE_SERVICE_ROLE_KEY");
    const authorization = request.headers.get("authorization") ?? "";
    const tokenMatch = authorization.match(/^Bearer ([A-Za-z0-9_-]{32,128})$/);
    if (!tokenMatch) throw new HttpError(401, "A valid camera credential is required.");

    const bodyText = await readBoundedBody(request);
    let parsedPayload: unknown;
    try {
      parsedPayload = JSON.parse(bodyText);
    } catch {
      throw new HttpError(400, "Request body must be valid JSON.");
    }
    if (
      typeof parsedPayload !== "object" ||
      parsedPayload === null ||
      Array.isArray(parsedPayload)
    ) {
      throw new HttpError(400, "Request body must be a JSON object.");
    }
    const payload = parsedPayload as Record<string, unknown>;

    const threatClass = payload.threat_class;
    const source = payload.source;
    const confidence = payload.confidence;
    const detectedAt = payload.detected_at;
    if (typeof threatClass !== "string" || !ALLOWED_CLASSES.has(threatClass)) {
      throw new HttpError(400, "Threat class is not supported.");
    }
    if (typeof source !== "string" || !ALLOWED_SOURCES.has(source)) {
      throw new HttpError(400, "Detection source is not supported.");
    }
    if (
      typeof confidence !== "number" ||
      !Number.isFinite(confidence) ||
      confidence < 0 ||
      confidence > 1
    ) {
      throw new HttpError(400, "Confidence must be a number from 0 to 1.");
    }
    if (
      typeof detectedAt !== "string" ||
      !Number.isFinite(Date.parse(detectedAt))
    ) {
      throw new HttpError(400, "A valid detection timestamp is required.");
    }
    const imageBytes = toImageBytes(payload.image_base64);

    const digest = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(tokenMatch[1]),
    );
    const credentialHash = Array.from(new Uint8Array(digest))
      .map((byte) => byte.toString(16).padStart(2, "0"))
      .join("");

    const credentialUrl = new URL("/rest/v1/camera_source_credentials", projectUrl);
    credentialUrl.searchParams.set("credential_hash", `eq.${credentialHash}`);
    credentialUrl.searchParams.set("select", "camera_source_id");
    const headers = serviceHeaders(serviceKey);
    const credentialResponse = await fetch(credentialUrl, { headers });
    if (!credentialResponse.ok) throw new HttpError(502, "Camera authorization lookup failed.");
    const credentials = await credentialResponse.json();
    if (!Array.isArray(credentials) || credentials.length !== 1) {
      throw new HttpError(401, "Camera credential is not authorized.");
    }

    const cameraId = credentials[0]?.camera_source_id;
    if (typeof cameraId !== "string") {
      throw new HttpError(502, "Camera authorization record is invalid.");
    }
    const cameraUrl = new URL("/rest/v1/camera_sources", projectUrl);
    cameraUrl.searchParams.set("id", `eq.${cameraId}`);
    cameraUrl.searchParams.set("select", "id,farm_id,is_active");
    const cameraResponse = await fetch(cameraUrl, { headers });
    if (!cameraResponse.ok) throw new HttpError(502, "Camera lookup failed.");
    const cameras = await cameraResponse.json();
    const camera = Array.isArray(cameras) && cameras.length === 1 ? cameras[0] : null;
    if (!camera || camera.is_active !== true) {
      throw new HttpError(401, "Camera source is inactive or unavailable.");
    }
    if (typeof camera.farm_id !== "string") {
      throw new HttpError(502, "Camera source has no assigned farm.");
    }

    let zoneId: string | null = null;
    if (payload.zone_id !== undefined && payload.zone_id !== null) {
      if (typeof payload.zone_id !== "string") {
        throw new HttpError(400, "Zone ID must be a UUID string.");
      }
      const zoneUrl = new URL("/rest/v1/farm_zones", projectUrl);
      zoneUrl.searchParams.set("id", `eq.${payload.zone_id}`);
      zoneUrl.searchParams.set("farm_id", `eq.${camera.farm_id}`);
      zoneUrl.searchParams.set("select", "id");
      const zoneResponse = await fetch(zoneUrl, { headers });
      if (!zoneResponse.ok) throw new HttpError(502, "Farm zone lookup failed.");
      const zones = await zoneResponse.json();
      if (!Array.isArray(zones) || zones.length !== 1) {
        throw new HttpError(400, "Zone does not belong to this camera's farm.");
      }
      zoneId = zones[0].id;
    }

    const eventId = crypto.randomUUID();
    const detectedDate = new Date(detectedAt);
    const datePath = detectedDate.toISOString().slice(0, 10).replaceAll("-", "/");
    const imagePath = `${camera.farm_id}/${camera.id}/${datePath}/${eventId}.jpg`;
    const encodedPath = safeObjectPathPart(imagePath);
    const storageBucketUrl = `${projectUrl}/storage/v1/object/threat_images`;
    const storageUrl = `${projectUrl}/storage/v1/object/threat_images/${encodedPath}`;
    const uploadResponse = await fetch(storageUrl, {
      method: "POST",
      headers: {
        ...headers,
        "content-type": "image/jpeg",
        "x-upsert": "false",
      },
      body: imageBytes,
    });
    if (!uploadResponse.ok) {
      throw new HttpError(502, "Threat image upload failed.");
    }

    const eventResponse = await fetch(`${projectUrl}/rest/v1/threat_events`, {
      method: "POST",
      headers: {
        ...headers,
        "content-type": "application/json",
        prefer: "return=minimal",
      },
      body: JSON.stringify({
        farm_id: camera.farm_id,
        camera_source_id: camera.id,
        zone_id: zoneId,
        threat_class: threatClass,
        confidence,
        detected_at: detectedDate.toISOString(),
        created_at: new Date().toISOString(),
        image_path: imagePath,
        source,
      }),
    });

    if (!eventResponse.ok) {
      const cleanupResponse = await fetch(storageBucketUrl, {
        method: "DELETE",
        headers: {
          ...headers,
          "content-type": "application/json",
        },
        body: JSON.stringify({ prefixes: [imagePath] }),
      });
      if (!cleanupResponse.ok) {
        console.error("[detection-ingest] failed to clean up an orphaned image.");
      }
      throw new HttpError(502, "Threat event could not be saved.");
    }

    return jsonResponse(201, { status: "recorded" });
  } catch (error) {
    if (error instanceof HttpError) {
      if (error.status >= 500) console.error("[detection-ingest] request failed.");
      return jsonResponse(error.status, { error: error.message });
    }
    console.error("[detection-ingest] unexpected request failure.");
    return jsonResponse(500, { error: "Trusted ingestion failed." });
  }
});
