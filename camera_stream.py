"""Authenticated MJPEG streaming for frames produced by the detector loop."""

import os
import re
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlparse
from uuid import UUID

import cv2
import httpx
import uvicorn
from fastapi import FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse


BOUNDARY = b"--frame\r\n"
MAX_JPEG_BYTES = 5 * 1024 * 1024


def is_service_role_key(key: str) -> bool:
    if key.startswith("sb_secret_"):
        return True
    parts = key.split(".")
    if len(parts) != 3:
        return False
    try:
        import base64
        import json

        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
    except (ValueError, json.JSONDecodeError):
        return False
    return isinstance(claims, dict) and claims.get("role") == "service_role"


class CameraFrameBuffer:
    def __init__(self) -> None:
        self._condition = threading.Condition()
        self._jpeg: bytes | None = None
        self._version = 0
        self._capture_active = False
        self._stopped = False

    @property
    def ready(self) -> bool:
        with self._condition:
            return self._capture_active and self._jpeg is not None

    def set_capture_active(self, active: bool) -> None:
        with self._condition:
            self._capture_active = active
            self._condition.notify_all()

    def publish_frame(self, frame) -> None:
        encoded, image_buffer = cv2.imencode(
            ".jpg", frame, [cv2.IMWRITE_JPEG_QUALITY, 82]
        )
        if not encoded:
            raise RuntimeError("OpenCV could not encode a live camera frame.")
        self.publish_jpeg(image_buffer.tobytes())

    def publish_jpeg(self, jpeg: bytes) -> None:
        if not jpeg or len(jpeg) > MAX_JPEG_BYTES:
            raise ValueError("A camera frame must be a non-empty JPEG under 5 MB.")
        with self._condition:
            if self._stopped:
                return
            self._jpeg = jpeg
            self._version += 1
            self._condition.notify_all()

    def stop(self) -> None:
        with self._condition:
            self._stopped = True
            self._capture_active = False
            self._condition.notify_all()

    def iter_mjpeg(self) -> Iterator[bytes]:
        seen_version = 0
        while True:
            with self._condition:
                self._condition.wait_for(
                    lambda: self._stopped or self._version != seen_version,
                    timeout=5,
                )
                if self._stopped:
                    return
                if self._version == seen_version:
                    continue
                jpeg = self._jpeg
                seen_version = self._version

            if jpeg is None:
                continue
            yield (
                BOUNDARY
                + b"Content-Type: image/jpeg\r\n"
                + f"Content-Length: {len(jpeg)}\r\n\r\n".encode("ascii")
                + jpeg
                + b"\r\n"
            )


class SupabaseCameraAuthorizer:
    def __init__(
        self,
        project_url: str,
        anon_key: str,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        parsed_url = urlparse(project_url)
        local_http = parsed_url.scheme == "http" and parsed_url.hostname in {
            "localhost",
            "127.0.0.1",
            "::1",
        }
        if (
            (parsed_url.scheme != "https" and not local_http)
            or not parsed_url.netloc
            or parsed_url.username
            or parsed_url.password
            or parsed_url.query
            or parsed_url.fragment
        ):
            raise ValueError("SUPABASE_URL must use HTTPS.")
        if not anon_key or is_service_role_key(anon_key):
            raise ValueError("SUPABASE_KEY must be a public anon/publishable key.")
        self.project_url = project_url.rstrip("/")
        self.anon_key = anon_key
        self.transport = transport

    async def authorize(self, authorization: str | None, camera_id: UUID) -> None:
        match = re.fullmatch(r"Bearer\s+([^\s]+)", authorization or "", re.IGNORECASE)
        if not match or len(match[1]) > 4096:
            raise HTTPException(status_code=401, detail="A valid farmer session is required.")

        headers = {
            "apikey": self.anon_key,
            "Authorization": f"Bearer {match[1]}",
            "Accept": "application/json",
        }
        try:
            async with httpx.AsyncClient(timeout=8, transport=self.transport) as client:
                user_response = await client.get(
                    f"{self.project_url}/auth/v1/user",
                    headers=headers,
                )
                if user_response.status_code in {401, 403}:
                    raise HTTPException(
                        status_code=401,
                        detail="Farmer session is invalid or expired.",
                    )
                if not user_response.is_success:
                    raise HTTPException(
                        status_code=503,
                        detail="Farmer session validation is unavailable.",
                    )
                try:
                    user = user_response.json()
                except ValueError as exc:
                    raise HTTPException(
                        status_code=503,
                        detail="Farmer session validation returned an invalid response.",
                    ) from exc
                if not isinstance(user, dict) or not isinstance(user.get("id"), str):
                    raise HTTPException(
                        status_code=401,
                        detail="Farmer session is invalid or expired.",
                    )

                camera_response = await client.get(
                    f"{self.project_url}/rest/v1/camera_sources",
                    params={
                        "select": "id,is_active,source_type",
                        "id": f"eq.{camera_id}",
                        "is_active": "eq.true",
                        "source_type": "eq.opencv",
                    },
                    headers=headers,
                )
        except httpx.RequestError as exc:
            raise HTTPException(
                status_code=503,
                detail="Camera authorization service is unavailable.",
            ) from exc

        if camera_response.status_code in {401, 403}:
            raise HTTPException(
                status_code=403,
                detail="This camera is not available to the signed-in farmer.",
            )
        if not camera_response.is_success:
            raise HTTPException(
                status_code=503,
                detail="Camera authorization service is unavailable.",
            )
        try:
            cameras = camera_response.json()
        except ValueError as exc:
            raise HTTPException(
                status_code=503,
                detail="Camera authorization returned an invalid response.",
            ) from exc
        if (
            not isinstance(cameras, list)
            or len(cameras) != 1
            or not isinstance(cameras[0], dict)
            or cameras[0].get("is_active") is not True
            or cameras[0].get("source_type") != "opencv"
        ):
            raise HTTPException(
                status_code=403,
                detail="This camera is not available to the signed-in farmer.",
            )


def create_camera_app(
    frames: CameraFrameBuffer | dict[str, CameraFrameBuffer],
    authorizer: SupabaseCameraAuthorizer,
    allowed_origins: list[str],
) -> FastAPI:
    if not allowed_origins or "*" in allowed_origins:
        raise ValueError("Set explicit KRISHINOVA_CAMERA_ALLOWED_ORIGINS values.")

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=False,
        allow_methods=["GET"],
        allow_headers=["Authorization", "Accept"],
    )

    def frames_for_camera(camera_id: UUID) -> CameraFrameBuffer:
        if isinstance(frames, dict):
            camera_frames = frames.get(str(camera_id))
            if camera_frames is None:
                raise HTTPException(status_code=404, detail="Camera stream is not configured.")
            return camera_frames
        return frames

    @app.get("/api/health")
    async def health(
        camera_id: UUID,
        authorization: str | None = Header(default=None),
    ):
        await authorizer.authorize(authorization, camera_id)
        camera_frames = frames_for_camera(camera_id)
        return {
            "status": "ready" if camera_frames.ready else "waiting_for_frame",
            "camera_id": str(camera_id),
        }

    @app.get("/api/cameras/{camera_id}/stream")
    async def stream(
        camera_id: UUID,
        authorization: str | None = Header(default=None),
    ):
        await authorizer.authorize(authorization, camera_id)
        camera_frames = frames_for_camera(camera_id)
        return StreamingResponse(
            camera_frames.iter_mjpeg(),
            media_type="multipart/x-mixed-replace; boundary=frame",
            headers={
                "Cache-Control": "no-store, no-cache, must-revalidate",
                "Pragma": "no-cache",
                "X-Content-Type-Options": "nosniff",
                "X-Accel-Buffering": "no",
            },
        )

    return app


class CameraStreamServer:
    def __init__(
        self,
        frames: CameraFrameBuffer | dict[str, CameraFrameBuffer],
        host: str = "0.0.0.0",
        port: int = 8765,
        allowed_origins: list[str] | None = None,
        supabase_url: str | None = None,
        supabase_key: str | None = None,
        ssl_certfile: str | None = None,
        ssl_keyfile: str | None = None,
    ) -> None:
        self.frames = frames
        self.host = host
        self.port = port
        self.allowed_origins = allowed_origins or []
        self.supabase_url = supabase_url
        self.supabase_key = supabase_key
        self.ssl_certfile = ssl_certfile
        self.ssl_keyfile = ssl_keyfile
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None

    @classmethod
    def from_environment(cls, frames: CameraFrameBuffer):
        port_value = os.environ.get("KRISHINOVA_CAMERA_STREAM_PORT", "8765").strip()
        try:
            port = int(port_value)
        except ValueError as exc:
            raise ValueError("KRISHINOVA_CAMERA_STREAM_PORT must be a valid port.") from exc
        if not 1 <= port <= 65535:
            raise ValueError("KRISHINOVA_CAMERA_STREAM_PORT must be between 1 and 65535.")

        origins = [
            origin.strip().rstrip("/")
            for origin in os.environ.get(
                "KRISHINOVA_CAMERA_ALLOWED_ORIGINS", ""
            ).split(",")
            if origin.strip()
        ]
        if any(origin == "*" for origin in origins):
            raise ValueError("Wildcard camera CORS origins are not allowed.")
        for origin in origins:
            parsed_origin = urlparse(origin)
            if (
                parsed_origin.scheme not in {"http", "https"}
                or not parsed_origin.netloc
                or parsed_origin.username
                or parsed_origin.password
                or parsed_origin.path
                or parsed_origin.query
                or parsed_origin.fragment
            ):
                raise ValueError(
                    "Camera CORS values must be exact dashboard origins, without paths."
                )

        certfile = os.environ.get("KRISHINOVA_CAMERA_TLS_CERTFILE", "").strip() or None
        keyfile = os.environ.get("KRISHINOVA_CAMERA_TLS_KEYFILE", "").strip() or None
        if bool(certfile) != bool(keyfile):
            raise ValueError("Configure both camera TLS certificate and key files.")
        for path in (certfile, keyfile):
            if path and not Path(path).is_file():
                raise ValueError(f"Camera TLS file does not exist: {path}")

        return cls(
            frames=frames,
            port=port,
            allowed_origins=origins,
            supabase_url=os.environ.get("SUPABASE_URL", "").strip(),
            supabase_key=os.environ.get("SUPABASE_KEY", "").strip(),
            ssl_certfile=certfile,
            ssl_keyfile=keyfile,
        )

    def start(self) -> None:
        if not self.supabase_url or not self.supabase_key:
            raise ValueError(
                "Set SUPABASE_URL and the public SUPABASE_KEY to enable camera streaming."
            )
        if not self.allowed_origins:
            raise ValueError(
                "Set KRISHINOVA_CAMERA_ALLOWED_ORIGINS to explicit dashboard origins."
            )
        if not self.ssl_certfile or not self.ssl_keyfile:
            raise ValueError(
                "Camera streaming requires a trusted TLS certificate and private key "
                "to protect farmer bearer sessions over Wi-Fi."
            )
        authorizer = SupabaseCameraAuthorizer(
            self.supabase_url,
            self.supabase_key,
        )
        app = create_camera_app(self.frames, authorizer, self.allowed_origins)
        config = uvicorn.Config(
            app,
            host=self.host,
            port=self.port,
            log_level="warning",
            access_log=False,
            ssl_certfile=self.ssl_certfile,
            ssl_keyfile=self.ssl_keyfile,
        )
        self._server = uvicorn.Server(config)
        self._thread = threading.Thread(
            target=self._server.run,
            name="krishinova-camera-api",
            daemon=True,
        )
        self._thread.start()

        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self._server.started:
                return
            if not self._thread.is_alive():
                raise RuntimeError("Camera streaming server failed to start.")
            time.sleep(0.05)
        self.stop()
        raise RuntimeError("Camera streaming server did not become ready in time.")

    def stop(self) -> None:
        frame_buffers = (
            self.frames.values()
            if isinstance(self.frames, dict)
            else (self.frames,)
        )
        for frames in frame_buffers:
            frames.stop()
        if self._server is None or self._thread is None:
            return
        self._server.should_exit = True
        self._thread.join(timeout=10)
        if self._thread.is_alive():
            raise RuntimeError("Camera streaming server did not shut down cleanly.")
