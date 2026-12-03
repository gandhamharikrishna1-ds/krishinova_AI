import threading
import unittest
from uuid import UUID

import httpx
from fastapi import HTTPException
from fastapi.testclient import TestClient

from camera_stream import (
    CameraFrameBuffer,
    SupabaseCameraAuthorizer,
    CameraStreamServer,
    create_camera_app,
)


CAMERA_ID = UUID("a18f8d7a-65c2-42f3-a645-0ce425f80caa")
PROJECT_URL = "https://project.example"
PUBLIC_KEY = "test-public-key"
ACCESS_TOKEN = "test-farmer-access-token"


class SupabaseCameraAuthorizerTests(unittest.IsolatedAsyncioTestCase):
    async def test_valid_farmer_session_uses_rls_camera_query(self):
        requests = []

        def respond(request):
            requests.append(request)
            if request.url.path == "/auth/v1/user":
                return httpx.Response(200, json={"id": "test-farmer-id"})
            return httpx.Response(
                200,
                json=[{"id": str(CAMERA_ID), "is_active": True, "source_type": "opencv"}],
            )

        authorizer = SupabaseCameraAuthorizer(
            PROJECT_URL,
            PUBLIC_KEY,
            transport=httpx.MockTransport(respond),
        )
        await authorizer.authorize(f"Bearer {ACCESS_TOKEN}", CAMERA_ID)

        self.assertEqual(len(requests), 2)
        self.assertEqual(requests[0].url.path, "/auth/v1/user")
        self.assertEqual(requests[1].url.path, "/rest/v1/camera_sources")
        self.assertEqual(requests[1].url.params.get("id"), f"eq.{CAMERA_ID}")
        self.assertEqual(
            requests[1].url.params.get("source_type"),
            "eq.opencv",
        )
        for request in requests:
            self.assertEqual(request.headers["apikey"], PUBLIC_KEY)
            self.assertEqual(request.headers["authorization"], f"Bearer {ACCESS_TOKEN}")

    async def test_invalid_token_is_rejected_before_camera_lookup(self):
        requests = []

        def respond(request):
            requests.append(request)
            return httpx.Response(401, json={"message": "invalid"})

        authorizer = SupabaseCameraAuthorizer(
            PROJECT_URL,
            PUBLIC_KEY,
            transport=httpx.MockTransport(respond),
        )
        with self.assertRaises(HTTPException) as raised:
            await authorizer.authorize(f"Bearer {ACCESS_TOKEN}", CAMERA_ID)

        self.assertEqual(raised.exception.status_code, 401)
        self.assertEqual(len(requests), 1)

    async def test_camera_not_visible_through_rls_is_rejected(self):
        def respond(request):
            if request.url.path == "/auth/v1/user":
                return httpx.Response(200, json={"id": "test-farmer-id"})
            return httpx.Response(200, json=[])

        authorizer = SupabaseCameraAuthorizer(
            PROJECT_URL,
            PUBLIC_KEY,
            transport=httpx.MockTransport(respond),
        )
        with self.assertRaises(HTTPException) as raised:
            await authorizer.authorize(f"Bearer {ACCESS_TOKEN}", CAMERA_ID)

        self.assertEqual(raised.exception.status_code, 403)


class CameraStreamEndpointTests(unittest.TestCase):
    def setUp(self):
        self.frames = CameraFrameBuffer()
        self.frames.set_capture_active(True)
        self.frames.publish_jpeg(b"\xff\xd8\xfftest\xff\xd9")
        self.authorized_ids = []

        class TestAuthorizer:
            async def authorize(inner_self, authorization, camera_id):
                if authorization != f"Bearer {ACCESS_TOKEN}":
                    raise HTTPException(status_code=401, detail="Invalid session.")
                self.authorized_ids.append(camera_id)

        app = create_camera_app(
            self.frames,
            TestAuthorizer(),
            ["http://localhost:5173"],
        )
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        self.frames.stop()

    def test_health_requires_session_and_reports_capture(self):
        path = f"/api/health?camera_id={CAMERA_ID}"
        unauthorized = self.client.get(path)
        self.assertEqual(unauthorized.status_code, 401)

        response = self.client.get(
            path,
            headers={"Authorization": f"Bearer {ACCESS_TOKEN}"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "ready")
        self.assertEqual(self.authorized_ids[-1], CAMERA_ID)

    def test_health_uses_independent_camera_frame_buffers(self):
        mobile_camera_id = UUID("b18f8d7a-65c2-42f3-a645-0ce425f80caa")
        mobile_frames = CameraFrameBuffer()
        mobile_frames.set_capture_active(False)

        class TestAuthorizer:
            async def authorize(self, _authorization, _camera_id):
                return None

        app = create_camera_app(
            {
                str(CAMERA_ID): self.frames,
                str(mobile_camera_id): mobile_frames,
            },
            TestAuthorizer(),
            ["http://localhost:5173"],
        )
        client = TestClient(app)
        try:
            laptop = client.get(
                f"/api/health?camera_id={CAMERA_ID}",
                headers={"Authorization": f"Bearer {ACCESS_TOKEN}"},
            )
            mobile = client.get(
                f"/api/health?camera_id={mobile_camera_id}",
                headers={"Authorization": f"Bearer {ACCESS_TOKEN}"},
            )
        finally:
            client.close()
            mobile_frames.stop()

        self.assertEqual(laptop.json()["status"], "ready")
        self.assertEqual(mobile.json()["status"], "waiting_for_frame")

    def test_stream_returns_mjpeg_from_shared_frame_buffer(self):
        stop_timer = threading.Timer(0.1, self.frames.stop)
        stop_timer.start()
        response = self.client.get(
            f"/api/cameras/{CAMERA_ID}/stream",
            headers={"Authorization": f"Bearer {ACCESS_TOKEN}"},
        )
        stop_timer.join()

        self.assertEqual(response.status_code, 200)
        self.assertTrue(
            response.headers["content-type"].startswith(
                "multipart/x-mixed-replace; boundary=frame"
            )
        )
        self.assertIn(b"Content-Type: image/jpeg", response.content)
        self.assertIn(b"\xff\xd8\xfftest\xff\xd9", response.content)

    def test_cors_allows_configured_origin_only(self):
        allowed = self.client.options(
            "/api/health",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "authorization",
            },
        )
        denied = self.client.options(
            "/api/health",
            headers={
                "Origin": "http://untrusted.example",
                "Access-Control-Request-Method": "GET",
                "Access-Control-Request-Headers": "authorization",
            },
        )

        self.assertEqual(allowed.status_code, 200)
        self.assertEqual(
            allowed.headers["access-control-allow-origin"],
            "http://localhost:5173",
        )
        self.assertEqual(denied.status_code, 400)
        self.assertNotIn("access-control-allow-origin", denied.headers)

    def test_server_refuses_to_start_without_tls(self):
        server = CameraStreamServer(
            self.frames,
            allowed_origins=["http://localhost:5173"],
            supabase_url=PROJECT_URL,
            supabase_key=PUBLIC_KEY,
        )
        with self.assertRaisesRegex(ValueError, "requires a trusted TLS certificate"):
            server.start()


if __name__ == "__main__":
    unittest.main()
