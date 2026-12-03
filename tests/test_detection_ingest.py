import contextlib
import io
import json
import secrets
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError

import krishinova_detection_v2 as detector


class EncodedImage:
    def tobytes(self):
        return b"\xff\xd8\xfftest"


class SuccessfulResponse:
    status = 201

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class TrustedIngestionTests(unittest.TestCase):
    def setUp(self):
        self.camera_token = secrets.token_urlsafe(32)
        self.detection = detector.Detection("Bird", 0.9, (0, 0, 1, 1), "COCO")
        self.logger = detector.SupabaseEventLogger(
            None,
            "https://example.supabase.co/functions/v1/detection-ingest",
            "",
            ingest_url="https://example.supabase.co/functions/v1/detection-ingest",
            camera_token=self.camera_token,
        )

    def test_trusted_configuration_needs_no_ingest_api_key(self):
        environment = {
            "KRISHINOVA_INGEST_URL": self.logger.ingest_url,
            "KRISHINOVA_CAMERA_TOKEN": self.camera_token,
        }
        output = io.StringIO()
        with (
            patch.dict("os.environ", environment, clear=True),
            patch("dotenv.load_dotenv"),
            contextlib.redirect_stdout(output),
        ):
            configured_logger = detector.SupabaseEventLogger.from_environment()

        self.assertIsNotNone(configured_logger)
        self.assertEqual(configured_logger.camera_token, self.camera_token)
        self.assertNotIn(self.camera_token, output.getvalue())

    def test_mobile_trusted_configuration_uses_its_independent_token(self):
        mobile_token = secrets.token_urlsafe(32)
        environment = {
            "KRISHINOVA_INGEST_URL": self.logger.ingest_url,
            "KRISHINOVA_MOBILE_CAMERA_TOKEN": mobile_token,
        }
        with (
            patch.dict("os.environ", environment, clear=True),
            patch("dotenv.load_dotenv"),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            mobile_logger = detector.SupabaseEventLogger.from_environment(
                "KRISHINOVA_MOBILE_CAMERA_TOKEN",
                require_trusted=True,
            )

        self.assertIsNotNone(mobile_logger)
        self.assertEqual(mobile_logger.camera_token, mobile_token)
        self.assertEqual(mobile_logger.ingest_url, self.logger.ingest_url)
        self.assertIsNone(mobile_logger.client)

    def test_malformed_camera_token_disables_trusted_configuration(self):
        environment = {
            "KRISHINOVA_INGEST_URL": self.logger.ingest_url,
            "KRISHINOVA_CAMERA_TOKEN": "invalid",
        }
        with (
            patch.dict("os.environ", environment, clear=True),
            patch("dotenv.load_dotenv"),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            configured_logger = detector.SupabaseEventLogger.from_environment()

        self.assertIsNone(configured_logger)

    def test_valid_camera_auth_uses_only_bearer_header(self):
        with (
            patch.object(detector.cv2, "imencode", return_value=(True, EncodedImage())),
            patch.object(
                detector,
                "urlopen",
                return_value=SuccessfulResponse(),
            ) as urlopen,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.logger.record(self.detection, object())

        request = urlopen.call_args.args[0]
        self.assertEqual(
            request.get_header("Authorization"),
            f"Bearer {self.camera_token}",
        )
        self.assertIsNone(request.get_header("Apikey"))
        self.assertEqual(json.loads(request.data)["threat_class"], "Bird")
        self.assertTrue(self.logger.enabled)

    def test_invalid_camera_token_response_disables_persistence(self):
        rejection = HTTPError(
            self.logger.ingest_url,
            401,
            "Unauthorized",
            hdrs=None,
            fp=None,
        )
        with (
            patch.object(detector.cv2, "imencode", return_value=(True, EncodedImage())),
            patch.object(detector, "urlopen", side_effect=rejection),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.logger.record(self.detection, object())

        self.assertFalse(self.logger.enabled)

    def test_ingestion_failure_disables_persistence(self):
        with (
            patch.object(detector.cv2, "imencode", return_value=(True, EncodedImage())),
            patch.object(
                detector,
                "urlopen",
                side_effect=URLError("connection failed"),
            ),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.logger.record(self.detection, object())

        self.assertFalse(self.logger.enabled)

    def test_legacy_configuration_still_uploads_directly(self):
        client = MagicMock()
        environment = {
            "SUPABASE_URL": "https://example.supabase.co",
            "SUPABASE_KEY": secrets.token_urlsafe(32),
            "SUPABASE_RLS_POLICIES_CONFIRMED": "true",
        }
        with (
            patch.dict("os.environ", environment, clear=True),
            patch("dotenv.load_dotenv"),
            patch("supabase.create_client", return_value=client),
            patch.object(detector.cv2, "imencode", return_value=(True, EncodedImage())),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            logger = detector.SupabaseEventLogger.from_environment()
            self.assertIsNotNone(logger)
            self.assertIsNone(logger.ingest_url)
            logger.record(self.detection, object())

        client.storage.from_.assert_called_once_with(detector.STORAGE_BUCKET)
        client.storage.from_.return_value.upload.assert_called_once()
        client.table.assert_called_once_with("threat_events")
        client.table.return_value.insert.return_value.execute.assert_called_once()


if __name__ == "__main__":
    unittest.main()
