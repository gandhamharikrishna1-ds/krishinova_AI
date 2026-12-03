import threading
import time
import unittest

import krishinova_detection_v2 as detector


class FakeCapture:
    def __init__(self, opened=True, disconnect_event=None, frame=None):
        self.opened = opened
        self.disconnect_event = disconnect_event or threading.Event()
        self.frame = frame if frame is not None else object()
        self.frame_sent = False

    def isOpened(self):
        return self.opened

    def read(self):
        if not self.frame_sent:
            self.frame_sent = True
            return True, self.frame
        self.disconnect_event.wait()
        return False, None

    def release(self):
        self.disconnect_event.set()


def wait_until(predicate, timeout=2):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return predicate()


class MobileCameraCaptureTests(unittest.TestCase):
    def test_mobile_connects_to_ip_webcam_video_endpoint(self):
        capture = FakeCapture(frame="mobile-frame")
        requested_urls = []

        def capture_factory(url):
            requested_urls.append(url)
            return capture

        camera = detector.ReconnectingCameraCapture(
            "http://192.0.2.10:8080/video",
            capture_factory=capture_factory,
        )
        try:
            self.assertTrue(wait_until(lambda: camera.connected))
            self.assertTrue(wait_until(lambda: camera.read()[0]))
            self.assertEqual(requested_urls, ["http://192.0.2.10:8080/video"])
            self.assertTrue(camera.connected)
        finally:
            camera.stop()

    def test_mobile_reports_disconnection(self):
        disconnect = threading.Event()
        capture = FakeCapture(disconnect_event=disconnect)
        camera = detector.ReconnectingCameraCapture(
            "http://192.0.2.10:8080/video",
            capture_factory=lambda _url: capture,
            min_retry_seconds=0.5,
        )
        try:
            self.assertTrue(wait_until(lambda: camera.generation == 1))
            disconnect.set()
            self.assertTrue(wait_until(lambda: not camera.connected))
        finally:
            camera.stop()

    def test_mobile_reconnects_when_ip_webcam_returns(self):
        disconnect = threading.Event()
        captures = [
            FakeCapture(disconnect_event=disconnect, frame="before-restart"),
            FakeCapture(frame="after-restart"),
        ]
        requested_urls = []

        def capture_factory(url):
            requested_urls.append(url)
            return captures[min(len(requested_urls) - 1, 1)]

        camera = detector.ReconnectingCameraCapture(
            "http://192.0.2.10:8080/video",
            capture_factory=capture_factory,
            min_retry_seconds=0.01,
        )
        try:
            self.assertTrue(wait_until(lambda: camera.generation == 1))
            disconnect.set()
            self.assertTrue(wait_until(lambda: camera.generation == 2))
            self.assertTrue(wait_until(lambda: camera.connected))
            self.assertTrue(wait_until(lambda: camera.read()[0]))
            self.assertEqual(requested_urls, [
                "http://192.0.2.10:8080/video",
                "http://192.0.2.10:8080/video",
            ])
        finally:
            camera.stop()


class LaptopCameraCompatibilityTests(unittest.TestCase):
    def test_default_laptop_camera_index_is_passed_through_to_opencv(self):
        capture = FakeCapture()
        requested_indices = []

        def capture_factory(index):
            requested_indices.append(index)
            return capture

        opened_capture = detector.open_laptop_camera(0, capture_factory)

        self.assertIs(opened_capture, capture)
        self.assertEqual(requested_indices, [0])


if __name__ == "__main__":
    unittest.main()
