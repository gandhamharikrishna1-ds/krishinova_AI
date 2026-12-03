"""Standalone webcam and image detector for KrishiNova AI.

The COCO model handles Bird, Cow, and Person. YOLO-World supplies text-prompt
detections for Buffalo, Domestic pig, and Wild boar. This script never loads
the project's custom best.pt model.
"""

import argparse
import base64
import json
import math
import os
import re
import sys
import threading
import time
import uuid
import wave
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import Request, urlopen

try:
    import cv2
except ImportError as exc:
    print(f"ERROR: OpenCV is required. Install project requirements: {exc}")
    raise SystemExit(2) from exc

try:
    from ultralytics import YOLO
except ImportError as exc:
    print(f"ERROR: Ultralytics is required. Install project requirements: {exc}")
    raise SystemExit(2) from exc


SCRIPT_DIR = Path(__file__).resolve().parent
COCO_WEIGHTS = "yolov8n.pt"
WORLD_WEIGHTS = "yolov8s-worldv2.pt"
WORLD_PROMPTS = ("water buffalo", "domestic pig", "wild boar")

COCO_CLASSES = {
    "bird": "Bird",
    "cow": "Cow",
    "person": "Person",
}
WORLD_CLASSES = {
    "water buffalo": "Buffalo",
    "domestic pig": "Domestic pig",
    "wild boar": "Wild boar",
}
THREAT_CLASSES = {"Bird", "Cow", "Buffalo", "Domestic pig", "Wild boar"}
STORAGE_BUCKET = "threat_images"
SUPABASE_POLICY_SETUP_SQL = """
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
""".strip()

# Reuse only audio files that exist in the project's sounds folder.
THREAT_SOUNDS = {
    "Bird": "bird_alert.wav",
    "Cow": "cow_alert.wav",
    "Buffalo": "cow_alert.wav",
    "Domestic pig": None,
    "Wild boar": "wildboar_alert.wav",
}
THREAT_COOLDOWN_OPTIONS = {
    "Bird": "bird_cooldown",
    "Cow": "cow_cooldown",
    "Buffalo": "buffalo_cooldown",
    "Domestic pig": "domestic_pig_cooldown",
    "Wild boar": "wild_boar_cooldown",
}

COLORS = {
    "Bird": (40, 210, 40),
    "Cow": (40, 210, 40),
    "Buffalo": (40, 210, 40),
    "Domestic pig": (40, 210, 40),
    "Wild boar": (40, 210, 40),
    "Person": (0, 170, 255),
}
PENDING_COLOR = (0, 190, 255)
TEXT_COLOR = (255, 255, 255)


@dataclass(frozen=True)
class Detection:
    name: str
    confidence: float
    box: tuple[float, float, float, float]
    source: str


def parse_args():
    parser = argparse.ArgumentParser(
        description="Detect supported crop threats from a webcam or one image."
    )
    parser.add_argument(
        "--image",
        type=Path,
        help="Inspect one image instead of opening the webcam; sounds are disabled.",
    )
    parser.add_argument("--camera", type=int, default=0, help="Webcam device index.")
    parser.add_argument(
        "--coco-conf",
        type=float,
        default=0.35,
        help="Minimum confidence for COCO Bird/Cow/Person detections (0-1).",
    )
    parser.add_argument(
        "--world-conf",
        type=float,
        default=0.20,
        help="Minimum confidence for YOLO-World animal detections (0-1).",
    )
    parser.add_argument(
        "--stable-hits",
        type=int,
        default=2,
        help="Overlapping observations required before webcam detections are confirmed.",
    )
    parser.add_argument(
        "--history",
        type=int,
        default=3,
        help="Number of recent webcam frames in which stable hits may occur.",
    )
    parser.add_argument(
        "--match-iou",
        type=float,
        default=0.30,
        help="Minimum box IoU to treat detections in consecutive frames as the same object.",
    )
    parser.add_argument(
        "--dedupe-iou",
        type=float,
        default=0.55,
        help="Minimum box IoU for suppressing duplicate overlapping model detections.",
    )
    for threat, option_name in THREAT_COOLDOWN_OPTIONS.items():
        parser.add_argument(
            f"--{option_name.replace('_', '-')}",
            type=float,
            default=15.0,
            help=f"Minimum seconds between {threat} sound attempts.",
        )
    return parser.parse_args()


def validate_args(args):
    for option_name in ("coco_conf", "world_conf", "match_iou", "dedupe_iou"):
        value = getattr(args, option_name)
        if not math.isfinite(value) or not 0.0 <= value <= 1.0:
            raise ValueError(f"--{option_name.replace('_', '-')} must be between 0 and 1.")
    if args.stable_hits < 1:
        raise ValueError("--stable-hits must be at least 1.")
    if args.history < args.stable_hits:
        raise ValueError("--history must be greater than or equal to --stable-hits.")
    for option_name in THREAT_COOLDOWN_OPTIONS.values():
        value = getattr(args, option_name)
        if value < 0 or not math.isfinite(value):
            raise ValueError(
                f"--{option_name.replace('_', '-')} must be a finite, "
                "non-negative number."
            )


def validate_mobile_camera_url(url):
    parsed_url = urlparse(url)
    if (
        parsed_url.scheme not in {"http", "https"}
        or not parsed_url.netloc
        or parsed_url.username
        or parsed_url.password
        or parsed_url.path != "/video"
        or parsed_url.query
        or parsed_url.fragment
    ):
        raise ValueError(
            "KRISHINOVA_MOBILE_CAMERA_URL must be an HTTP(S) IP Webcam URL "
            "ending in /video, without embedded credentials or query values."
        )
    return url


def open_ip_webcam_capture(url):
    return cv2.VideoCapture(
        url,
        cv2.CAP_FFMPEG,
        [
            cv2.CAP_PROP_OPEN_TIMEOUT_MSEC,
            5000,
            cv2.CAP_PROP_READ_TIMEOUT_MSEC,
            5000,
        ],
    )


class ReconnectingCameraCapture:
    def __init__(
        self,
        url,
        capture_factory=open_ip_webcam_capture,
        min_retry_seconds=1.0,
        max_retry_seconds=30.0,
    ):
        self.url = validate_mobile_camera_url(url)
        self.capture_factory = capture_factory
        self.min_retry_seconds = min_retry_seconds
        self.max_retry_seconds = max_retry_seconds
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._capture = None
        self._frame = None
        self._frame_sequence = 0
        self._read_sequence = 0
        self._connected = False
        self._generation = 0
        self._thread = threading.Thread(
            target=self._capture_frames,
            name="krishinova-mobile-camera",
            daemon=True,
        )
        self._thread.start()

    @property
    def connected(self):
        with self._lock:
            return self._connected

    @property
    def generation(self):
        with self._lock:
            return self._generation

    def read(self):
        with self._lock:
            if self._frame_sequence == self._read_sequence:
                return False, None
            self._read_sequence = self._frame_sequence
            return True, self._frame

    def _capture_frames(self):
        retry_seconds = self.min_retry_seconds
        while not self._stop_event.is_set():
            try:
                capture = self.capture_factory(self.url)
                if not capture.isOpened():
                    capture.release()
                    capture = None
                    raise RuntimeError("IP Webcam server is unavailable.")
                if self._stop_event.is_set():
                    capture.release()
                    return
                with self._lock:
                    self._capture = capture
                    self._connected = True
                    self._generation += 1
                retry_seconds = self.min_retry_seconds
                print("[MOBILE CAMERA] status=CONNECTED")

                while not self._stop_event.is_set():
                    ok, frame = capture.read()
                    if not ok or frame is None:
                        break
                    with self._lock:
                        self._frame = frame
                        self._frame_sequence += 1

                if self._stop_event.is_set():
                    capture.release()
                    return
                raise RuntimeError("IP Webcam stream stopped providing frames.")
            except Exception as exc:
                with self._lock:
                    capture = self._capture
                    self._capture = None
                    was_connected = self._connected
                    self._connected = False
                    self._frame = None
                    self._frame_sequence = self._read_sequence
                if capture is not None:
                    capture.release()
                if was_connected:
                    print("[MOBILE CAMERA] status=DISCONNECTED; reconnecting")
                elif not self._stop_event.is_set():
                    print(
                        "[MOBILE CAMERA] status=WAITING "
                        f"reason={type(exc).__name__}"
                    )
                if self._stop_event.wait(retry_seconds):
                    return
                retry_seconds = min(retry_seconds * 2, self.max_retry_seconds)

    def stop(self):
        self._stop_event.set()
        with self._lock:
            capture = self._capture
            self._capture = None
            self._connected = False
        if capture is not None:
            capture.release()
        self._thread.join(timeout=5)
        if self._thread.is_alive():
            raise RuntimeError("Mobile camera capture did not stop cleanly.")


def names_as_values(names):
    if isinstance(names, dict):
        return {str(value).strip().casefold() for value in names.values()}
    return {str(value).strip().casefold() for value in names}


def load_models():
    try:
        coco_model = YOLO(COCO_WEIGHTS)
        coco_names = names_as_values(coco_model.names)
        missing_coco = set(COCO_CLASSES) - coco_names
        if missing_coco:
            raise RuntimeError(
                f"{COCO_WEIGHTS} is missing expected COCO classes: "
                f"{', '.join(sorted(missing_coco))}"
            )

        world_model = YOLO(WORLD_WEIGHTS)
        set_classes = getattr(world_model, "set_classes", None)
        if not callable(set_classes):
            raise RuntimeError(
                f"{WORLD_WEIGHTS} does not expose Ultralytics' set_classes text-prompt API."
            )
        set_classes(list(WORLD_PROMPTS))
        world_names = names_as_values(world_model.names)
        missing_prompts = set(WORLD_CLASSES) - world_names
        if missing_prompts:
            raise RuntimeError(
                f"{WORLD_WEIGHTS} did not register the requested prompts: "
                f"{', '.join(sorted(missing_prompts))}"
            )
    except Exception as exc:
        raise RuntimeError(
            "Could not load or configure the pretrained detection models. "
            f"Check the internet connection for first-run weight downloads and "
            f"verify the installed Ultralytics/PyTorch dependencies. Details: {exc}"
        ) from exc

    print(f"[MODEL] source=COCO weights={COCO_WEIGHTS} classes=Bird,Cow,Person")
    print(
        f"[MODEL] source=YOLO-World weights={WORLD_WEIGHTS} "
        f"prompts={', '.join(WORLD_PROMPTS)}"
    )
    return coco_model, world_model


def box_iou(box_a, box_b):
    left = max(box_a[0], box_b[0])
    top = max(box_a[1], box_b[1])
    right = min(box_a[2], box_b[2])
    bottom = min(box_a[3], box_b[3])
    intersection = max(0.0, right - left) * max(0.0, bottom - top)
    area_a = max(0.0, box_a[2] - box_a[0]) * max(0.0, box_a[3] - box_a[1])
    area_b = max(0.0, box_b[2] - box_b[0]) * max(0.0, box_b[3] - box_b[1])
    union = area_a + area_b - intersection
    return intersection / union if union > 0 else 0.0


def detection_group(name):
    if name in {"Cow", "Buffalo"}:
        return "bovine"
    if name in {"Domestic pig", "Wild boar"}:
        return "porcine"
    return name


def detection_priority(detection):
    # Prefer the more specific open-vocabulary label if two models overlap on
    # the same livestock animal; otherwise prefer COCO for its COCO classes.
    if detection.name in {"Buffalo", "Wild boar", "Domestic pig"}:
        return 2
    if detection.source == "COCO":
        return 1
    return 0


def deduplicate_detections(detections, overlap_threshold):
    ordered = sorted(
        detections,
        key=lambda item: (detection_priority(item), item.confidence),
        reverse=True,
    )
    kept = []
    for detection in ordered:
        duplicate = next(
            (
                previous
                for previous in kept
                if detection_group(previous.name) == detection_group(detection.name)
                and box_iou(previous.box, detection.box) >= overlap_threshold
            ),
            None,
        )
        if duplicate is not None:
            print(
                f"[DETECTION] source={detection.source} class={detection.name} "
                f"confidence={detection.confidence:.3f} status=DUPLICATE_SUPPRESSED "
                f"box={tuple(round(value, 1) for value in detection.box)}"
            )
            continue
        kept.append(detection)
    return kept


def safe_error_message(error, secrets):
    message = str(error)
    for secret in secrets:
        if secret:
            message = message.replace(secret, "[redacted]")
    return message


def is_service_role_key(key):
    if key.startswith("sb_secret_"):
        return True
    parts = key.split(".")
    if len(parts) != 3:
        return False
    try:
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
    except (ValueError, json.JSONDecodeError):
        return False
    return isinstance(claims, dict) and claims.get("role") == "service_role"


class SupabaseEventLogger:
    def __init__(
        self,
        client,
        url,
        key,
        ingest_url=None,
        camera_token=None,
    ):
        self.client = client
        self.url = url
        self.key = key
        self.ingest_url = ingest_url
        self.camera_token = camera_token
        self.enabled = True

    @classmethod
    def from_environment(
        cls,
        camera_token_variable="KRISHINOVA_CAMERA_TOKEN",
        require_trusted=False,
    ):
        try:
            from dotenv import load_dotenv

            load_dotenv(SCRIPT_DIR / ".env")
        except ImportError as exc:
            print(
                f"[SUPABASE] status=DISABLED reason=python-dotenv_missing "
                f"error={type(exc).__name__}"
            )
            return None

        ingest_url = os.environ.get("KRISHINOVA_INGEST_URL", "").strip()
        camera_token = os.environ.get(camera_token_variable, "").strip()
        if require_trusted and (not ingest_url or not camera_token):
            raise ValueError(
                f"Set KRISHINOVA_INGEST_URL and {camera_token_variable} "
                "to enable independent camera event ingestion."
            )
        if bool(ingest_url) != bool(camera_token):
            print(
                "[SUPABASE] status=DISABLED "
                "reason=KRISHINOVA_INGEST_URL_and_camera_token_must_be_set_together"
            )
            return None

        if ingest_url:
            parsed_url = urlparse(ingest_url)
            is_local_http = parsed_url.scheme == "http" and parsed_url.hostname in {
                "localhost",
                "127.0.0.1",
                "::1",
            }
            if (
                parsed_url.scheme != "https" and not is_local_http
            ) or (
                not parsed_url.netloc
                or parsed_url.username
                or parsed_url.password
                or parsed_url.query
                or parsed_url.fragment
            ):
                print(
                    "[SUPABASE] status=DISABLED "
                    "reason=KRISHINOVA_INGEST_URL_must_use_HTTPS"
                )
                return None
            if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", camera_token):
                print(
                    "[SUPABASE] status=DISABLED "
                    "reason=KRISHINOVA_CAMERA_TOKEN_must_be_a_high_entropy_base64url_token"
                )
                return None

            print("[SUPABASE] status=READY transport=trusted_camera_ingestion")
            return cls(
                None,
                ingest_url,
                "",
                ingest_url=ingest_url,
                camera_token=camera_token,
            )

        url = os.environ.get("SUPABASE_URL", "").strip()
        key = os.environ.get("SUPABASE_KEY", "").strip()
        if not url or not key:
            print(
                "[SUPABASE] status=DISABLED "
                "reason=SUPABASE_URL_or_SUPABASE_KEY_missing"
            )
            return None

        if is_service_role_key(key):
            print(
                "[SUPABASE] status=DISABLED "
                "reason=service_role_keys_are_not_allowed"
            )
            return None

        if (
            os.environ.get("SUPABASE_RLS_POLICIES_CONFIRMED", "")
            .strip()
            .casefold()
            != "true"
        ):
            print(
                "[SUPABASE] status=DISABLED "
                "reason=required_RLS_policies_not_confirmed; no uploads attempted"
            )
            print(
                "[SUPABASE] Apply these statements in Supabase SQL Editor only "
                "if equivalent policies do not already exist:\n"
                f"{SUPABASE_POLICY_SETUP_SQL}"
            )
            print(
                "[SUPABASE] After verifying the policies, set "
                "SUPABASE_RLS_POLICIES_CONFIRMED=true in .env to enable uploads."
            )
            return None

        try:
            from supabase import create_client

            client = create_client(url, key)
        except Exception as exc:
            print(
                "[SUPABASE] status=DISABLED reason=client_initialization_failed "
                f"error={safe_error_message(exc, (url, key))}"
            )
            return None

        print("[SUPABASE] status=READY bucket=threat_images table=public.threat_events")
        return cls(client, url, key)

    def record(self, detection, frame):
        if not self.enabled or detection.name not in THREAT_CLASSES:
            return

        detected_at = datetime.now(timezone.utc)
        timestamp = detected_at.isoformat(timespec="milliseconds").replace(
            "+00:00", "Z"
        )
        safe_class = detection.name.lower().replace(" ", "_")
        object_path = (
            f"krishinova/{detected_at:%Y/%m/%d}/"
            f"{safe_class}_{detected_at:%H%M%S_%f}_{uuid.uuid4().hex}.jpg"
        )

        try:
            encoded, image_buffer = cv2.imencode(
                ".jpg", frame, [cv2.IMWRITE_JPEG_QUALITY, 90]
            )
            if not encoded:
                raise RuntimeError("OpenCV could not encode the threat image.")

            image_bytes = image_buffer.tobytes()
            if self.ingest_url:
                payload = {
                    "threat_class": detection.name,
                    "confidence": detection.confidence,
                    "detected_at": timestamp,
                    "source": detection.source,
                    "image_base64": base64.b64encode(image_bytes).decode("ascii"),
                }
                request = Request(
                    self.ingest_url,
                    data=json.dumps(payload).encode("utf-8"),
                    headers={
                        "Authorization": f"Bearer {self.camera_token}",
                        "Content-Type": "application/json",
                        "Accept": "application/json",
                    },
                    method="POST",
                )
                with urlopen(request, timeout=20) as response:
                    if not 200 <= response.status < 300:
                        raise RuntimeError(
                            f"Trusted ingestion endpoint returned HTTP {response.status}."
                        )

                print(
                    f"[SUPABASE] status=RECORDED class={detection.name} "
                    f"confidence={detection.confidence:.3f} "
                    f"source={detection.source} transport=trusted_camera_ingestion"
                )
                return

            self.client.storage.from_(STORAGE_BUCKET).upload(
                object_path,
                image_bytes,
                file_options={"content-type": "image/jpeg", "upsert": "false"},
            )
            self.client.table("threat_events").insert(
                {
                    "threat_class": detection.name,
                    "confidence": detection.confidence,
                    "detected_at": timestamp,
                    "created_at": timestamp,
                    "image_path": object_path,
                    "source": detection.source,
                },
                returning="minimal",
            ).execute()
        except Exception as exc:
            self.enabled = False
            print(
                f"[SUPABASE] status=ERROR class={detection.name} "
                "persistence=DISABLED_FOR_SESSION "
                f"error={safe_error_message(exc, (self.url, self.key, self.camera_token))}"
            )
            return

        print(
            f"[SUPABASE] status=RECORDED class={detection.name} "
            f"confidence={detection.confidence:.3f} "
            f"source={detection.source} image_path={object_path}"
        )


class ThreatEventTracker:
    def __init__(self, match_iou, history):
        self.match_iou = match_iou
        self.history = history
        self.tracks = {}

    def reset(self):
        self.tracks.clear()

    def update(self, states):
        detections_by_group = {}
        for detection, confirmed in states:
            if confirmed and detection.name != "Person":
                detections_by_group.setdefault(
                    detection_group(detection.name), []
                ).append(detection)

        current_tracks = {}
        new_events = []
        for group in self.tracks.keys() | detections_by_group.keys():
            previous_tracks = self.tracks.get(group, [])
            matched_indices = set()
            next_tracks = []

            for detection in sorted(
                detections_by_group.get(group, []),
                key=lambda item: item.confidence,
                reverse=True,
            ):
                matches = [
                    (box_iou(detection.box, track["box"]), index, track)
                    for index, track in enumerate(previous_tracks)
                    if index not in matched_indices
                ]
                best = max(matches, default=(0.0, -1, None), key=lambda item: item[0])
                if best[0] >= self.match_iou:
                    previous_index = best[1]
                    matched_indices.add(previous_index)
                    next_tracks.append({"box": detection.box, "misses": 0})
                else:
                    next_tracks.append({"box": detection.box, "misses": 0})
                    new_events.append(detection)

            for index, track in enumerate(previous_tracks):
                if index not in matched_indices and track["misses"] + 1 < self.history:
                    next_tracks.append(
                        {
                            "box": track["box"],
                            "misses": track["misses"] + 1,
                        }
                    )
            current_tracks[group] = next_tracks

        self.tracks = current_tracks
        return new_events


def extract_model_detections(result, model, class_map, source, confidence_floor):
    detections = []
    names = model.names
    boxes = getattr(result, "boxes", None)
    if boxes is None:
        print(f"[DETECTION] source={source} status=INVALID_RESULT reason=no_boxes")
        return detections

    for box in boxes:
        try:
            class_id = int(box.cls[0].item())
            confidence = float(box.conf[0].item())
            coordinates = tuple(float(value) for value in box.xyxy[0].tolist())
            model_name = (
                names.get(class_id) if isinstance(names, dict) else names[class_id]
            )
        except (AttributeError, IndexError, KeyError, TypeError, ValueError) as exc:
            print(
                f"[DETECTION] source={source} status=INVALID "
                f"reason=unreadable_box error={exc}"
            )
            continue

        canonical_name = class_map.get(str(model_name).strip().casefold())
        if canonical_name is None:
            continue

        valid_box = (
            len(coordinates) == 4
            and all(math.isfinite(value) for value in coordinates)
            and coordinates[2] > coordinates[0]
            and coordinates[3] > coordinates[1]
        )
        if not math.isfinite(confidence) or not valid_box:
            print(
                f"[DETECTION] source={source} class={canonical_name} "
                f"confidence={confidence!r} status=INVALID "
                f"box={coordinates}"
            )
            continue
        if confidence < confidence_floor:
            print(
                f"[DETECTION] source={source} class={canonical_name} "
                f"confidence={confidence:.3f} status=BELOW_THRESHOLD "
                f"box={tuple(round(value, 1) for value in coordinates)}"
            )
            continue

        detection = Detection(canonical_name, confidence, coordinates, source)
        detections.append(detection)
        print(
            f"[DETECTION] source={source} class={canonical_name} "
            f"confidence={confidence:.3f} status=CANDIDATE "
            f"box={tuple(round(value, 1) for value in coordinates)}"
        )
    return detections


def detect_frame(frame, coco_model, world_model, args):
    try:
        coco_result = coco_model.predict(
            frame, conf=args.coco_conf, verbose=False
        )[0]
        world_result = world_model.predict(
            frame, conf=args.world_conf, verbose=False
        )[0]
    except Exception as exc:
        raise RuntimeError(f"Model inference failed: {exc}") from exc

    detections = extract_model_detections(
        coco_result,
        coco_model,
        COCO_CLASSES,
        "COCO",
        args.coco_conf,
    )
    detections.extend(
        extract_model_detections(
            world_result,
            world_model,
            WORLD_CLASSES,
            "YOLO-World",
            args.world_conf,
        )
    )
    return deduplicate_detections(detections, args.dedupe_iou)


class TemporalValidator:
    def __init__(self, stable_hits, history, match_iou):
        self.stable_hits = stable_hits
        self.history = history
        self.match_iou = match_iou
        self.tracks = {}

    def reset(self):
        self.tracks.clear()

    def update(self, detections):
        grouped = {}
        for detection in detections:
            grouped.setdefault(detection_group(detection.name), []).append(detection)

        current_tracks = {}
        states = []
        for group, candidates in grouped.items():
            previous_tracks = self.tracks.get(group, [])
            matched_indices = set()
            next_tracks = []

            for detection in sorted(
                candidates, key=lambda item: item.confidence, reverse=True
            ):
                matches = [
                    (box_iou(detection.box, track["box"]), index, track)
                    for index, track in enumerate(previous_tracks)
                    if index not in matched_indices
                    and track["misses"] < self.history - 1
                ]
                best = max(matches, default=(0.0, -1, None), key=lambda item: item[0])
                if best[0] >= self.match_iou:
                    _, previous_index, previous = best
                    matched_indices.add(previous_index)
                    hits = min(self.history, previous["hits"] + 1)
                else:
                    hits = 1

                next_tracks.append(
                    {"box": detection.box, "hits": hits, "misses": 0}
                )
                confirmed = hits >= self.stable_hits
                states.append((detection, confirmed))
                status = "VALIDATED" if confirmed else "PENDING_STABILITY"
                print(
                    f"[DETECTION] source={detection.source} class={detection.name} "
                    f"confidence={detection.confidence:.3f} status={status} "
                    f"hits={hits}/{self.stable_hits}"
                )

            for index, track in enumerate(previous_tracks):
                if index not in matched_indices and track["misses"] + 1 < self.history:
                    next_tracks.append(
                        {
                            "box": track["box"],
                            "hits": track["hits"],
                            "misses": track["misses"] + 1,
                        }
                    )
            current_tracks[group] = next_tracks

        self.tracks = current_tracks
        return states


class SoundManager:
    def __init__(self, args):
        self.cooldowns = {
            name: getattr(args, option_name)
            for name, option_name in THREAT_COOLDOWN_OPTIONS.items()
        }
        self.last_played = {}
        self.playing_until = 0.0

    def play_for(self, threat):
        now = time.monotonic()
        sound_filename = THREAT_SOUNDS[threat]
        if sound_filename is None:
            print(
                f"[SOUND] class={threat} status=NOT_CONFIGURED "
                "reason=no_suitable_project_audio_file"
            )
            return

        sound_path = SCRIPT_DIR / "sounds" / sound_filename
        if not sound_path.is_file():
            print(
                f"[SOUND] class={threat} status=UNAVAILABLE "
                f"reason=missing_file path={sound_path}"
            )
            return

        previous = self.last_played.get(threat)
        if previous is not None and now - previous < self.cooldowns[threat]:
            print(f"[SOUND] class={threat} status=COOLDOWN")
            return
        if now < self.playing_until:
            print(f"[SOUND] class={threat} status=SKIPPED reason=another_sound_is_playing")
            return

        try:
            with wave.open(str(sound_path), "rb") as audio_file:
                duration = audio_file.getnframes() / audio_file.getframerate()
        except (OSError, EOFError, wave.Error) as exc:
            print(
                f"[SOUND] class={threat} status=UNAVAILABLE "
                f"reason=invalid_audio_file error={exc}"
            )
            return

        try:
            import winsound

            winsound.PlaySound(
                str(sound_path),
                winsound.SND_FILENAME | winsound.SND_ASYNC | winsound.SND_NOSTOP,
            )
        except (ImportError, OSError, RuntimeError) as exc:
            print(
                f"[SOUND] class={threat} status=UNAVAILABLE "
                f"reason=playback_failed error={exc}"
            )
            return

        self.last_played[threat] = now
        self.playing_until = now + duration
        print(f"[SOUND] class={threat} status=PLAYING file={sound_path.name}")


def annotate_frame(frame, states, status_lines):
    for detection, confirmed in states:
        x1, y1, x2, y2 = (int(round(value)) for value in detection.box)
        color = COLORS.get(detection.name, (40, 210, 40)) if confirmed else PENDING_COLOR
        state = "" if confirmed else " - validating"
        label = f"{detection.name} {detection.confidence:.2f}{state}"
        cv2.rectangle(frame, (x1, y1), (x2, y2), color, 2)
        text_y = max(y1 - 8, 20)
        (text_width, text_height), baseline = cv2.getTextSize(
            label, cv2.FONT_HERSHEY_SIMPLEX, 0.55, 2
        )
        cv2.rectangle(
            frame,
            (x1, text_y - text_height - baseline),
            (x1 + text_width, text_y + baseline),
            color,
            -1,
        )
        cv2.putText(
            frame,
            label,
            (x1, text_y),
            cv2.FONT_HERSHEY_SIMPLEX,
            0.55,
            (0, 0, 0),
            2,
            cv2.LINE_AA,
        )

    for index, line in enumerate(status_lines):
        cv2.putText(
            frame,
            line,
            (15, 30 + index * 30),
            cv2.FONT_HERSHEY_SIMPLEX,
            0.78,
            TEXT_COLOR,
            2,
            cv2.LINE_AA,
        )


def process_image(image_path, coco_model, world_model, args):
    frame = cv2.imread(str(image_path))
    if frame is None:
        raise ValueError(f"Could not read image: {image_path}")
    detections = detect_frame(frame, coco_model, world_model, args)
    threats = sorted({item.name for item in detections if item.name != "Person"})
    has_person = any(item.name == "Person" for item in detections)
    status_lines = [
        "IMAGE REVIEW - single-frame detections are not temporally confirmed",
        f"THREATS: {', '.join(threats) if threats else 'NO THREAT'}",
    ]
    if has_person:
        status_lines.append("PERSON DETECTED")
    states = [(item, True) for item in detections]
    annotate_frame(frame, states, status_lines)
    print(
        f"[STATUS] source=IMAGE status="
        f"{', '.join(threats) if threats else 'NO THREAT'}"
        f"{' + PERSON DETECTED' if has_person else ''}"
    )
    cv2.imshow("KrishiNova AI Detection v2 - Image Review", frame)
    cv2.waitKey(0)
    cv2.destroyAllWindows()


def open_laptop_camera(camera_index, capture_factory=cv2.VideoCapture):
    capture = capture_factory(camera_index)
    if not capture.isOpened():
        capture.release()
        raise RuntimeError(
            f"Could not open webcam device {camera_index}. "
            "Check the camera index, connection, and whether another app is using it."
        )
    return capture


def run_webcam(camera_index, coco_model, world_model, args):
    capture = open_laptop_camera(camera_index)
    stream_server = None
    stream_frames = None
    mobile_capture = None
    mobile_frame_buffer = None
    frame_encode_error_reported = False
    try:
        event_logger = SupabaseEventLogger.from_environment()
        mobile_url = os.environ.get("KRISHINOVA_MOBILE_CAMERA_URL", "").strip()
        laptop_state = {
            "validator": TemporalValidator(
                args.stable_hits, args.history, args.match_iou
            ),
            "event_tracker": ThreatEventTracker(args.match_iou, args.history),
            "event_logger": event_logger,
        }
        mobile_state = None
        mobile_was_connected = False
        mobile_generation = 0
        laptop_camera_id = None
        mobile_camera_id = None
        if mobile_url:
            validate_mobile_camera_url(mobile_url)
            try:
                laptop_camera_id = str(
                    uuid.UUID(os.environ["KRISHINOVA_LAPTOP_CAMERA_ID"].strip())
                )
                mobile_camera_id = str(
                    uuid.UUID(os.environ["KRISHINOVA_MOBILE_CAMERA_ID"].strip())
                )
            except (KeyError, ValueError, AttributeError) as exc:
                raise ValueError(
                    "Set KRISHINOVA_LAPTOP_CAMERA_ID and "
                    "KRISHINOVA_MOBILE_CAMERA_ID to the two registered camera UUIDs."
                ) from exc
            if laptop_camera_id == mobile_camera_id:
                raise ValueError("Laptop and mobile camera IDs must be different.")
            mobile_logger = SupabaseEventLogger.from_environment(
                "KRISHINOVA_MOBILE_CAMERA_TOKEN",
                require_trusted=True,
            )
            if mobile_logger is None:
                raise RuntimeError(
                    "Trusted mobile camera event ingestion could not be configured."
                )
            if event_logger is None or not event_logger.ingest_url:
                raise ValueError(
                    "Dual-camera mode requires the laptop camera to use trusted "
                    "ingestion with KRISHINOVA_CAMERA_TOKEN."
                )
            mobile_capture = ReconnectingCameraCapture(mobile_url)
            mobile_state = {
                "validator": TemporalValidator(
                    args.stable_hits, args.history, args.match_iou
                ),
                "event_tracker": ThreatEventTracker(args.match_iou, args.history),
                "event_logger": mobile_logger,
            }
        sounds = SoundManager(args)
        try:
            from camera_stream import CameraFrameBuffer, CameraStreamServer

            if mobile_capture is not None:
                stream_frames = {
                    laptop_camera_id: CameraFrameBuffer(),
                    mobile_camera_id: CameraFrameBuffer(),
                }
                mobile_frame_buffer = stream_frames[mobile_camera_id]
            else:
                stream_frames = CameraFrameBuffer()
            stream_server = CameraStreamServer.from_environment(stream_frames)
            stream_server.start()
            if isinstance(stream_frames, dict):
                stream_frames[laptop_camera_id].set_capture_active(True)
            else:
                stream_frames.set_capture_active(True)
            print(
                "[STREAM] status=READY "
                f"url=https://<laptop-wifi-ip>:{stream_server.port}"
            )
        except (ImportError, OSError, RuntimeError, ValueError) as exc:
            stream_server = None
            stream_frames = None
            print(
                "[STREAM] status=DISABLED "
                f"reason=configuration_or_startup_failed error={type(exc).__name__}: {exc}"
            )

        print("[CAMERA] status=READY Press Q in the video window to quit.")
        def process_camera_frame(camera_frame, state, frame_buffer=None):
            nonlocal frame_encode_error_reported
            candidates = detect_frame(camera_frame, coco_model, world_model, args)
            states = state["validator"].update(candidates)
            for detection in state["event_tracker"].update(states):
                if state["event_logger"] is not None:
                    state["event_logger"].record(detection, camera_frame)
            confirmed = [detection for detection, stable in states if stable]
            threats = sorted(
                {item.name for item in confirmed if item.name != "Person"}
            )
            people_detected = any(
                item.name == "Person" for item in confirmed
            )
            pending_threat = any(
                not stable and detection.name != "Person"
                for detection, stable in states
            )
            if threats:
                threat_status = f"THREAT DETECTED: {', '.join(threats)}"
            elif pending_threat:
                threat_status = "VALIDATING THREAT - no alert until confirmed"
            else:
                threat_status = "NO THREAT"

            status_lines = [threat_status]
            if people_detected:
                status_lines.append("PERSON DETECTED")
            annotate_frame(camera_frame, states, status_lines)
            if frame_buffer is not None:
                try:
                    frame_buffer.publish_frame(camera_frame)
                    frame_encode_error_reported = False
                except (RuntimeError, ValueError) as exc:
                    if not frame_encode_error_reported:
                        print(
                            "[STREAM] status=ERROR "
                            f"reason=frame_encoding_failed error={type(exc).__name__}"
                        )
                        frame_encode_error_reported = True
            for threat in threats:
                sounds.play_for(threat)
            return threats

        while True:
            ok, frame = capture.read()
            if not ok or frame is None:
                raise RuntimeError("The webcam opened but failed to provide a frame.")

            process_camera_frame(
                frame,
                laptop_state,
                stream_frames.get(laptop_camera_id)
                if isinstance(stream_frames, dict)
                else stream_frames,
            )
            cv2.imshow("KrishiNova AI Detection v2", frame)

            if mobile_capture is not None and mobile_state is not None:
                mobile_connected = mobile_capture.connected
                current_generation = mobile_capture.generation
                if (
                    mobile_connected != mobile_was_connected
                    or current_generation != mobile_generation
                ):
                    mobile_state["validator"].reset()
                    mobile_state["event_tracker"].reset()
                    if mobile_frame_buffer is not None:
                        mobile_frame_buffer.set_capture_active(mobile_connected)
                    mobile_was_connected = mobile_connected
                    mobile_generation = current_generation
                mobile_ok, mobile_frame = mobile_capture.read()
                if mobile_ok and mobile_frame is not None:
                    try:
                        process_camera_frame(
                            mobile_frame,
                            mobile_state,
                            mobile_frame_buffer,
                        )
                    except RuntimeError as exc:
                        print(
                            "[MOBILE CAMERA] status=ERROR "
                            f"reason=detection_failed error={type(exc).__name__}"
                        )

            if cv2.waitKey(1) & 0xFF == ord("q"):
                break
    finally:
        try:
            if stream_server is not None:
                stream_server.stop()
                print("[STREAM] status=STOPPED")
        except RuntimeError as exc:
            print(f"[STREAM] status=ERROR reason=shutdown_failed error={exc}")
        finally:
            if mobile_capture is not None:
                try:
                    mobile_capture.stop()
                except RuntimeError as exc:
                    print(
                        "[MOBILE CAMERA] status=ERROR "
                        f"reason=shutdown_failed error={exc}"
                    )
            capture.release()
            cv2.destroyAllWindows()
            print("[CAMERA] status=STOPPED")


def main():
    args = parse_args()
    try:
        validate_args(args)
        coco_model, world_model = load_models()
        if args.image is not None:
            process_image(args.image, coco_model, world_model, args)
        else:
            run_webcam(args.camera, coco_model, world_model, args)
    except (ValueError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nStopped by user.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
