
import hmac
import os
import tempfile
import logging

from pathlib import Path
from typing import Annotated

import cv2
import numpy as np

from deepface import DeepFace
from deepface.modules.exceptions import SpoofDetected

from fastapi import (
    FastAPI,
    File,
    Form,
    Header,
    HTTPException,
    UploadFile,
)

from starlette.concurrency import run_in_threadpool


# ---------------------------------------------------------
# CONFIGURATION
# ---------------------------------------------------------

MAX_IMAGE_BYTES = 5 * 1024 * 1024
MAX_VIDEO_BYTES = 20 * 1024 * 1024

MIN_VIDEO_SECONDS = 3
MAX_VIDEO_SECONDS = 10

SAMPLE_FRAME_POSITIONS = (0.20, 0.50, 0.80)

MODEL_NAME = "ArcFace"
DISTANCE_METRIC = "cosine"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)

logger = logging.getLogger("meid.biometrics")

app = FastAPI(
    title="MEIDSystem Biometric Verification API",
    version="1.0.0",
)


# ---------------------------------------------------------
# AUTHENTICATION
# ---------------------------------------------------------

def authorize(x_api_key: str | None) -> None:
    expected = os.environ.get("FACE_VERIFICATION_TOKEN", "")

    if not expected or not x_api_key:
        raise HTTPException(
            status_code=401,
            detail="Invalid biometric service token.",
        )

    if not hmac.compare_digest(x_api_key.strip(), expected):
        raise HTTPException(
            status_code=401,
            detail="Invalid biometric service token.",
        )


# ---------------------------------------------------------
# FILE VALIDATION
# ---------------------------------------------------------

async def read_upload(
    upload: UploadFile,
    maximum: int,
) -> bytes:

    content = await upload.read(maximum + 1)

    if not content:
        raise HTTPException(
            status_code=422,
            detail="An uploaded file is empty.",
        )

    if len(content) > maximum:
        raise HTTPException(
            status_code=413,
            detail="Uploaded file exceeds the allowed size.",
        )

    return content


def decode_image(data: bytes) -> np.ndarray:

    image_array = np.frombuffer(data, dtype=np.uint8)
    image = cv2.imdecode(image_array, cv2.IMREAD_COLOR)

    if image is None:
        raise HTTPException(
            status_code=422,
            detail="Invalid image file.",
        )

    height, width = image.shape[:2]

    if max(height, width) > 4096:
        raise HTTPException(
            status_code=422,
            detail="Image dimensions are too large.",
        )

    return image


# ---------------------------------------------------------
# LIVENESS ANALYSIS
# ---------------------------------------------------------

def inspect_liveness(video_data: bytes) -> dict:

    temporary_path = None
    capture = None

    try:
        with tempfile.NamedTemporaryFile(
            suffix=".webm",
            delete=False,
        ) as temporary_file:

            temporary_file.write(video_data)
            temporary_path = temporary_file.name

        capture = cv2.VideoCapture(temporary_path)

        if not capture.isOpened():
            raise HTTPException(
                status_code=422,
                detail="Unable to process the liveness video.",
            )

        frame_count = int(
            capture.get(cv2.CAP_PROP_FRAME_COUNT)
        )

        fps = float(
            capture.get(cv2.CAP_PROP_FPS)
        )

        if fps <= 0 or frame_count <= 0:
            raise HTTPException(
                status_code=422,
                detail="Invalid liveness video.",
            )

        duration = frame_count / fps

        if not MIN_VIDEO_SECONDS <= duration <= MAX_VIDEO_SECONDS:
            raise HTTPException(
                status_code=422,
                detail="Liveness video must be between 3 and 10 seconds.",
            )

        sampled_frames = []

        for position in SAMPLE_FRAME_POSITIONS:

            frame_number = min(
                frame_count - 1,
                int(frame_count * position),
            )

            capture.set(
                cv2.CAP_PROP_POS_FRAMES,
                frame_number,
            )

            success, frame = capture.read()

            if not success or frame is None:
                raise HTTPException(
                    status_code=422,
                    detail="Unable to read liveness video frames.",
                )

            sampled_frames.append(frame)

        face_widths = []
        face_heights = []

        for frame in sampled_frames:

            try:
                analysis = DeepFace.extract_faces(
                    img_path=frame,
                    detector_backend="opencv",
                    enforce_detection=True,
                    anti_spoofing=True,
                )

            except SpoofDetected:
                return {
                    "passed": False,
                    "reason": "Spoof detection failed.",
                }

            if len(analysis) != 1:
                return {
                    "passed": False,
                    "reason": "Exactly one face must be visible.",
                }

            face = analysis[0]

            if face.get("is_real") is False:
                return {
                    "passed": False,
                    "reason": "Liveness check failed.",
                }

            region = face.get("facial_area", {})

            width = region.get("w", 0)
            height = region.get("h", 0)

            if width <= 0 or height <= 0:
                return {
                    "passed": False,
                    "reason": "Unable to detect face movement.",
                }

            face_widths.append(width)
            face_heights.append(height)

        width_change = (
            max(face_widths) - min(face_widths)
        ) / max(face_widths)

        height_change = (
            max(face_heights) - min(face_heights)
        ) / max(face_heights)

        movement_detected = max(
            width_change,
            height_change,
        ) >= 0.08

        if not movement_detected:
            return {
                "passed": False,
                "reason": "Insufficient facial movement detected.",
            }

        return {
            "passed": True,
            "reason": "Liveness checks passed.",
        }

    finally:

        if capture is not None:
            capture.release()

        if temporary_path and os.path.exists(temporary_path):
            os.remove(temporary_path)


# ---------------------------------------------------------
# FACE MATCHING
# ---------------------------------------------------------

def analyze_captures(
    selfie: np.ndarray,
    nin_photo: np.ndarray,
    video_data: bytes,
) -> dict:

    liveness = inspect_liveness(video_data)

    if not liveness["passed"]:
        return {
            "liveness_passed": False,
            "face_match_passed": False,
            "similarity": 0,
            "message": liveness["reason"],
        }

    try:

        selfie_faces = DeepFace.extract_faces(
            img_path=selfie,
            detector_backend="opencv",
            enforce_detection=True,
            anti_spoofing=True,
        )

        nin_faces = DeepFace.extract_faces(
            img_path=nin_photo,
            detector_backend="opencv",
            enforce_detection=True,
            anti_spoofing=False,
        )

        if len(selfie_faces) != 1 or len(nin_faces) != 1:
            return {
                "liveness_passed": True,
                "face_match_passed": False,
                "similarity": 0,
                "message": "Exactly one face must be present in each image.",
            }

        if selfie_faces[0].get("is_real") is False:
            return {
                "liveness_passed": False,
                "face_match_passed": False,
                "similarity": 0,
                "message": "Selfie anti-spoofing check failed.",
            }

        result = DeepFace.verify(
            img1_path=selfie,
            img2_path=nin_photo,
            model_name=MODEL_NAME,
            detector_backend="opencv",
            distance_metric=DISTANCE_METRIC,
            enforce_detection=True,
        )

        distance = float(result["distance"])
        threshold = float(result["threshold"])

        if not np.isfinite(distance) or not np.isfinite(threshold):
            raise ValueError("Invalid face verification result.")

        if threshold <= 0:
            raise ValueError("Invalid face verification threshold.")

        # This is a normalized distance-derived score,
        # not a calibrated probability or percentage.
        similarity = max(
            0.0,
            min(100.0, (1.0 - distance / threshold) * 100.0),
        )

        face_match_passed = bool(result["verified"])

        return {
            "liveness_passed": True,
            "face_match_passed": face_match_passed,
            "similarity": round(similarity, 2),
            "message": (
                "Biometric verification passed."
                if face_match_passed
                else "Face matching failed."
            ),
        }

    except SpoofDetected:
        return {
            "liveness_passed": False,
            "face_match_passed": False,
            "similarity": 0,
            "message": "Spoof detection failed.",
        }

    except HTTPException:
        raise

    except Exception as exception:

        logger.exception(
            "Biometric analysis failed: %s",
            type(exception).__name__,
        )

        raise HTTPException(
            status_code=500,
            detail="Biometric analysis could not be completed.",
        ) from exception


# ---------------------------------------------------------
# HEALTH CHECK
# ---------------------------------------------------------

@app.get("/health")
def health() -> dict:

    return {
        "status": "ok",
        "service": "MEIDSystem Biometrics",
    }


# ---------------------------------------------------------
# BIOMETRIC VERIFICATION ENDPOINT
# ---------------------------------------------------------

@app.post("/verify")
async def verify(

    selfie: Annotated[
        UploadFile,
        File(),
    ],

    nin_photo: Annotated[
        UploadFile,
        File(),
    ],

    liveness_video: Annotated[
        UploadFile,
        File(),
    ],

    session_id: Annotated[
        str,
        Form(min_length=1, max_length=128),
    ],

    challenge: Annotated[
        str,
        Form(),
    ],

    x_api_key: Annotated[
        str | None,
        Header(alias="X-API-Key"),
    ] = None,

) -> dict:

    authorize(x_api_key)

    if challenge != "head_turn":
        raise HTTPException(
            status_code=422,
            detail="Unsupported liveness challenge.",
        )

    logger.info(
        "Biometric verification started. Session: %s",
        session_id,
    )

    selfie_data = await read_upload(
        selfie,
        MAX_IMAGE_BYTES,
    )

    nin_data = await read_upload(
        nin_photo,
        MAX_IMAGE_BYTES,
    )

    video_data = await read_upload(
        liveness_video,
        MAX_VIDEO_BYTES,
    )

    selfie_image = decode_image(selfie_data)
    nin_image = decode_image(nin_data)

    try:

        result = await run_in_threadpool(
            analyze_captures,
            selfie_image,
            nin_image,
            video_data,
        )

        logger.info(
            "Biometric verification completed. Session: %s | "
            "Liveness: %s | Face match: %s",
            session_id,
            result["liveness_passed"],
            result["face_match_passed"],
        )

        return {
            "session_id": session_id,
            "liveness_passed": result["liveness_passed"],
            "face_match_passed": result["face_match_passed"],
            "similarity": result["similarity"],
            "message": result["message"],
        }

    except HTTPException:
        raise

    except Exception as exception:

        logger.exception(
            "Verification request failed. Session: %s",
            session_id,
        )

        raise HTTPException(
            status_code=500,
            detail="Biometric verification failed.",
        ) from exception
