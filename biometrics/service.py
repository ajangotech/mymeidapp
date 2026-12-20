
import os
import hmac
import logging
import tempfile
import time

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
    Request,
    UploadFile,
)

from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from starlette.concurrency import run_in_threadpool


# =========================================================
# LOGGING
# =========================================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)

logger = logging.getLogger("meid.biometrics")


# =========================================================
# APPLICATION
# =========================================================

app = FastAPI(
    title="MEIDSystem Biometric Verification API",
    description="Biometric identity verification service for MEIDSystem.",
    version="1.0.0",
)


# =========================================================
# CONFIGURATION
# =========================================================

MAX_IMAGE_BYTES = 5 * 1024 * 1024
MAX_VIDEO_BYTES = 20 * 1024 * 1024

MAX_IMAGE_DIMENSION = 4096

MIN_VIDEO_SECONDS = 3
MAX_VIDEO_SECONDS = 10

SAMPLE_FRAME_POSITIONS = (0.20, 0.50, 0.80)

MODEL_NAME = "ArcFace"
DISTANCE_METRIC = "cosine"

SUPPORTED_CHALLENGE = "head_turn"


# =========================================================
# VALIDATION ERROR HANDLER
# =========================================================

@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request,
    exc: RequestValidationError,
):
    errors = []

    for error in exc.errors():
        errors.append({
            "location": [
                str(item) for item in error.get("loc", [])
            ],
            "message": error.get("msg", "Invalid request."),
            "type": error.get("type", "validation_error"),
        })

    logger.warning(
        "Request validation failed. Path: %s | Errors: %s",
        request.url.path,
        errors,
    )

    return JSONResponse(
        status_code=422,
        content={
            "message": "Request validation failed.",
            "detail": errors,
        },
    )


# =========================================================
# AUTHENTICATION
# =========================================================

def authorize(x_api_key: str | None) -> None:

    expected = os.environ.get(
        "FACE_VERIFICATION_TOKEN",
        "",
    )

    if not expected or not x_api_key:
        raise HTTPException(
            status_code=401,
            detail="Invalid biometric service token.",
        )

    supplied = x_api_key.strip()

    if not hmac.compare_digest(supplied, expected):
        raise HTTPException(
            status_code=401,
            detail="Invalid biometric service token.",
        )


# =========================================================
# FILE VALIDATION
# =========================================================

async def read_upload(
    upload: UploadFile,
    maximum: int,
) -> bytes:

    content = await upload.read(maximum + 1)

    if not content:
        raise HTTPException(
            status_code=422,
            detail=f"The uploaded file '{upload.filename or 'file'}' is empty.",
        )

    if len(content) > maximum:
        raise HTTPException(
            status_code=413,
            detail="Uploaded file exceeds the allowed size.",
        )

    return content


def decode_image(data: bytes) -> np.ndarray:

    image_array = np.frombuffer(
        data,
        dtype=np.uint8,
    )

    image = cv2.imdecode(
        image_array,
        cv2.IMREAD_COLOR,
    )

    if image is None:
        raise HTTPException(
            status_code=422,
            detail="Invalid or unsupported image file.",
        )

    height, width = image.shape[:2]

    if width <= 0 or height <= 0:
        raise HTTPException(
            status_code=422,
            detail="Invalid image dimensions.",
        )

    if max(width, height) > MAX_IMAGE_DIMENSION:
        raise HTTPException(
            status_code=422,
            detail="Image dimensions exceed the allowed limit.",
        )

    return image


# =========================================================
# VIDEO LIVENESS ANALYSIS
# =========================================================

def inspect_liveness(
    video_data: bytes,
) -> dict:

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
                detail="Unable to process the liveness video. Unsupported or corrupted video.",
            )

        frame_count = int(
            capture.get(cv2.CAP_PROP_FRAME_COUNT)
        )

        fps = float(
            capture.get(cv2.CAP_PROP_FPS)
        )

        if (
            frame_count <= 0
            or not np.isfinite(fps)
            or fps <= 0
        ):
            raise HTTPException(
                status_code=422,
                detail="Invalid liveness video metadata.",
            )

        duration = frame_count / fps

        logger.info(
            "Liveness video metadata: frames=%s duration=%.2f",
            frame_count,
            duration,
        )

        if not MIN_VIDEO_SECONDS <= duration <= MAX_VIDEO_SECONDS:
            raise HTTPException(
                status_code=422,
                detail=(
                    f"Liveness video must be between "
                    f"{MIN_VIDEO_SECONDS} and {MAX_VIDEO_SECONDS} seconds."
                ),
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
                    detail="Unable to read the required video frames.",
                )

            sampled_frames.append(frame)

        face_widths = []
        face_heights = []

        for index, frame in enumerate(sampled_frames):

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
                    "reason": "Exactly one face must be visible in the video.",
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
                    "reason": "Unable to determine facial movement.",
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
            "reason": "Basic liveness checks passed.",
        }

    finally:

        if capture is not None:
            capture.release()

        if temporary_path and os.path.exists(temporary_path):
            os.remove(temporary_path)


# =========================================================
# FACE MATCHING
# =========================================================

def analyze_captures(
    selfie: np.ndarray,
    nin_photo: np.ndarray,
    video_data: bytes,
) -> dict:

    # First perform video liveness checks.

    liveness = inspect_liveness(video_data)

    if not liveness["passed"]:

        return {
            "liveness_passed": False,
            "face_match_passed": False,
            "similarity": 0.0,
            "message": liveness["reason"],
        }

    try:

        # Detect selfie face and perform anti-spoofing.

        selfie_faces = DeepFace.extract_faces(
            img_path=selfie,
            detector_backend="opencv",
            enforce_detection=True,
            anti_spoofing=True,
        )

        # Detect the face in the NIN portrait.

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
                "similarity": 0.0,
                "message": "Exactly one face must be present in each image.",
            }

        if selfie_faces[0].get("is_real") is False:

            return {
                "liveness_passed": False,
                "face_match_passed": False,
                "similarity": 0.0,
                "message": "Selfie anti-spoofing check failed.",
            }

        # Compare the selfie with the NIN portrait.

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

        if (
            not np.isfinite(distance)
            or not np.isfinite(threshold)
            or threshold <= 0
            or distance < 0
        ):
            raise ValueError(
                "Invalid face verification distance or threshold."
            )

        # Normalized distance-derived score.
        # This is NOT a calibrated probability.

        similarity = max(
            0.0,
            min(
                100.0,
                (1.0 - distance / threshold) * 100.0,
            ),
        )

        face_match_passed = bool(
            result["verified"]
        )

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
            "similarity": 0.0,
            "message": "Spoof detection failed.",
        }

    except HTTPException:
        raise

    except Exception as exception:

        logger.exception(
            "Face analysis failed. Error type: %s",
            type(exception).__name__,
        )

        raise HTTPException(
            status_code=500,
            detail="Biometric analysis could not be completed.",
        ) from exception


# =========================================================
# HEALTH CHECK
# =========================================================

@app.get("/health")
async def health() -> dict:

    return {
        "status": "ok",
        "service": "MEIDSystem Biometrics",
        "version": "1.0.0",
    }


# =========================================================
# BIOMETRIC VERIFICATION
# =========================================================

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

    if challenge != SUPPORTED_CHALLENGE:
        raise HTTPException(
            status_code=422,
            detail="Unsupported liveness challenge.",
        )

    started_at = time.monotonic()

    logger.info(
        "Biometric verification started. Session: %s",
        session_id,
    )

    # Read the uploaded files.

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

    # Decode uploaded images.

    selfie_image = decode_image(selfie_data)
    nin_image = decode_image(nin_data)

    # Release the original byte buffers as soon as practical.
    del selfie_data
    del nin_data

    try:

        result = await run_in_threadpool(
            analyze_captures,
            selfie_image,
            nin_image,
            video_data,
        )

        elapsed = round(
            time.monotonic() - started_at,
            2,
        )

        logger.info(
            "Biometric verification completed. "
            "Session: %s | Liveness: %s | "
            "Face match: %s | Duration: %ss",
            session_id,
            result["liveness_passed"],
            result["face_match_passed"],
            elapsed,
        )

        return {
            "session_id": session_id,
            "liveness_passed": result["liveness_passed"],
            "face_match_passed": result["face_match_passed"],
            "similarity": result["similarity"],
            "message": result["message"],
            "processing_time_seconds": elapsed,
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

    finally:
        del video_data
