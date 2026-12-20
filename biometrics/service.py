import hmac
import os
import tempfile
from pathlib import Path
from typing import Annotated

import cv2
import numpy as np
from deepface import DeepFace
from deepface.modules.exceptions import SpoofDetected
from fastapi import FastAPI, File, Form, Header, HTTPException, UploadFile
from starlette.concurrency import run_in_threadpool

MAX_IMAGE_BYTES = 5 * 1024 * 1024
MAX_VIDEO_BYTES = 20 * 1024 * 1024
MIN_VIDEO_SECONDS = 3
MAX_VIDEO_SECONDS = 10
app = FastAPI(title="MEIDSystem biometric verifier")


def authorize(authorization: str | None) -> None:
    expected = os.environ.get("FACE_VERIFICATION_TOKEN", "")
    if not expected or not authorization or not authorization.startswith("X-API-Key "):
        raise HTTPException(status_code=401, detail="Invalid biometric service token.")
    supplied = authorization.removeprefix("X-API-Key ").strip()
    if not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Invalid biometric service token.")


async def read_upload(upload: UploadFile, limit: int) -> bytes:
    content = await upload.read(limit + 1)
    if len(content) > limit:
        raise HTTPException(status_code=413, detail="Uploaded biometric file is too large.")
    return content


def decode_image(content: bytes) -> np.ndarray:
    image = cv2.imdecode(np.frombuffer(content, dtype=np.uint8), cv2.IMREAD_COLOR)
    if image is None:
        raise HTTPException(status_code=422, detail="Uploaded image could not be decoded.")
    if image.shape[0] > 4096 or image.shape[1] > 4096:
        raise HTTPException(status_code=422, detail="Uploaded image dimensions are too large.")
    return image


def inspect_liveness(video: bytes, extension: str) -> bool:
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(suffix=extension, delete=False) as temporary_file:
            temporary_file.write(video)
            temporary_path = temporary_file.name

        capture = cv2.VideoCapture(temporary_path)
        try:
            frame_count = int(capture.get(cv2.CAP_PROP_FRAME_COUNT))
            frame_rate = float(capture.get(cv2.CAP_PROP_FPS))
            if frame_count <= 0 or frame_rate <= 0:
                raise HTTPException(status_code=422, detail="The liveness video is invalid.")

            duration = frame_count / frame_rate
            if duration < MIN_VIDEO_SECONDS or duration > MAX_VIDEO_SECONDS:
                raise HTTPException(status_code=422, detail="Record a 3-10 second liveness video.")

            face_ratios = []
            for position in (0.2, 0.5, 0.8):
                capture.set(cv2.CAP_PROP_POS_MSEC, duration * position * 1000)
                success, frame = capture.read()
                if not success:
                    return False

                try:
                    faces = DeepFace.extract_faces(
                        img_path=frame,
                        detector_backend="opencv",
                        enforce_detection=True,
                        anti_spoofing=True,
                    )
                except SpoofDetected:
                    return False
                if len(faces) != 1 or not faces[0].get("is_real", False):
                    return False

                area = faces[0].get("facial_area", {})
                width = area.get("w")
                height = area.get("h")
                if not width or not height:
                    return False
                face_ratios.append(width / height)

            median_ratio = float(np.median(face_ratios))
            return median_ratio > 0 and (max(face_ratios) - min(face_ratios)) / median_ratio >= 0.08
        finally:
            capture.release()
    finally:
        if temporary_path:
            Path(temporary_path).unlink(missing_ok=True)


def analyze_captures(
    live_image: np.ndarray,
    portrait_image: np.ndarray,
    video_bytes: bytes,
    video_extension: str,
) -> dict[str, object]:
    if not inspect_liveness(video_bytes, video_extension):
        return {
            "liveness_passed": False,
            "face_match_passed": False,
            "similarity": 0,
        }

    for image in (live_image, portrait_image):
        faces = DeepFace.extract_faces(
            img_path=image,
            detector_backend="opencv",
            enforce_detection=True,
            anti_spoofing=False,
        )
        if len(faces) != 1:
            raise HTTPException(status_code=422, detail="A single face is required in each image.")

    result = DeepFace.verify(
        img1_path=live_image,
        img2_path=portrait_image,
        model_name="ArcFace",
        detector_backend="opencv",
        distance_metric="cosine",
        enforce_detection=True,
        anti_spoofing=False,
    )
    return {
        "liveness_passed": True,
        "face_match_passed": bool(result["verified"]),
        "similarity": round(float(result["confidence"]), 2),
    }


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/verify")
async def verify(
    selfie: Annotated[UploadFile, File()],
    nin_photo: Annotated[UploadFile, File()],
    liveness_video: Annotated[UploadFile, File()],
    session_id: Annotated[str, Form(min_length=1, max_length=128)],
    challenge: Annotated[str, Form()],
    authorization: Annotated[str | None, Header()] = None,
) -> dict[str, object]:
    authorize(authorization)
    if challenge != "head_turn":
        raise HTTPException(status_code=422, detail="Unsupported liveness challenge.")

    selfie_bytes = await read_upload(selfie, MAX_IMAGE_BYTES)
    portrait_bytes = await read_upload(nin_photo, MAX_IMAGE_BYTES)
    video_bytes = await read_upload(liveness_video, MAX_VIDEO_BYTES)
    if not selfie_bytes or not portrait_bytes or not video_bytes:
        raise HTTPException(status_code=422, detail="All biometric captures are required.")

    live_image = decode_image(selfie_bytes)
    portrait_image = decode_image(portrait_bytes)
    video_extension = ".mp4" if (liveness_video.filename or "").lower().endswith(".mp4") else ".webm"
    try:
        return await run_in_threadpool(
            analyze_captures,
            live_image,
            portrait_image,
            video_bytes,
            video_extension,
        )
    except HTTPException:
        raise
    except ValueError as exception:
        raise HTTPException(status_code=422, detail="A clear single face is required in each image.") from exception
