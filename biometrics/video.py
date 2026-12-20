import io
import math
from typing import Any

import av


MAX_VIDEO_FRAMES = 1200


class VideoDecodeError(ValueError):
    pass


def _positive_rate(value: Any) -> float | None:
    try:
        rate = float(value)
    except (TypeError, ValueError, ZeroDivisionError):
        return None

    return rate if math.isfinite(rate) and rate > 0 else None


def _timestamp(frame: Any, index: int, frame_rate: float | None) -> float:
    value = frame.time
    if value is None:
        if frame_rate is None:
            raise VideoDecodeError("The liveness video has no usable frame timestamps.")
        value = index / frame_rate

    timestamp = float(value)
    if not math.isfinite(timestamp):
        raise VideoDecodeError("The liveness video has invalid frame timestamps.")

    return timestamp


def decode_video_samples(
    video_data: bytes,
    sample_positions: tuple[float, ...],
    minimum_duration: float,
    maximum_duration: float,
) -> tuple[list[Any], float, int]:
    try:
        with av.open(io.BytesIO(video_data), mode="r") as container:
            if not container.streams.video:
                raise VideoDecodeError("The liveness recording contains no video stream.")

            stream = container.streams.video[0]
            frame_rate = (
                _positive_rate(stream.average_rate)
                or _positive_rate(stream.base_rate)
                or _positive_rate(stream.guessed_rate)
            )
            frame_count = 0
            first_timestamp = None
            previous_timestamp = None
            last_interval = None

            for frame in container.decode(stream):
                if frame_count >= MAX_VIDEO_FRAMES:
                    raise VideoDecodeError("The liveness video contains too many frames.")

                timestamp = _timestamp(frame, frame_count, frame_rate)
                if first_timestamp is None:
                    first_timestamp = timestamp
                if previous_timestamp is not None:
                    interval = timestamp - previous_timestamp
                    if interval < 0:
                        raise VideoDecodeError("The liveness video frame timestamps are out of order.")
                    if interval > 0:
                        last_interval = interval

                previous_timestamp = timestamp
                frame_count += 1

        if frame_count < 2 or first_timestamp is None or previous_timestamp is None:
            raise VideoDecodeError("The liveness video does not contain enough frames.")

        final_interval = last_interval or (1 / frame_rate if frame_rate else None)
        if final_interval is None:
            raise VideoDecodeError("The liveness video duration cannot be determined.")

        duration = previous_timestamp - first_timestamp + final_interval
        if not math.isfinite(duration) or not minimum_duration <= duration <= maximum_duration:
            raise VideoDecodeError(
                f"Liveness video must be between {minimum_duration:g} and {maximum_duration:g} seconds."
            )

        targets = [first_timestamp + duration * position for position in sample_positions]
        sampled_frames = []
        next_target = 0

        with av.open(io.BytesIO(video_data), mode="r") as container:
            stream = container.streams.video[0]
            for index, frame in enumerate(container.decode(stream)):
                timestamp = _timestamp(frame, index, frame_rate)
                while next_target < len(targets) and timestamp >= targets[next_target]:
                    sampled_frames.append(frame.to_ndarray(format="bgr24"))
                    next_target += 1

        if len(sampled_frames) != len(sample_positions):
            raise VideoDecodeError("Unable to read the required liveness video frames.")

        return sampled_frames, duration, frame_count
    except av.error.FFmpegError as exception:
        raise VideoDecodeError("Unable to decode the liveness video.") from exception
    except OSError as exception:
        raise VideoDecodeError("Unable to read the liveness video.") from exception
