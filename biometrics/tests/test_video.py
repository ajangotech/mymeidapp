import unittest
from unittest.mock import patch

from biometrics.video import VideoDecodeError, decode_video_samples


class FakeFrame:
    def __init__(self, timestamp: float):
        self.time = timestamp

    def to_ndarray(self, format: str) -> tuple[float, str]:
        return self.time, format


class FakeStream:
    average_rate = None
    base_rate = None
    guessed_rate = None


class FakeContainer:
    def __init__(self, frames: list[FakeFrame]):
        self.frames = frames
        self.streams = type("Streams", (), {"video": [FakeStream()]})()

    def __enter__(self):
        return self

    def __exit__(self, exception_type, exception, traceback):
        return False

    def decode(self, stream):
        return iter(self.frames)


class VideoDecodeTest(unittest.TestCase):
    def test_decodes_timestamped_web_video_without_container_fps_metadata(self):
        frames = [FakeFrame(index / 30) for index in range(151)]

        with patch("biometrics.video.av.open", side_effect=lambda *args, **kwargs: FakeContainer(frames)):
            sampled_frames, duration, frame_count = decode_video_samples(
                b"webm",
                (0.2, 0.5, 0.8),
                3,
                10,
            )

        self.assertEqual(frame_count, 151)
        self.assertAlmostEqual(duration, 151 / 30)
        self.assertEqual([frame[1] for frame in sampled_frames], ["bgr24"] * 3)
        for actual, expected in zip(
            [frame[0] for frame in sampled_frames],
            [31 / 30, 76 / 30, 121 / 30],
        ):
            self.assertAlmostEqual(actual, expected)

    def test_rejects_timestamped_video_shorter_than_the_minimum(self):
        frames = [FakeFrame(index / 30) for index in range(61)]

        with patch("biometrics.video.av.open", side_effect=lambda *args, **kwargs: FakeContainer(frames)):
            with self.assertRaisesRegex(VideoDecodeError, "between 3 and 10 seconds"):
                decode_video_samples(b"webm", (0.2, 0.5, 0.8), 3, 10)

    def test_rejects_frames_without_timestamps_or_a_usable_frame_rate(self):
        frames = [FakeFrame(None), FakeFrame(None)]

        with patch("biometrics.video.av.open", side_effect=lambda *args, **kwargs: FakeContainer(frames)):
            with self.assertRaisesRegex(VideoDecodeError, "no usable frame timestamps"):
                decode_video_samples(b"webm", (0.2, 0.5, 0.8), 3, 10)


if __name__ == "__main__":
    unittest.main()
