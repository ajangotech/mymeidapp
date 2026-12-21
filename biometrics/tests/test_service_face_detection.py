import unittest
from unittest.mock import patch

import numpy as np
from deepface.modules.exceptions import FaceNotDetected

from biometrics.service import analyze_captures, inspect_liveness


class FaceDetectionFailureTest(unittest.TestCase):
    def test_missing_face_in_liveness_frame_returns_rejection(self):
        frame = np.zeros((16, 16, 3), dtype=np.uint8)

        with patch(
            "biometrics.service.decode_video_samples",
            return_value=([frame], 5.0, 60),
        ), patch(
            "biometrics.service.DeepFace.extract_faces",
            side_effect=FaceNotDetected("No face detected."),
        ):
            result = inspect_liveness(b"video")

        self.assertFalse(result["passed"])
        self.assertIn("face could not be detected", result["reason"])

    def test_missing_face_in_uploaded_image_returns_match_rejection(self):
        image = np.zeros((16, 16, 3), dtype=np.uint8)

        with patch(
            "biometrics.service.inspect_liveness",
            return_value={"passed": True, "reason": "Passed."},
        ), patch(
            "biometrics.service.DeepFace.extract_faces",
            side_effect=FaceNotDetected("No face detected."),
        ):
            result = analyze_captures(image, image, b"video")

        self.assertTrue(result["liveness_passed"])
        self.assertFalse(result["face_match_passed"])
        self.assertIn("clear face could not be detected", result["message"])


if __name__ == "__main__":
    unittest.main()
