import unittest

from transcript_runner import analysis_transcripts, replay


class Transcripts(unittest.TestCase):
    def test_analysis_transcripts(self):
        transcripts = analysis_transcripts()
        self.assertTrue(transcripts, "no transcripts found")
        for transcript in transcripts:
            with self.subTest(transcript=str(transcript)):
                replay(transcript)


if __name__ == "__main__":
    unittest.main()
