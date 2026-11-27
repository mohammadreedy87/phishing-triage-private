"""Public (visitor) mode: consent, private links, rate limit, deletion, expiry."""
import io, os, sys, tempfile, unittest
from pathlib import Path
os.environ["TRIAGE_DNS"] = "0"
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import app as appmod  # noqa: E402

SAMPLE = (ROOT / "samples" / "phishing_credential_harvest.eml").read_bytes()


class TestPublic(unittest.TestCase):
    def setUp(self):
        self._old = (appmod.PUBLIC_MODE, appmod.RATE_LIMIT, appmod.pipeline.id_hex_len)
        appmod.PUBLIC_MODE, appmod.RATE_LIMIT, appmod.pipeline.id_hex_len = True, 3, 24
        appmod._hits.clear()
        self.c = appmod.app.test_client()

    def tearDown(self):
        appmod.PUBLIC_MODE, appmod.RATE_LIMIT, appmod.pipeline.id_hex_len = self._old

    def _up(self, consent=True):
        data = {"email_file": (io.BytesIO(SAMPLE), "x.eml")}
        if consent:
            data["consent"] = "1"
        return self.c.post("/analyze", data=data, content_type="multipart/form-data")

    def test_requires_consent(self):
        r = self._up(consent=False)
        self.assertEqual(r.status_code, 302)
        self.assertNotIn("/analysis/", r.headers["Location"])

    def test_private_link_no_listing_delete(self):
        r = self._up()
        loc = r.headers["Location"]
        cid = loc.rsplit("/", 1)[1]
        self.assertEqual(len(cid), len("TRIAGE-") + 24)
        self.assertEqual(self.c.get(loc).status_code, 200)
        self.assertNotIn(cid, self.c.get("/").get_data(as_text=True))
        self.c.post(f"/analysis/{cid}/delete")
        self.assertEqual(self.c.get(f"/api/analysis/{cid}").status_code, 404)

    def test_rate_limit(self):
        for _ in range(3):
            self.assertIn("/analysis/", self._up().headers["Location"])
        self.assertNotIn("/analysis/", self._up().headers["Location"])

    def test_expiry(self):
        cid = self._up().headers["Location"].rsplit("/", 1)[1]
        self.assertGreaterEqual(appmod.pipeline.purge_older_than(-5), 1)
        self.assertEqual(self.c.get(f"/api/analysis/{cid}").status_code, 404)

    def test_healthz(self):
        self.assertEqual(self.c.get("/healthz").data, b"ok")


if __name__ == "__main__":
    unittest.main()
