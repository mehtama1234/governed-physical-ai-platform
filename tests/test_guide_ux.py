"""House-style UX: live gateway preview, live OIF-v1 conformance endpoint, static UX serving, browser smoke test."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from gpai.server import create_control_plane_server

REPO_ROOT = Path(__file__).resolve().parents[1]
SITE_DIR = REPO_ROOT / "site"


def _http(url: str, *, method: str = "GET", payload: dict | None = None) -> tuple[int, bytes, str]:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = Request(url, data=data, headers=headers, method=method)
    try:
        with urlopen(req, timeout=10) as resp:
            return resp.status, resp.read(), resp.headers.get("Content-Type", "")
    except HTTPError as err:
        return err.code, err.read(), err.headers.get("Content-Type", "")


class _ServerCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.server = create_control_plane_server(
            port=0, ledger_path=Path(self._tmp.name) / "ledger.jsonl", site_dir=SITE_DIR
        )
        self.base = self.server.base_url

    def tearDown(self) -> None:
        self.server.close()
        self._tmp.cleanup()


class TestS2SBackend(_ServerCase):
    def test_gateway_preview_fresh_accepts_and_stale_falls_back(self) -> None:
        code, body, _ = _http(self.base + "/api/v1/gateway/evaluate", method="POST", payload={"observation": "fresh"})
        self.assertEqual(code, 200)
        fresh = json.loads(body)
        self.assertEqual(fresh["decision"]["status"], "accepted")
        self.assertEqual(fresh["decision"]["reason"], "accepted")
        self.assertIs(fresh["physical_execution_authorized"], False)
        low, high = fresh["config"]["action_low"], fresh["config"]["action_high"]
        self.assertTrue(all(low <= v <= high for v in fresh["proposal"]["filtered_action"]))

        code, body, _ = _http(self.base + "/api/v1/gateway/evaluate", method="POST", payload={"observation": "stale"})
        self.assertEqual(code, 200)
        stale = json.loads(body)
        self.assertEqual(stale["decision"]["status"], "fallback")
        self.assertEqual(stale["decision"]["reason"], "stale_observation")
        self.assertEqual(stale["decision"]["action"], [stale["config"]["fallback_action"]])
        self.assertGreater(stale["observation_age_ms"], stale["config"]["freshness_limit_ms"])

    def test_gateway_preview_rejects_unknown_observation_and_does_not_step_runtime(self) -> None:
        code, _, _ = _http(self.base + "/api/v1/gateway/evaluate", method="POST", payload={"observation": "late"})
        self.assertEqual(code, 400)
        self.assertEqual(self.server.runtime.ledger.verify(), 0)

    def test_conformance_endpoint_matches_every_expected_verdict(self) -> None:
        code, body, _ = _http(self.base + "/api/v1/oif/conformance")
        self.assertEqual(code, 200)
        data = json.loads(body)
        self.assertEqual(len(data["cases"]), 12)
        self.assertTrue(all(c["matches_expected"] for c in data["cases"]))
        forged = next(c for c in data["cases"] if c["bundle"] == "05_forged_signature.tar.gz")
        self.assertFalse(forged["verified"])
        self.assertIn("invalid_ed25519_manifest_signature", forged["reasons"])

    def test_conformance_endpoint_503_without_corpus(self) -> None:
        self.server.conformance_dir = Path(self._tmp.name) / "missing"
        code, body, _ = _http(self.base + "/api/v1/oif/conformance")
        self.assertEqual(code, 503)
        self.assertEqual(json.loads(body)["error"], "conformance_corpus_unavailable")

    def test_guide_static_serving_self_hosted_and_traversal_safe(self) -> None:
        code, body, ctype = _http(self.base + "/guide/")
        self.assertEqual(code, 200)
        self.assertIn("text/html", ctype)
        html = body.decode("utf-8")
        self.assertNotIn("fonts.googleapis.com", html)
        self.assertNotRegex(html.split("<body>")[0], r"(src|href)=\"https://")
        code, _, ctype = _http(self.base + "/guide/fonts/fraunces-latin-400-normal.woff2")
        self.assertEqual((code, ctype), (200, "font/woff2"))
        for bad in ("/guide/../index.html", "/guide/%2e%2e/index.html", "/guide/fonts/../../index.html", "/guide/missing.html"):
            code, _, _ = _http(self.base + bad)
            self.assertEqual(code, 404, bad)


def _playwright_available() -> bool:
    try:
        import playwright.sync_api  # noqa: F401
    except ImportError:
        return False
    return True


@unittest.skipUnless(_playwright_available(), "playwright (python) not installed")
class TestS2SBrowserSmoke(_ServerCase):
    """Each page loads with 0 console errors; the inspector shows empty, loading, error and populated states."""

    def test_pages_and_inspector_states(self) -> None:
        from playwright.sync_api import sync_playwright

        exe = os.environ.get("GPAI_CHROMIUM") or ("/opt/pw-browsers/chromium" if Path("/opt/pw-browsers/chromium").exists() else None)
        url = self.base + "/guide/"
        with sync_playwright() as pw:
            try:
                browser = pw.chromium.launch(**({"executable_path": exe} if exe else {}))
            except Exception as exc:  # browser binary not installed
                self.skipTest(f"chromium unavailable: {exc}")
            page = browser.new_page(viewport={"width": 1440, "height": 900})
            errors: list[str] = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.on("console", lambda m: m.type == "error" and errors.append(m.text))

            for route in ("home", "how", "evidence", "app", "slides", "test", "missing-page"):
                page.goto(f"{url}#{route}")
                page.wait_for_timeout(300)
                visible = page.evaluate(
                    "() => [...document.querySelectorAll('section.page')].filter(s => !s.hidden).map(s => s.dataset.route)"
                )
                self.assertEqual(visible, [route if route != "missing-page" else "404"])

            page.goto(url + "#home")
            page.wait_for_function("() => /accepted/.test(document.getElementById('readout').textContent)")
            page.click("#tStale")
            page.wait_for_function("() => /stale_observation/.test(document.getElementById('readout').textContent)")

            page.goto(url + "#app")
            self.assertIn("No corpus run yet", page.text_content("#appbody"))  # empty

            def slow(route):  # hold the request so the loading state is observable
                page.wait_for_timeout(800)
                route.continue_()

            page.route("**/api/v1/oif/conformance", slow)
            page.click("#loadSample")
            page.wait_for_selector("#appbody .skel i")  # loading
            page.wait_for_function("() => /12\\/12/.test(document.getElementById('appbody').textContent)")  # populated
            page.unroute("**/api/v1/oif/conformance")

            page.route("**/api/v1/oif/conformance", lambda r: r.abort())
            page.click("#clear")
            page.click("#loadSample")
            page.wait_for_selector("#retry")  # error
            page.unroute("**/api/v1/oif/conformance")
            page.click("#retry")
            page.wait_for_function("() => /05_forged_signature/.test(document.getElementById('appbody').textContent)")

            browser.close()
        real_errors = [e for e in errors if "net::ERR_FAILED" not in e]  # the deliberately aborted request
        self.assertEqual(real_errors, [])


if __name__ == "__main__":
    unittest.main()
