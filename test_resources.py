import hashlib
import io
import re
import unittest
from unittest.mock import Mock

import webui


class ResourceRoutesTest(unittest.TestCase):
    def setUp(self):
        self.client = webui.app.test_client()
        self.coordinator = Mock()
        webui._resource_coordinator = self.coordinator

    def tearDown(self):
        webui._resource_coordinator = None

    def test_status_returns_coordinator_snapshot(self):
        self.coordinator.resolve.return_value = {
            "state": "ready", "model": "iPhone11,2", "ios_version": "18.7.12",
            "progress": 100, "resources": [], "error": None,
        }
        response = self.client.get("/api/resources/status?model=iPhone11,2&ios=18.7.12")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["state"], "ready")
        self.coordinator.resolve.assert_called_once_with("iPhone11,2", "18.7.12", download=True)

    def test_invalid_model_is_rejected_without_provider_request(self):
        response = self.client.get("/api/resources/status?model=../../etc&ios=18.7.12")
        self.assertEqual(response.status_code, 400)
        self.coordinator.resolve.assert_not_called()

    def test_frontend_contains_status_only_resource_panel(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn('id="firmware-state"', html)
        self.assertIn('id="firmware-detail"', html)
        self.assertIn('id="firmware-progress"', html)
        self.assertIn("Official restore resource", html)
        response.close()

    def test_missing_parameters_return_400(self):
        response = self.client.get("/api/resources/status")
        self.assertEqual(response.status_code, 400)

from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlparse

from resources import OfficialAppleIPSWProvider, ResourceCoordinator, ResourceManager, ResourceSpec


class ResourceCompatibilityTest(unittest.TestCase):
    def test_requires_exact_model_and_ios_version(self):
        resource = ResourceSpec(
            resource_id="firmware-iphone11-2-17-3-1",
            kind="official-ipsw",
            model="iPhone11,2",
            ios_version="17.3.1",
            url="https://example.invalid/restore.ipsw",
            sha256="a" * 64,
        )

        self.assertTrue(resource.supports("iPhone11,2", "17.3.1"))
        self.assertFalse(resource.supports("iPhone11,6", "17.3.1"))
        self.assertFalse(resource.supports("iPhone11,2", "17.3.0"))

    def test_rejects_non_official_resource_kind(self):
        with self.assertRaisesRegex(ValueError, "official-ipsw"):
            ResourceSpec(
                resource_id="other",
                kind="ramdisk",
                model="iPhone11,2",
                ios_version="17.3.1",
                url="https://example.invalid/ramdisk.dmg",
                sha256="a" * 64,
            )


class OfficialProviderTest(unittest.TestCase):
    def test_catalog_maps_signed_firmware_to_exact_device_and_version(self):
        payload = {"firmwares": [{
            "version": "17.3.1",
            "url": "https://updates.apple.com/restore.ipsw",
            "sha256sum": "a" * 64,
            "signed": True,
        }]}
        provider = OfficialAppleIPSWProvider(fetch_json=lambda url: payload)
        matches = provider.find("iPhone11,2", "17.3.1")

        self.assertEqual(len(matches), 1)
        resource = matches[0]
        self.assertTrue(resource.supports("iPhone11,2", "17.3.1"))
        self.assertEqual(urlparse(resource.url).scheme, "https")
        self.assertEqual(len(resource.sha256), 64)
        self.assertTrue(resource.signed)

    def test_unsigned_firmware_is_not_offered(self):
        payload = {"firmwares": [{
            "version": "17.3.1", "url": "https://updates.cdn-apple.com/restore.ipsw",
            "sha256sum": "a" * 64, "signed": False,
        }]}
        provider = OfficialAppleIPSWProvider(fetch_json=lambda url: payload)
        self.assertEqual(provider.find("iPhone11,2", "17.3.1"), [])

    def test_unknown_device_returns_no_resources(self):
        provider = OfficialAppleIPSWProvider(fetch_json=lambda url: {"firmwares": []})
        self.assertEqual(provider.find("Unknown,1", "17.3.1"), [])


class ResourceManagerTest(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.payload = b"test official restore image"
        self.resource = ResourceSpec(
            resource_id="official-test",
            kind="official-ipsw",
            model="iPhone11,2",
            ios_version="17.3.1",
            url="https://updates.apple.com/restore.ipsw",
            sha256=hashlib.sha256(self.payload).hexdigest(),
        )
        self.manager = ResourceManager(Path(self.temp.name), chunk_size=8)

    def tearDown(self):
        self.temp.cleanup()

    def test_download_verifies_and_promotes_complete_cache_atomically(self):
        response = io.BytesIO(self.payload)
        response.headers = {"Content-Length": str(len(self.payload))}
        manager = ResourceManager(Path(self.temp.name), chunk_size=8,
                                  urlopen=lambda *args, **kwargs: response)
        manager.ensure(self.resource)
        status = manager.status(self.resource.resource_id)
        self.assertEqual(status["state"], "ready")
        self.assertEqual(status["progress"], 100)
        self.assertTrue(Path(status["path"]).is_file())
        self.assertFalse(list(Path(self.temp.name).glob("*.part")))

    def test_cached_file_is_reused_without_network(self):
        destination = Path(self.temp.name) / (hashlib.sha256(b"official-test").hexdigest() + ".ipsw")
        destination.write_bytes(self.payload)
        manager = ResourceManager(Path(self.temp.name),
                                  urlopen=lambda *args: self.fail("Network should not be used"))
        self.assertEqual(manager.status(self.resource)["state"], "ready")
        self.assertEqual(manager.status(self.resource)["path"], str(destination))

    def test_cached_file_is_verified_after_restart_without_network(self):
        destination = Path(self.temp.name) / (hashlib.sha256(b"official-test").hexdigest() + ".ipsw")
        destination.write_bytes(self.payload)
        manager = ResourceManager(Path(self.temp.name),
                                  urlopen=lambda *args: self.fail("Network should not be used"))
        self.assertEqual(manager.ensure(self.resource)["state"], "ready")

    def test_resume_sends_range_and_preserves_partial_file(self):
        partial = Path(self.temp.name) / (hashlib.sha256(b"official-test").hexdigest() + ".part")
        partial.write_bytes(self.payload[:10])
        captured = []
        class Response(io.BytesIO):
            def __init__(self, data):
                super().__init__(data)
                self.status = 206
                self.headers = {"Content-Length": str(len(data))}
        def opener(request, timeout):
            captured.append(request.headers.get("Range"))
            return Response(self.payload[10:])
        self.manager._urlopen = opener
        self.manager.ensure(self.resource)
        self.assertEqual(captured, ["bytes=10-"])
        self.assertEqual(self.manager.status(self.resource.resource_id)["state"], "ready")

    def test_checksum_mismatch_is_error_and_not_available(self):
        with self.assertRaisesRegex(ValueError, "checksum"):
            self.manager.ensure(self.resource, lambda destination: destination.write_bytes(b"corrupt"))

        self.assertEqual(self.manager.status(self.resource.resource_id)["state"], "error")
        self.assertFalse((Path(self.temp.name) / "official-test.ipsw").exists())


class ResourceCoordinatorTest(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        coordinator = ResourceCoordinator(
            OfficialAppleIPSWProvider(fetch_json=lambda url: {"firmwares": []}),
            ResourceManager(Path(self.temp.name)),
        )
        snapshot = coordinator.resolve("Unknown,1", "99.0", download=False)

        self.assertEqual(snapshot["state"], "unavailable")
        self.assertEqual(snapshot["resources"], [])
        self.assertIn("signed official IPSW", snapshot["error"])
        self.temp.cleanup()
