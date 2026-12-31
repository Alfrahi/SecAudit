"""Unit tests for bounded, DTD/entity-safe XML parsing helpers."""
from __future__ import annotations

import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "audit"))

from lib import common as C
from lib import dynamic as DYN
from lib import flowdroid_plugin as FD
from lib import gadget as G
from lib import static_crossplatform as SCP
from lib import static_manifest as SM


class TestSafeXmlParsing(unittest.TestCase):
    def test_valid_namespaced_xml_matches_elementtree(self):
        xml_text = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">'
            '<uses-permission android:name="android.permission.INTERNET"/>'
            '<application android:debuggable="true">'
            '<activity android:name=".MainActivity">hello &amp; world</activity>'
            '</application>'
            '</manifest>'
        )
        got = C.safe_xml_fromstring(xml_text)
        expected = ET.fromstring(xml_text)
        self.assertEqual(got.tag, expected.tag)
        self.assertEqual(got.attrib, expected.attrib)
        self.assertEqual(ET.tostring(got, encoding="unicode"), ET.tostring(expected, encoding="unicode"))

    def test_valid_xml_bytes_with_utf16_bom(self):
        xml_bytes = '<?xml version="1.0" encoding="utf-16"?><root a="1">ok</root>'.encode("utf-16")
        root = C.safe_xml_fromstring(xml_bytes)
        self.assertEqual(root.tag, "root")
        self.assertEqual(root.attrib, {"a": "1"})
        self.assertEqual(root.text, "ok")

    def test_rejects_doctype_declaration(self):
        payload = '<!DOCTYPE foo SYSTEM "http://example.invalid/dtd"><foo/>'
        with self.assertRaises(ValueError):
            C.safe_xml_fromstring(payload)

    def test_rejects_entity_expansion_payload(self):
        payload = (
            '<!DOCTYPE lolz ['
            '<!ENTITY lol "lol">'
            '<!ENTITY lol2 "&lol;&lol;&lol;">'
            ']>'
            '<lolz>&lol2;</lolz>'
        )
        with self.assertRaises(ValueError):
            C.safe_xml_fromstring(payload)

    def test_rejects_utf16_encoded_doctype(self):
        payload = '<?xml version="1.0" encoding="utf-16"?><!DOCTYPE x [<!ENTITY e "1">]><x>&e;</x>'.encode("utf-16")
        with self.assertRaises(ValueError):
            C.safe_xml_fromstring(payload)

    def test_rejects_oversized_string_and_bytes(self):
        payload = "<root>" + ("a" * 200) + "</root>"
        with self.assertRaises(ValueError):
            C.safe_xml_fromstring(payload, max_bytes=100)
        with self.assertRaises(ValueError):
            C.safe_xml_fromstring(payload.encode("utf-8"), max_bytes=100)
        # Multi-byte UTF-8: char length (47) <= max_bytes (60) < UTF-8 byte length (127).
        multibyte = "<r>" + ("\u4e2d" * 40) + "</r>"
        self.assertLessEqual(len(multibyte), 60)
        with self.assertRaises(ValueError):
            C.safe_xml_fromstring(multibyte, max_bytes=60)
        with self.assertRaises(ValueError):
            C.safe_xml_fromstring(bytearray(payload.encode("utf-8")), max_bytes=100)

    def test_resource_xml_reader_enforces_bound(self):
        from lib import static_scan_resources as SSR

        with tempfile.TemporaryDirectory() as td:
            ok = Path(td) / "ok.xml"
            ok.write_text("<resources/>", encoding="utf-8")
            self.assertEqual(SSR._read_xml_text_bounded(ok, max_bytes=32), "<resources/>")

            big = Path(td) / "big.xml"
            big.write_bytes(b"<r>" + b"x" * 64 + b"</r>")
            self.assertIsNone(SSR._read_xml_text_bounded(big, max_bytes=32))

    def test_safe_xml_parse_file_and_oversized_file(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "ok.xml"
            p.write_text('<root xmlns:a="urn:test" a:k="v"><child>text</child></root>', encoding="utf-8")
            tree = C.safe_xml_parse(p)
            self.assertEqual(tree.getroot().attrib, {"{urn:test}k": "v"})

            big = Path(td) / "big.xml"
            big.write_bytes(b"<r>" + b"x" * 512 + b"</r>")
            with self.assertRaises(ValueError):
                C.safe_xml_parse(big, max_bytes=100)

            dtd = Path(td) / "dtd.xml"
            dtd.write_text('<!DOCTYPE r [<!ENTITY x "boom">]><r>&x;</r>', encoding="utf-8")
            with self.assertRaises(ValueError):
                C.safe_xml_parse(dtd)

    def test_malformed_xml_raises_parse_error(self):
        with self.assertRaises(ET.ParseError):
            C.safe_xml_fromstring("<unclosed>")

    def test_consumers_reject_dtd_payloads(self):
        dtd = '<!DOCTYPE x [<!ENTITY e "1">]><x>&e;</x>'
        with self.assertRaises(ValueError):
            FD._load_xml_results(dtd)
        self.assertEqual(DYN._extract_safe_ui_targets(f"<hierarchy>{dtd}", "com.example"), [])
        self.assertIsNone(SCP._parse_xml_safely(dtd))

        with tempfile.TemporaryDirectory() as td:
            m = Path(td) / "AndroidManifest.xml"
            m.write_text(dtd, encoding="utf-8")
            self.assertTrue(SM.parse_manifest(m)["unparsed"])
            self.assertEqual(G._resolve_entry_class(m), ("", ""))
            self.assertFalse(G._patch_manifest_for_gadget(m))

    def test_safe_xml_parse_refuses_symlink_fifo_and_bounds_multibyte_str(self):
        import os

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "real.xml"
            target.write_text("<root/>", encoding="utf-8")
            link = root / "link.xml"
            link.symlink_to(target)
            with self.assertRaises(OSError):
                C.safe_xml_parse(link)

            if hasattr(os, "mkfifo"):
                fifo = root / "pipe.xml"
                os.mkfifo(fifo)
                with self.assertRaises(OSError):
                    C.safe_xml_parse(fifo)

        # 4-byte UTF-8 characters pass len(str) <= max_bytes yet exceed UTF-8 byte cap.
        emoji_xml = "<r>" + ("\U0001f600" * 30) + "</r>"
        self.assertLess(len(emoji_xml), 64)
        with self.assertRaises(ValueError):
            C.safe_xml_fromstring(emoji_xml, max_bytes=64)


if __name__ == "__main__":
    unittest.main()
