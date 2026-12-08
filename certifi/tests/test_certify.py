import hashlib
import os
import ssl
import unittest

import certifi

# Roots distrusted by Mozilla (CVE-2023-37920), keyed by SHA-256 fingerprint.
DISTRUSTED_ROOTS = {
    "b0bfd52bb0d7d9bd92bf5d4dc13da255c02c542f378365ea893911f55e55f23c":
        "E-Tugra Certification Authority",
    "ef66b0b10a3cdb9f2e3648c76bd2af18ead2bfe6f117655e28c4060da1a3f4c2":
        "E-Tugra Global Root CA RSA v3",
    "873f4685fa7f563625252e6d36bcd7f16fc24951f264e47e1b954f4908cdca13":
        "E-Tugra Global Root CA ECC v3",
    # Distrusted by Mozilla (CVE-2024-39689).
    "9a296a5182d1d451a2e37f439b74daafa267523329f90f9a0d2007c334e23c9a":
        "GLOBALTRUST 2020",
    # Removed from the bundle (CVE-2026-144304).
    "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b":
        "emSign ECC Root CA - G3",
}


class TestCertifi(unittest.TestCase):
    def test_cabundle_exists(self) -> None:
        assert os.path.exists(certifi.where())

    def test_read_contents(self) -> None:
        content = certifi.contents()
        assert "-----BEGIN CERTIFICATE-----" in content

    def test_py_typed_exists(self) -> None:
        assert os.path.exists(
            os.path.join(os.path.dirname(certifi.__file__), 'py.typed')
        )

    def test_distrusted_roots_not_labelled(self) -> None:
        content = certifi.contents()
        found = sorted(
            name for name in DISTRUSTED_ROOTS.values()
            if '# Label: "%s"' % name in content
        )
        assert found == [], found

    def test_distrusted_roots_not_trusted(self) -> None:
        context = ssl.create_default_context(cafile=certifi.where())
        trusted = context.get_ca_certs(binary_form=True)
        assert trusted
        fingerprints = {hashlib.sha256(der).hexdigest() for der in trusted}
        found = sorted(
            name for fingerprint, name in DISTRUSTED_ROOTS.items()
            if fingerprint in fingerprints
        )
        assert found == [], found
