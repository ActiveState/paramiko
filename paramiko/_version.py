__version_info__ = (2, 12, 0)
# ActiveState security post-release (PEP 440 .postN). The numeric identity is
# unchanged from upstream 2.12.0; .post1 carries the CVE-2023-48795 (Terrapin)
# and CVE-2026-44405 (SHA-1 RSA) backports.
__version__ = ".".join(map(str, __version_info__)) + ".post1"
