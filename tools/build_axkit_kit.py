#!/usr/bin/env python3
"""Stage AxKit's CVE-2026-99490 plugin kit from the official VivoRoot APK.

Why not commit the binaries here: keep git history free of third-party ELF payloads
and verify provenance against the published release APK digest.

Usage:
  python3 tools/build_axkit_kit.py VivoRoot-v3.12.0.apk [out_dir]

Produces `<out_dir>/p99490/{tools,work,MANIFEST.sha256}` matching `axkit-tools/ksu.sh`.
"""
import hashlib
import pathlib
import sys
import zipfile

VIVO_APK_SHA256 = "151041ce04bda5d4edaf57e93d1cbbe44e4993c77412b3b786c8165f47110539"

FILE_SHA256 = {
    "tools/harness": "60b4951426bc62e8329e127d479393b1f2090a8539b79de5362cdf86fa3e0227",
    "tools/bindko": "96bdd67ff5c39ba03ae8df03d7882164034aa70dfae83954563236f2ebf548b4",
    "work/bind_table.txt": "42217e850b7b905f1bdd46a4e76b032faee46b773deb92695d14f5e62378667c",
    "work/p99490.txt": "45b192ba0c6f69dc816cdc4b216474aa2102a091508e9b79d7afa5410c12a746",
    "work/chain.env": "be4472402c0c7c7c47b96e40dc6a51a820cd330cbbd4abbb186b87bbe85b5dfc",
    "work/precheck.sh": "dd8adbc74fecf4a9fa142fda90ceec5451e732957e1a4bc3ce1d25beed86f196",
    "work/ko_probe.sh": "6bd5bfa266ebc43a306bd92dc65c5ccf513f8b7b35ed200ff8804d163117388b",
    "work/pkl_gen.sh": "c7e3908c86f18a454a1edb5b3fa9fdc745c95904df0c1bd52b2239703d852f87",
    "work/race_common.sh": "1c459fe398ec8623a090efee16919668312f48417abdc68db1476f07487b4ba6",
    "work/race_a.sh": "e8fd0f37ea561f595b1aca8cb5620961ebd03a6c62d97cac0afcb013e066ebc9",
    "work/race_b.sh": "d5f6c917b5e53118dfe884b5577c4b5ddf309abd9ba2d29c3bacceea294793cf",
    "work/run_chain.sh": "4730f64215372bd51e71a5fc0e8e14247482e5a0f0f401e0edd75cac0e4a063a",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    apk = pathlib.Path(sys.argv[1])
    out = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else "axkit-kit") / "p99490"
    actual_apk = sha256_bytes(apk.read_bytes())
    if actual_apk != VIVO_APK_SHA256:
        print(f"FATAL: VivoRoot APK sha256 mismatch: {actual_apk}", file=sys.stderr)
        return 1

    with zipfile.ZipFile(apk) as zf:
        for rel, expected in FILE_SHA256.items():
            arc = f"assets/p99490/{rel.split('/')[-1]}"
            try:
                data = zf.read(arc)
            except KeyError:
                print(f"FATAL: {arc} missing in APK", file=sys.stderr)
                return 1
            digest = sha256_bytes(data)
            if digest != expected:
                print(f"FATAL: {rel} sha256 mismatch: {digest} != {expected}", file=sys.stderr)
                return 1
            dest = out / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            dest.chmod(0o755 if rel.endswith((".sh", "harness", "bindko")) else 0o644)

    manifest = "".join(f"{h}  {rel}\n" for rel, h in FILE_SHA256.items())
    (out / "MANIFEST.sha256").write_text(manifest, encoding="utf-8")
    print(f"OK: staged {len(FILE_SHA256)} verified files into {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
