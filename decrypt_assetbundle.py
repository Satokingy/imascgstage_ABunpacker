#!/usr/bin/env python3
Drop files or the cache folder onto this .py.

from __future__ import annotations

import argparse
import hashlib
import sqlite3
import struct
import sys
from pathlib import Path

MAGIC = 100
HEADER_SIZE = 16
UNITYFS = b"UnityFS"


def sha1_hex(name: str) -> str:
    return hashlib.sha1(name.encode("utf-8")).hexdigest()


def parse_header(data: bytes) -> tuple[int, int, int, int]:
    if len(data) < HEADER_SIZE:
        raise ValueError(f"file too short ({len(data)} bytes)")
    return struct.unpack_from("<IIII", data, 0)


def lz4_decompress(payload: bytes, uncompressed: int) -> bytes:
    try:
        import lz4.block
    except ImportError as exc:
        raise SystemExit("lz4 is required: pip install lz4") from exc
    return lz4.block.decompress(payload, uncompressed_size=uncompressed)


def unwrap(data: bytes) -> bytes:
    if data.startswith(UNITYFS):
        return data
    if data.startswith(b"SQLite format 3"):
        raise ValueError("SQLite database, not an AssetBundle")
    magic, uncomp, comp, flag = parse_header(data)
    if magic != MAGIC:
        raise ValueError(f"unknown header magic={magic} (expected {MAGIC})")
    payload = data[HEADER_SIZE:]
    if flag == 0:
        return payload[:uncomp]
    if len(payload) < comp:
        raise ValueError(f"truncated payload: have {len(payload)}, header says {comp}")
    return lz4_decompress(payload[:comp], uncomp)


def load_name_map(manifest_path: Path) -> dict[str, str]:
    con = sqlite3.connect(f"file:{manifest_path.as_posix()}?mode=ro", uri=True)
    try:
        rows = con.execute("SELECT name FROM manifests").fetchall()
    finally:
        con.close()
    mapping: dict[str, str] = {}
    for (name,) in rows:
        base = Path(name).name
        mapping[sha1_hex(base)] = base
        mapping[sha1_hex(name)] = name.replace("/", "_")
    return mapping


def find_manifest(hints: list[Path]) -> Path | None:
    seen: set[Path] = set()
    candidates: list[Path] = []
    for hint in hints:
        hint = hint.resolve()
        parents = [hint] + list(hint.parents)
        for parent in parents:
            if parent in seen:
                continue
            seen.add(parent)
            man = parent / "manifest"
            if man.is_dir():
                candidates.extend(p for p in man.iterdir() if p.is_file())
            if parent.name == "manifest" and hint.is_file():
                candidates.append(hint)
    best: Path | None = None
    best_size = -1
    for path in candidates:
        try:
            with path.open("rb") as f:
                if f.read(16) != b"SQLite format 3\x00":
                    continue
            size = path.stat().st_size
        except OSError:
            continue
        if size > best_size:
            best = path
            best_size = size
    return best


def decrypt_aes_rj256(data: bytes, udid: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.padding import PKCS7

    if len(data) < 32:
        raise ValueError("too short for CryptAES blob")
    key = data[-32:]
    body = data[:-32]
    iv = bytes.fromhex(udid.replace("-", ""))
    if len(iv) != 16:
        raise ValueError(f"UDID hex must be 16 bytes, got {len(iv)}")
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(body) + decryptor.finalize()
    unpadder = PKCS7(128).unpadder()
    plain = unpadder.update(padded) + unpadder.finalize()
    orig_len = struct.unpack_from("<I", plain, 0)[0]
    return plain[4 : 4 + orig_len]


def process_file(
    src: Path,
    dst: Path,
    name_map: dict[str, str] | None,
    aes_udid: str | None,
) -> tuple[Path, int]:
    data = src.read_bytes()
    if aes_udid:
        out = decrypt_aes_rj256(data, aes_udid)
    else:
        out = unwrap(data)
    if not out.startswith(UNITYFS):
        raise ValueError(f"decompressed data is not UnityFS (starts {out[:16]!r})")
    out_name = src.name
    if name_map and src.name in name_map:
        out_name = name_map[src.name]
        if not out_name.lower().endswith(".unity3d"):
            out_name += ".unity3d"
    elif not out_name.lower().endswith(".unity3d"):
        out_name += ".unity3d"
    dst.mkdir(parents=True, exist_ok=True)
    out_path = dst / out_name
    out_path.write_bytes(out)
    return out_path, len(out)


def collect_files(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for path in paths:
        if path.is_file():
            files.append(path)
        elif path.is_dir():
            files.extend(p for p in path.iterdir() if p.is_file())
    files.sort()
    return files


def default_out_dir(inputs: list[Path]) -> Path:
    first = inputs[0].resolve()
    if first.is_dir():
        return first.parent / (first.name + "_decoded")
    if len(inputs) == 1 and inputs[0].is_file():
        parent = inputs[0].resolve().parent
        if parent.name.lower() == "a":
            return parent.parent / "a_decoded"
        return parent / "decoded_ab"
    parent = inputs[0].resolve().parent
    return parent / "decoded_ab"


def pause() -> None:
    if sys.stdin and sys.stdin.isatty():
        input("Enter で閉じる...")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Drop cache files/folders onto this script, or pass paths as arguments."
    )
    parser.add_argument(
        "src",
        nargs="*",
        type=Path,
        help="cache file(s) or directory (usually persistentDataPath/a)",
    )
    parser.add_argument(
        "-o",
        "--out",
        type=Path,
        help="output directory (default: next to dropped path as *_decoded)",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        help="manifest SQLite to restore original .unity3d names",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=0,
        help="stop after N successful files (0 = all)",
    )
    parser.add_argument(
        "--aes-udid",
        help="force Cute.CryptAES.DecryptRJ256 using this UDID (not needed for /a cache)",
    )
    parser.add_argument(
        "--no-pause",
        action="store_true",
        help="do not wait for Enter at the end",
    )
    return parser.parse_args(argv)


def run(args: argparse.Namespace) -> int:
    if not args.src:
        print("使い方:")
        print("  この .py に a フォルダ、または中のファイルをドラッグ＆ドロップ")
        print("  または: python decrypt_assetbundle.py <path> [-o outdir] [--manifest manifest.db]")
        return 1

    missing = [p for p in args.src if not p.exists()]
    if missing:
        for path in missing:
            print(f"not found: {path}", file=sys.stderr)
        return 1

    files = collect_files(args.src)
    if not files:
        print("対象ファイルがありません", file=sys.stderr)
        return 1

    out_dir = args.out or default_out_dir(args.src)
    manifest = args.manifest or find_manifest(list(args.src) + [out_dir])
    name_map = load_name_map(manifest) if manifest else None

    print(f"input files: {len(files)}")
    print(f"output: {out_dir}")
    if manifest:
        print(f"manifest: {manifest} ({len(name_map or {})} names)")
    else:
        print("manifest: (not found, keep SHA1 filenames)")

    ok = 0
    skipped = 0
    failed = 0
    for path in files:
        try:
            head = path.read_bytes()[:16]
        except OSError as exc:
            failed += 1
            print(f"ERR {path.name}: {exc}", file=sys.stderr)
            continue
        if head.startswith(b"SQLite format 3"):
            skipped += 1
            continue
        try:
            out_path, size = process_file(path, out_dir, name_map, args.aes_udid)
            ok += 1
            print(f"OK  {path.name} -> {out_path.name}  {size} bytes")
            if args.limit and ok >= args.limit:
                break
        except Exception as exc:
            failed += 1
            print(f"ERR {path.name}: {exc}", file=sys.stderr)

    print(f"done ok={ok} skipped={skipped} failed={failed} out={out_dir}")
    return 0 if failed == 0 else 2


def main() -> int:
    args = parse_args(sys.argv[1:])
    try:
        return run(args)
    except SystemExit:
        raise
    except Exception as exc:
        print(f"fatal: {exc}", file=sys.stderr)
        return 1
    finally:
        if not args.no_pause:
            pause()


if __name__ == "__main__":
    raise SystemExit(main())
