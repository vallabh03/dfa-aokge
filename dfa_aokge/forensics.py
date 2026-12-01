"""
Evidence collection helpers (Section III-E: evidence from hosts, logs,
browsers, memory ...).  Locally the sources are directories and a snapshot of
the running system; everything is packaged into a tar archive with a signed
manifest so that the package itself can be stored as a single evidence item.
"""
from __future__ import annotations

import io
import json
import os
import platform
import sys
import tarfile
import time
from typing import Any, Dict, List, Optional

from .utils import sha256_file, sha256_hex


def system_snapshot() -> Dict[str, Any]:
    """Volatile information worth preserving at collection time."""
    return {
        "collected_at": int(time.time()),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": sys.version.split()[0],
        "cwd": os.getcwd(),
        "process_id": os.getpid(),
        "environment_variable_count": len(os.environ),
    }


def collect_directory(source_dir: str, out_path: str, max_file_bytes: Optional[int] = None,
                      collector: str = "unknown") -> Dict[str, Any]:
    """Package ``source_dir`` into ``out_path`` (tar) and return its manifest."""
    if not os.path.isdir(source_dir):
        raise FileNotFoundError(source_dir)
    files: List[Dict[str, Any]] = []
    for base, _dirs, names in os.walk(source_dir):
        for name in sorted(names):
            full = os.path.join(base, name)
            size = os.path.getsize(full)
            if max_file_bytes is not None and size > max_file_bytes:
                continue
            files.append({"path": os.path.relpath(full, source_dir).replace(os.sep, "/"),
                          "size": size, "sha256": sha256_file(full),
                          "modified": int(os.path.getmtime(full))})
    manifest = {"source": os.path.abspath(source_dir), "collector": collector,
                "snapshot": system_snapshot(), "files": files,
                "file_count": len(files), "total_bytes": sum(f["size"] for f in files)}
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
    manifest["manifest_sha256"] = sha256_hex(manifest_bytes)

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with tarfile.open(out_path, "w") as tar:
        info = tarfile.TarInfo("MANIFEST.json")
        info.size = len(manifest_bytes)
        info.mtime = int(time.time())
        tar.addfile(info, io.BytesIO(manifest_bytes))
        for f in files:
            tar.add(os.path.join(source_dir, f["path"]), arcname="data/" + f["path"])
    manifest["package"] = os.path.abspath(out_path)
    manifest["package_sha256"] = sha256_file(out_path)
    return manifest
