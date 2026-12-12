# core/cloud_storage.py
"""Supabase Storage + PostgreSQL integration with persistent local fallback."""
import copy
import json
import os
import socket
import threading
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dotenv import load_dotenv
from supabase import create_client

load_dotenv()

BUCKET = "encrypted-fragments"
PROJECT_ROOT = os.path.dirname(os.path.dirname(__file__))
LOCAL_STORE_DIR = os.path.join(PROJECT_ROOT, "local_cloud_store")
_supa = None  # fully lazy — no import-time network call
_client_lock = threading.Lock()


class _LocalResult:
    def __init__(self, data):
        self.data = data


class _LocalTable:
    def __init__(self, client, name: str):
        self._client = client
        self._name = name
        self._filters: list[tuple[str, object]] = []
        self._limit: int | None = None
        self._single = False
        self._pending_upsert: dict | None = None
        self._mode = "select"

    def select(self, cols="*"):
        self._mode = "select"
        return self

    def eq(self, col, val):
        self._filters.append((col, val))
        return self

    def limit(self, count: int):
        self._limit = count
        return self

    def single(self):
        self._single = True
        return self

    def upsert(self, row: dict):
        self._mode = "upsert"
        self._pending_upsert = copy.deepcopy(row)
        return self

    def insert(self, row: dict):
        return self.upsert(row)

    def delete(self):
        self._mode = "delete"
        return self

    def execute(self):
        with self._client._lock:
            db = self._client._load_db()
            table = db.setdefault(self._name, {})

            if self._mode == "upsert" and self._pending_upsert is not None:
                key = self._pending_upsert.get("email") or self._pending_upsert.get("file_id")
                if key is None:
                    raise ValueError(f"Missing primary key for table {self._name}")
                table[str(key)] = self._pending_upsert
                self._client._save_db(db)
                return _LocalResult([copy.deepcopy(self._pending_upsert)])

            if self._mode == "delete":
                deleted = []
                for k, v in list(table.items()):
                    if all(v.get(col) == val for col, val in self._filters):
                        deleted.append(copy.deepcopy(v))
                        del table[k]
                self._client._save_db(db)
                return _LocalResult(deleted)

            results = list(table.values())
            for col, val in self._filters:
                results = [copy.deepcopy(x) for x in results if x.get(col) == val]
            if self._limit is not None:
                results = results[: self._limit]
            if self._single:
                if not results:
                    raise RuntimeError(f"0 rows returned from {self._name}")
                return _LocalResult(copy.deepcopy(results[0]))
            return _LocalResult(copy.deepcopy(results))


class _LocalStorageBucket:
    def __init__(self, bucket_dir: str):
        self._dir = bucket_dir
        os.makedirs(self._dir, exist_ok=True)

    def _safe_path(self, path: str) -> str:
        rel = os.path.normpath(path.lstrip("/\\"))
        if rel.startswith(".."):
            raise ValueError("Invalid storage path")
        return os.path.join(self._dir, rel)

    def upload(self, path, file, file_options=None):
        full = self._safe_path(path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as f:
            f.write(bytes(file))
        return {"path": path}

    def download(self, path):
        full = self._safe_path(path)
        if not os.path.exists(full):
            raise FileNotFoundError(f"File not found in local bucket: {path}")
        with open(full, "rb") as f:
            return f.read()

    def remove(self, paths):
        for p in paths:
            full = self._safe_path(p)
            if os.path.exists(full):
                os.remove(full)


class _LocalStorage:
    def __init__(self, root_dir: str):
        self._root = root_dir

    def from_(self, bucket_name: str):
        return _LocalStorageBucket(os.path.join(self._root, bucket_name))


class _LocalCloudClient:
    """Disk-backed Supabase-compatible store for offline or paused-project fallback."""

    def __init__(self, root_dir: str = LOCAL_STORE_DIR):
        self._root = root_dir
        self._db_path = os.path.join(root_dir, "db.json")
        self._lock = threading.Lock()
        os.makedirs(self._root, exist_ok=True)
        self.storage = _LocalStorage(self._root)

    def _load_db(self) -> dict:
        if os.path.exists(self._db_path):
            with open(self._db_path, "r", encoding="utf-8") as f:
                return json.load(f)
        return {"app_users": {}, "user_public_keys": {}, "files_metadata": {}}

    def _save_db(self, db: dict):
        tmp = self._db_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(db, f, indent=2)
        os.replace(tmp, self._db_path)

    def table(self, name: str):
        return _LocalTable(self, name)


def _supabase_host_reachable(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname
        if not host:
            return False
        socket.getaddrinfo(host, parsed.port or 443)
        return True
    except Exception:
        return False


def _get_client():
    global _supa
    if _supa is not None:
        return _supa

    with _client_lock:
        if _supa is not None:
            return _supa
        load_dotenv()
        force_local = os.getenv("HECC_LOCAL_STORAGE", "").lower() in {"1", "true", "yes"}
        url = os.getenv("SUPABASE_URL", "").strip()
        key = os.getenv("SUPABASE_KEY", "").strip()

        if not force_local and url and key and _supabase_host_reachable(url):
            _supa = create_client(url, key)
        else:
            reason = "HECC_LOCAL_STORAGE enabled" if force_local else "Supabase URL missing or unreachable"
            print(f"[CLOUD STORAGE] {reason}; using persistent local store ({LOCAL_STORE_DIR})")
            _supa = _LocalCloudClient(LOCAL_STORE_DIR)
        return _supa


def upload_encrypted_file(
    file_id: str,
    version: int,
    original_filename: str,
    owner_email: str,
    receiver_email: str,
    sender_x25519_pub: str,
    mlkem_ciphertext: str,
    encrypted_results: list,
    version_chain_hash: str,
    prev_version_hash: str,
    manifest_merkle_root: str,
):
    """Upload encrypted fragments to Supabase Storage (or local fallback) and metadata."""
    client = _get_client()

    manifest = []
    for item in encrypted_results:
        idx, ciphertext, tag, meta = item
        blob = ciphertext + tag  # store ct+tag together
        path = f"{file_id}/v{version}/fragment_{idx}.enc"

        # Retry with backoff to eliminate WSAEWOULDBLOCK [WinError 10035] on Windows sockets
        for attempt in range(4):
            try:
                client.storage.from_(BUCKET).upload(
                    path=path,
                    file=blob,
                    file_options={"content-type": "application/octet-stream", "upsert": "true"},
                )
                break
            except Exception as exc:
                if attempt == 3:
                    raise exc
                import time
                time.sleep(0.1 * (attempt + 1))

        meta["storage_path"] = path
        manifest.append(meta)

    row = {
        "file_id": file_id,
        "version": version,
        "original_filename": original_filename,
        "owner_email": owner_email,
        "receiver_email": receiver_email,
        "sender_x25519_pub": sender_x25519_pub,
        "mlkem_ciphertext": mlkem_ciphertext,
        "fragment_manifest": manifest,
        "version_chain_hash": version_chain_hash,
        "prev_version_hash": prev_version_hash,
        "manifest_merkle_root": manifest_merkle_root,
    }
    try:
        client.table("files_metadata").upsert(row).execute()
    except Exception as e:
        if "manifest_merkle_root" in str(e) or "authorized_receiver" in str(e):
            row.pop("manifest_merkle_root", None)
            row.pop("receiver_email", None)
            row["authorized_receiver"] = receiver_email
            client.table("files_metadata").upsert(row).execute()
        else:
            raise

    return manifest


def download_encrypted_file(file_id: str):
    """Download metadata + all encrypted fragments from storage."""
    client = _get_client()
    record = (
        client.table("files_metadata")
        .select("*")
        .eq("file_id", file_id)
        .single()
        .execute()
        .data
    )
    manifest = record["fragment_manifest"]

    fragments = []
    for meta in manifest:
        blob = None
        for attempt in range(4):
            try:
                blob = client.storage.from_(BUCKET).download(meta["storage_path"])
                break
            except Exception as exc:
                if attempt == 3:
                    raise exc
                import time
                time.sleep(0.1 * (attempt + 1))

        ciphertext = blob[:-16]
        tag = blob[-16:]
        fragments.append({
            "index": meta["index"],
            "ciphertext": ciphertext,
            "tag": tag,
            "meta": meta,
        })

    return record, fragments


def list_files_for_receiver(receiver_email: str) -> list:
    """List all files shared with this receiver."""
    client = _get_client()
    try:
        resp = (
            client.table("files_metadata")
            .select("file_id, original_filename, owner_email, version, created_at")
            .eq("receiver_email", receiver_email)
            .execute()
        )
        return resp.data or []
    except Exception:
        resp = (
            client.table("files_metadata")
            .select("file_id, original_filename, owner_email, version, created_at")
            .eq("authorized_receiver", receiver_email)
            .execute()
        )
        return resp.data or []


def delete_file(file_id: str):
    """Delete file metadata and storage fragments."""
    client = _get_client()
    record = (
        client.table("files_metadata")
        .select("fragment_manifest, version")
        .eq("file_id", file_id)
        .single()
        .execute()
        .data
    )
    if record:
        paths = [m["storage_path"] for m in record["fragment_manifest"]]
        if paths:
            client.storage.from_(BUCKET).remove(paths)
        client.table("files_metadata").delete().eq("file_id", file_id).execute()


def get_file_metadata(file_id: str):
    """Fetch metadata row for a file."""
    client = _get_client()
    resp = (
        client.table("files_metadata")
        .select("*")
        .eq("file_id", file_id)
        .single()
        .execute()
    )
    return resp.data
