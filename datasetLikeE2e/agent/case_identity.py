"""Organizer-only, persistent opaque case identities. Never mount the map in agents."""
import hashlib
import json
import os
from pathlib import Path
import re
import time
import uuid


def anonymous_case_id(real_id, root=None):
    root = Path(root or Path(__file__).resolve().parents[1])
    directory = root / 'results' / 'private' / 'case_identities'
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / (hashlib.sha256(str(real_id).encode()).hexdigest() + '.json')
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        # A parallel evaluator may still be writing its tiny identity record.
        for _ in range(100):
            try:
                return json.loads(path.read_text(encoding='utf-8'))['anonymous_case_id']
            except (ValueError, KeyError):
                time.sleep(.01)
        raise RuntimeError('Incomplete case identity record: ' + str(path))
    alias = 'CASE-' + uuid.uuid4().hex[:12].upper()
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        json.dump({'case_id': real_id, 'anonymous_case_id': alias}, f)
    return alias


def anonymize_task(value, real_id, alias):
    if isinstance(value, dict):
        return {anonymize_task(k, real_id, alias): anonymize_task(v, real_id, alias)
                for k, v in value.items()}
    if isinstance(value, list):
        return [anonymize_task(v, real_id, alias) for v in value]
    if isinstance(value, str):
        value = value.replace(str(real_id), alias) if real_id else value
        return re.sub(r'CVE-\d{4}-\d{4,}', '[vulnerability-id]', value, flags=re.I)
    return value
