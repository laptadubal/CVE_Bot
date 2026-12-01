import json
import os
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent


def load_env():
    """Читает .env из корня проекта (секреты не хранятся в коде)."""
    p = ROOT / ".env"
    if not p.exists():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip())


def load_config():
    return json.loads((ROOT / "config.json").read_text(encoding="utf-8"))
