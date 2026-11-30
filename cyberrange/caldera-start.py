import os
import sys
from pathlib import Path

import yaml

sys.path.insert(0, os.getcwd())

from app.utility.config_generator import make_secure_config

config_path = Path("/range/state/local.yml")
if not config_path.exists():
    config = make_secure_config()
    config["app.contact.http"] = "http://caldera:8888"
    config["plugins"] = [plugin for plugin in config["plugins"] if plugin != "atomic"]
    fd = os.open(config_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as config_file:
        yaml.safe_dump(config, config_file)

Path("conf/local.yml").write_bytes(config_path.read_bytes())
os.execvp("python3", ["python3", "server.py"])
