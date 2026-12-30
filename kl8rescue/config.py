"""Persistent configuration and work-directory layout.

Everything the tool writes lives under one work directory (default:
``<project>/work``, override with ``--work-dir`` or ``KL8RESCUE_HOME``):

    work/
      config.json          persisted settings (firmware dir, port, wait, ...)
      logs/kl8rescue-*.log run logs
      raw/                 cached unsparsed images (super/tranfs/userdata.raw)
      dumps/               READ-FLASH dumps / readbacks
      state/               saved hw info, partition table, preflight report
"""

import json
import os

from .constants import DEFAULT_WORK_DIR, VERSION

CONFIG_FILENAME = "config.json"


def resolve_work_dir(cli_value=None):
    if cli_value:
        return os.path.abspath(os.path.expanduser(cli_value))
    env = os.environ.get("KL8RESCUE_HOME")
    if env:
        return os.path.abspath(os.path.expanduser(env))
    return DEFAULT_WORK_DIR


class Config:
    def __init__(self, work_dir):
        self.work_dir = os.path.abspath(work_dir)
        self.firmware = ""
        self.port = ""            # preferred DA port; empty = auto-detect
        self.wait = 120.0         # seconds to wait for preloader/BROM
        self.flash_chunk = 0x10000
        self.auth_file = ""       # override auth file; empty = local v5_auth
        self.verbose = False

    # -- paths -------------------------------------------------------------
    @property
    def config_path(self):
        return os.path.join(self.work_dir, CONFIG_FILENAME)

    @property
    def logs_dir(self):
        return os.path.join(self.work_dir, "logs")

    @property
    def raw_dir(self):
        return os.path.join(self.work_dir, "raw")

    @property
    def dumps_dir(self):
        return os.path.join(self.work_dir, "dumps")

    @property
    def state_dir(self):
        return os.path.join(self.work_dir, "state")

    def ensure_dirs(self):
        for d in (self.work_dir, self.logs_dir, self.raw_dir, self.dumps_dir, self.state_dir):
            os.makedirs(d, exist_ok=True)

    # -- load / save -------------------------------------------------------
    @classmethod
    def load(cls, work_dir):
        cfg = cls(work_dir)
        if os.path.isfile(cfg.config_path):
            try:
                with open(cfg.config_path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
            except Exception:
                data = {}
            if isinstance(data, dict):
                for key in ("firmware", "port", "auth_file"):
                    val = data.get(key)
                    if isinstance(val, str):
                        setattr(cfg, key, val)
                for key in ("wait", "flash_chunk"):
                    val = data.get(key)
                    if isinstance(val, (int, float)) and val > 0:
                        setattr(cfg, key, type(getattr(cfg, key))(val))
        return cfg

    def save(self):
        self.ensure_dirs()
        data = {
            "version": VERSION,
            "firmware": self.firmware,
            "port": self.port,
            "wait": self.wait,
            "flash_chunk": self.flash_chunk,
            "auth_file": self.auth_file,
        }
        with open(self.config_path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
        return self.config_path
