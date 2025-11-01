#!/usr/bin/env python3
"""
web_deface_monitor.py

Lightweight website defacement monitor that hashes files (SHA-256) and logs changes to syslog.
This variant **defaults to scanning only**:
    /var/www/html
    /etc/apache2

Usage:
  --init     : build baseline (run as root)
  --monitor  : compare current hashes to baseline (regular runs)
  --baseline : override baseline path (optional)
"""
from pathlib import Path
import argparse
import hashlib
import json
import logging
import logging.handlers
import os
import stat
import sys

# ----- Configuration -----
DEFAULT_PATHS = ["/var/www/html", "/etc/apache2"]
DEFAULT_BASELINE = "/var/lib/web_deface_monitor/baseline.json"
AUDIT_LOG = "/var/log/web_deface_monitor.log"
TMP_BASELINE = DEFAULT_BASELINE + ".tmp"
# --------------------------

def configure_logging():
    logger = logging.getLogger("web_deface_monitor")
    logger.setLevel(logging.INFO)
    # syslog handler (try /dev/log)
    try:
        handler = logging.handlers.SysLogHandler(address='/dev/log')
        handler.setFormatter(logging.Formatter('%(name)s[%(process)d]: %(levelname)s: %(message)s'))
        logger.addHandler(handler)
    except Exception:
        # fallback to UDP localhost
        try:
            handler = logging.handlers.SysLogHandler(address=('127.0.0.1', 514))
            handler.setFormatter(logging.Formatter('%(name)s[%(process)d]: %(levelname)s: %(message)s'))
            logger.addHandler(handler)
        except Exception:
            logger.addHandler(logging.StreamHandler(sys.stderr))
    # local audit file
    try:
        fh = logging.FileHandler(AUDIT_LOG)
        fh.setFormatter(logging.Formatter('%(asctime)s %(levelname)s: %(message)s'))
        logger.addHandler(fh)
    except Exception:
        logger.warning("Cannot write audit log %s; continuing without file audit log", AUDIT_LOG)
    return logger

LOGGER = configure_logging()

def sha256_of_file(path: Path):
    try:
        if not path.is_file():
            return None
        h = hashlib.sha256()
        with path.open('rb') as f:
            for chunk in iter(lambda: f.read(8192), b''):
                h.update(chunk)
        return h.hexdigest()
    except Exception as e:
        LOGGER.warning("Failed hashing %s: %s", str(path), e)
        return None

def list_target_files(paths):
    seen = set()
    for p in paths:
        p = Path(p).expanduser()
        if not p.exists():
            LOGGER.info("Configured path not present: %s", str(p))
            continue
        if p.is_dir():
            for root, dirs, files in os.walk(p, followlinks=True):
                for name in files:
                    f = Path(root) / name
                    try:
                        st = os.stat(f, follow_symlinks=True)
                    except Exception:
                        continue
                    key = (st.st_dev, st.st_ino)
                    if key in seen:
                        continue
                    seen.add(key)
                    if stat.S_ISREG(st.st_mode):
                        yield f.resolve()
        elif p.is_file():
            try:
                st = os.stat(p, follow_symlinks=True)
            except Exception:
                continue
            key = (st.st_dev, st.st_ino)
            if key in seen:
                continue
            seen.add(key)
            yield p.resolve()

def build_baseline(paths, baseline_path):
    baseline = {}
    for f in list_target_files(paths):
        digest = sha256_of_file(f)
        if digest is None:
            continue
        try:
            st = f.stat()
            baseline[str(f)] = {"sha256": digest, "size": st.st_size, "mtime": int(st.st_mtime)}
        except Exception:
            baseline[str(f)] = {"sha256": digest, "size": None, "mtime": None}
    Path(baseline_path).parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(TMP_BASELINE)
    with tmp.open('w', encoding='utf-8') as fh:
        json.dump(baseline, fh, indent=2, sort_keys=True)
        fh.flush(); os.fsync(fh.fileno())
    try:
        os.chmod(tmp, 0o600)
    except Exception:
        LOGGER.warning("Failed to chmod temp baseline")
    os.replace(tmp, Path(baseline_path))
    LOGGER.info("Baseline written to %s (%d files)", baseline_path, len(baseline))
    return baseline

def load_baseline(baseline_path):
    p = Path(baseline_path)
    if not p.exists():
        LOGGER.error("Baseline missing: %s", baseline_path)
        return {}
    try:
        with p.open('r', encoding='utf-8') as fh:
            return json.load(fh)
    except Exception as e:
        LOGGER.error("Failed to load baseline: %s", e)
        return {}

def compare_and_report(baseline, paths):
    current = {}
    for f in list_target_files(paths):
        digest = sha256_of_file(f)
        if digest is None:
            continue
        try:
            st = f.stat()
            current[str(f)] = {"sha256": digest, "size": st.st_size, "mtime": int(st.st_mtime)}
        except Exception:
            current[str(f)] = {"sha256": digest, "size": None, "mtime": None}
    diffs = 0
    for path, info in current.items():
        if path not in baseline:
            diffs += 1
            msg = f"NEW FILE: {path} size={info.get('size')} mtime={info.get('mtime')}"
            LOGGER.warning("ALERT: %s", msg)
            continue
        if baseline[path].get('sha256') != info.get('sha256'):
            diffs += 1
            msg = f"MODIFIED: {path} old_sha={baseline[path].get('sha256')} new_sha={info.get('sha256')}"
            LOGGER.warning("ALERT: %s", msg)
    for path in baseline:
        if path not in current:
            diffs += 1
            msg = f"DELETED: {path} (was sha={baseline[path].get('sha256')})"
            LOGGER.warning("ALERT: %s", msg)
    if diffs == 0:
        LOGGER.info("No changes detected.")
    else:
        LOGGER.info("Total differences: %d", diffs)
    return diffs

def ensure_root():
    if os.geteuid() != 0:
        LOGGER.error("Not running as root. Some files may be unreadable.")
        return False
    return True

def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument('--init', action='store_true', help='Create baseline (run as root)')
    p.add_argument('--monitor', action='store_true', help='Compare to baseline')
    p.add_argument('--baseline', default=DEFAULT_BASELINE, help='Baseline JSON path')
    return p.parse_args()

def main():
    args = parse_args()
    if not args.init and not args.monitor:
        print("Specify --init or --monitor")
        sys.exit(2)
    paths = DEFAULT_PATHS
    if args.init:
        if not ensure_root():
            print("Run baseline creation as root.")
            sys.exit(1)
        build_baseline(paths, args.baseline)
        print(f"Baseline created at {args.baseline}")
        sys.exit(0)
    if args.monitor:
        baseline = load_baseline(args.baseline)
        if not baseline:
            print("Baseline missing. Run with --init first.")
            sys.exit(2)
        diffs = compare_and_report(baseline, paths)
        sys.exit(3 if diffs else 0)

if __name__ == "__main__":
    main()
