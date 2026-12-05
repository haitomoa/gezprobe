#!/usr/bin/env python3
"""Собрать подписанный release.json из каталога сборки.

    make_release.py <dist> <version> <priv.pem> [--min-guard X.Y.Z] [--bootstrap bootstrap.json]

<dist>/<платформа>/ — файлы платформы (x86_64-linux: gezprobe, xray; x86_64-windows: gezprobe.exe, xray.exe).
Пишет <dist>/flat/: все файлы плоско + release.json (конверт) — это и выкладывать (GitHub Release, зеркало /dl).
Имена между платформами не пересекаются (gezprobe / gezprobe.exe, xray / xray.exe) — иначе сборка падает.
"""
import argparse, base64, hashlib, json, os, shutil, sys
from cryptography.hazmat.primitives import serialization as S

ap = argparse.ArgumentParser()
ap.add_argument("dist"); ap.add_argument("version"); ap.add_argument("key")
ap.add_argument("--min-guard"); ap.add_argument("--bootstrap")
a = ap.parse_args()
flat = os.path.join(a.dist, "flat"); os.makedirs(flat, exist_ok=True)
files = {}
for plat in sorted(os.listdir(a.dist)):
    d = os.path.join(a.dist, plat)
    if plat == "flat" or not os.path.isdir(d):
        continue
    files[plat] = []
    for name in sorted(os.listdir(d)):
        p = os.path.join(d, name)
        data = open(p, "rb").read()
        files[plat].append({"name": name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)})
        if os.path.exists(os.path.join(flat, name)):
            sys.exit(f"имя {name} уже занято другой платформой")
        shutil.copy2(p, os.path.join(flat, name))
rel = {"version": a.version, "files": files,
       "bootstrap": json.load(open(a.bootstrap)) if a.bootstrap else {}}
if a.min_guard:
    rel["min_guard"] = a.min_guard
payload = json.dumps(rel, ensure_ascii=False).encode()
key = S.load_pem_private_key(open(a.key, "rb").read(), password=None)
env = {"payload": base64.b64encode(payload).decode(), "sig": base64.b64encode(key.sign(payload)).decode()}
open(os.path.join(flat, "release.json"), "w").write(json.dumps(env) + "\n")
print(json.dumps(rel, ensure_ascii=False, indent=1))
