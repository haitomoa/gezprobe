#!/usr/bin/env python3
"""Подпись документов gezprobe (ed25519). Ключ — только на машине владельца.

    gpsign.py keygen <priv.pem>                 создать ключ, напечатать публичный (base64)
    gpsign.py pub <priv.pem>                    напечатать публичный ключ
    gpsign.py sign <priv.pem> <in.json> <out>   конверт {"payload": b64(json), "sig": b64(sig)}
    gpsign.py verify <pub_b64> <envelope>       проверить конверт, напечатать payload
"""
import base64, json, os, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization as S


def load(p):
    return S.load_pem_private_key(open(p, "rb").read(), password=None)


def pub_b64(k):
    return base64.b64encode(k.public_key().public_bytes(S.Encoding.Raw, S.PublicFormat.Raw)).decode()


def main(a):
    if a[:1] == ["keygen"]:
        if os.path.exists(a[1]):
            sys.exit("ключ уже есть — не перезаписываю")
        k = Ed25519PrivateKey.generate()
        fd = os.open(a[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.write(fd, k.private_bytes(S.Encoding.PEM, S.PrivateFormat.PKCS8, S.NoEncryption()))
        os.close(fd)
        print(pub_b64(k))
    elif a[:1] == ["pub"]:
        print(pub_b64(load(a[1])))
    elif a[:1] == ["sign"]:
        payload = open(a[2], "rb").read()
        json.loads(payload)  # должен быть валидный JSON
        sig = load(a[1]).sign(payload)
        env = {"payload": base64.b64encode(payload).decode(), "sig": base64.b64encode(sig).decode()}
        open(a[3], "w").write(json.dumps(env) + "\n")
    elif a[:1] == ["verify"]:
        env = json.load(open(a[2]))
        payload = base64.b64decode(env["payload"])
        Ed25519PublicKey.from_public_bytes(base64.b64decode(a[1])).verify(base64.b64decode(env["sig"]), payload)
        sys.stdout.write(payload.decode())
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
