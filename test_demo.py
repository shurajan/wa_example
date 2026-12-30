"""Simulate the browser and authenticator without opening a network port."""
import json
import cbor2
from hashlib import sha256
from base64 import urlsafe_b64encode
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from server import ORIGIN, app

http = app.test_client()
key = ec.generate_private_key(ec.SECP256R1())
rp = sha256(b"localhost").digest()
cid = b"demo-key"


def enc(data):
    return urlsafe_b64encode(data).decode().rstrip("=")


def post(path, status=200, **body):
    r = http.post("/"+path, headers={"Origin": ORIGIN}, json=dict(name="alice", **body))
    assert r.status_code == status, (r.status_code, r.json)
    print(path, status, r.json)
    return r.json


def client(kind):
    challenge = post("begin", message="Привет")["challenge"]
    return json.dumps(dict(type="webauthn."+kind, challenge=challenge, origin=ORIGIN)).encode()


post("user")
auth = rp + b"\x45" + bytes(20) + len(cid).to_bytes(2,"big") + cid
pub = key.public_key().public_numbers()
auth += cbor2.dumps({1:2, 3:-7, -1:1, -2:pub.x.to_bytes(32,"big"), -3:pub.y.to_bytes(32,"big")})
att = cbor2.dumps(dict(fmt="none", attStmt={}, authData=auth))
credential = dict(id=enc(cid), rawId=enc(cid), type="public-key")
post("register", credential=dict(**credential, response=dict(
    clientDataJSON=enc(client("create")), attestationObject=enc(att))))
for i, case in enumerate(("valid", "broken", "other", "changed"), 1):
    raw = client("get")
    auth = rp + b"\x05" + i.to_bytes(4,"big")
    signer = ec.generate_private_key(ec.SECP256R1()) if case == "other" else key
    sig = bytearray(signer.sign(auth+sha256(raw).digest(), ec.ECDSA(hashes.SHA256())))
    if case == "broken":
        sig[-1] ^= 1
    response = dict(clientDataJSON=enc(raw), authenticatorData=enc(auth), signature=enc(sig))
    body = dict(credential=dict(**credential, response=response),
                message="!" if case=="changed" else "Привет")
    post("verify", 200 if case=="valid" else 400, **body)
    if case == "valid":
        post("verify", 400, **body)  # replay
