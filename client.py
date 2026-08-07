import os
import sys
import json
import time
import base64
import asyncio
import threading
import hashlib
import hmac
import secrets
import re
import sqlite3
import ipaddress
import uuid
from pathlib import Path
from collections import deque

from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
from cryptography.hazmat.primitives.serialization import PublicFormat, Encoding, PrivateFormat, NoEncryption
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

if os.name == "nt":
    os.system("")

BASE = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
DOWNLOADS = BASE / "downloads"
DOWNLOADS.mkdir(exist_ok=True)

CONFIG_PATH = BASE / "config.json"
IDENTITY_PATH = BASE / "identity.key"
NODE_KEY_PATH = BASE / "node_server.key"
NODE_DB_PATH = BASE / "node_users.db"

C_BLUE = "\033[94m"
C_GREEN = "\033[92m"
C_RED = "\033[91m"
C_YELLOW = "\033[93m"
C_CYAN = "\033[96m"
C_MAGENTA = "\033[95m"
C_WHITE = "\033[97m"
C_BOLD = "\033[1m"
C_RESET = "\033[0m"

MAX_FRAME = 1024 * 1024
MAX_RELAY_BODY = 700 * 1024
MAX_TEXT = 128 * 1024
MAX_FILE_SIZE = 512 * 1024 * 1024
FILE_CHUNK = 96 * 1024
MAX_SKIP = 1000
MAX_SKIPPED_KEYS = 4000
HANDSHAKE_TTL = 180
PROTOCOL_VERSION = 1
NODE_RATE_WINDOW = 10
NODE_RATE_LIMIT = 1500

WORDLIST = [
    "acid","apex","arch","atom","bark","beam","beta","bird",
    "blue","bolt","calm","cave","clay","coal","code","dawn",
    "delta","dust","echo","edge","ember","envy","fern","film",
    "fire","flow","flux","frost","glow","grid","hawk","haze",
    "icon","iron","jade","jolt","lake","lava","leaf","lime",
    "maze","mist","neon","node","nova","opal","path","pine",
    "pixel","rain","reef","rift","rock","rust","sand","silk",
    "spark","star","tide","volt","wave","wire","wolf","zinc"
]

state_lock = threading.RLock()


def clear_screen():
    os.system("cls" if os.name == "nt" else "clear")


def canonical(obj):
    return json.dumps(
        obj,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":")
    ).encode()


def b64e(data):
    return base64.b64encode(data).decode()


def b64d(text):
    return base64.b64decode(
        text.encode() if isinstance(text, str) else text,
        validate=True
    )


def peer_id_from_pub(pub):
    return hashlib.sha256(pub).digest()[:16].hex().upper()


def hkdf(salt, material, info, length=32):
    return HKDF(
        algorithm=SHA256(),
        length=length,
        salt=salt,
        info=info
    ).derive(material)


def kdf_rk(root_key, dh_out):
    out = hkdf(
        root_key,
        dh_out,
        b"Nios-DoubleRatchet-RK-v1",
        64
    )
    return out[:32], out[32:]


def kdf_ck(chain_key):
    next_ck = hmac.new(
        chain_key,
        b"\x01",
        hashlib.sha256
    ).digest()

    msg_key = hmac.new(
        chain_key,
        b"\x02",
        hashlib.sha256
    ).digest()

    return next_ck, msg_key


def aead_encrypt(key, plaintext, aad=None):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(
        nonce,
        plaintext,
        aad
    )


def aead_decrypt(key, ciphertext, aad=None):
    if len(ciphertext) < 28:
        raise ValueError("ciphertext too short")

    return AESGCM(key).decrypt(
        ciphertext[:12],
        ciphertext[12:],
        aad
    )


def atomic_write_json(path, obj):
    path = Path(path)
    tmp = path.with_suffix(path.suffix + ".tmp")

    data = json.dumps(
        obj,
        ensure_ascii=False,
        indent=2
    ).encode()

    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())

    os.replace(tmp, path)

    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, type(default)) else default
    except (OSError, json.JSONDecodeError):
        return default


def safe_filename(name):
    raw = os.path.basename(
        str(name).replace("\\", "/")
    )

    raw = re.sub(
        r"[^a-zA-Z0-9А-Яа-я_\-. ()]",
        "_",
        raw
    )

    return raw[:180] or "file.bin"


def unique_download_path(name):
    name = safe_filename(name)
    path = DOWNLOADS / name

    if not path.exists():
        return path

    stem = path.stem
    suffix = path.suffix

    for i in range(1, 10000):
        candidate = DOWNLOADS / f"{stem}_{i}{suffix}"

        if not candidate.exists():
            return candidate

    return DOWNLOADS / f"{stem}_{uuid.uuid4().hex[:8]}{suffix}"


def sas_words(key):
    data = hkdf(
        None,
        key,
        b"Nios-SAS-v1",
        8
    )

    return " | ".join(
        WORDLIST[b & 63]
        for b in data
    )


def format_fingerprint(pub):
    hx = hashlib.sha256(pub).hexdigest().upper()

    return " ".join(
        hx[i:i + 4]
        for i in range(0, len(hx), 4)
    )


def sign_obj(priv, obj):
    return b64e(
        priv.sign(
            canonical(obj)
        )
    )


def verify_obj(pub_bytes, obj, sig_b64):
    key = ed25519.Ed25519PublicKey.from_public_bytes(
        pub_bytes
    )

    key.verify(
        b64d(sig_b64),
        canonical(obj)
    )


def now_ok(ts):
    try:
        return abs(
            time.time() - float(ts)
        ) <= HANDSHAKE_TTL
    except Exception:
        return False


class ReplayCache:
    def __init__(self):
        self.items = {}

    def add(self, key):
        now = time.time()
        old = self.items.get(key)

        if old is not None and now - old < HANDSHAKE_TTL:
            return False

        self.items[key] = now

        if len(self.items) > 5000:
            cutoff = now - HANDSHAKE_TTL * 2

            self.items = {
                k: v
                for k, v in self.items.items()
                if v >= cutoff
            }

        return True


async def read_exact(reader, n):
    return await reader.readexactly(n)


async def write_frame(writer, obj, max_size=MAX_FRAME):
    raw = canonical(obj)

    if len(raw) > max_size:
        raise ValueError("frame too large")

    writer.write(
        len(raw).to_bytes(4, "big") + raw
    )

    await writer.drain()


async def read_frame(reader, max_size=MAX_FRAME):
    size = int.from_bytes(
        await read_exact(reader, 4),
        "big"
    )

    if size <= 0 or size > max_size:
        raise ValueError("invalid frame size")

    raw = await read_exact(
        reader,
        size
    )

    return json.loads(
        raw.decode()
    )


async def open_stream(host, port, proxy=None):
    if not proxy or not proxy.get("enabled"):
        return await asyncio.open_connection(
            host,
            int(port)
        )

    phost = proxy.get("host")
    pport = int(
        proxy.get(
            "port",
            1080
        )
    )

    user = proxy.get("username") or ""
    password = proxy.get("password") or ""

    reader, writer = await asyncio.open_connection(
        phost,
        pport
    )

    methods = [0]

    if user:
        methods.append(2)

    writer.write(
        bytes([
            5,
            len(methods),
            *methods
        ])
    )

    await writer.drain()

    response = await read_exact(
        reader,
        2
    )

    if response[0] != 5 or response[1] == 255:
        writer.close()
        await writer.wait_closed()
        raise ConnectionError("SOCKS5 negotiation failed")

    if response[1] == 2:
        ub = user.encode()
        pb = password.encode()

        if len(ub) > 255 or len(pb) > 255:
            raise ValueError("SOCKS5 credentials too long")

        writer.write(
            bytes([1, len(ub)]) +
            ub +
            bytes([len(pb)]) +
            pb
        )

        await writer.drain()

        auth_response = await read_exact(
            reader,
            2
        )

        if auth_response != b"\x01\x00":
            writer.close()
            await writer.wait_closed()
            raise ConnectionError("SOCKS5 authentication failed")

    try:
        ip = ipaddress.ip_address(host)

        if ip.version == 4:
            atyp = 1
            address = ip.packed
        else:
            atyp = 4
            address = ip.packed

    except ValueError:
        hb = host.encode("idna")

        if len(hb) > 255:
            raise ValueError("host too long")

        atyp = 3
        address = bytes([len(hb)]) + hb

    writer.write(
        b"\x05\x01\x00" +
        bytes([atyp]) +
        address +
        int(port).to_bytes(2, "big")
    )

    await writer.drain()

    head = await read_exact(
        reader,
        4
    )

    if head[0] != 5 or head[1] != 0:
        writer.close()
        await writer.wait_closed()
        raise ConnectionError(f"SOCKS5 connect failed: {head[1]}")

    if head[3] == 1:
        await read_exact(reader, 4)

    elif head[3] == 3:
        ln = (
            await read_exact(
                reader,
                1
            )
        )[0]

        await read_exact(
            reader,
            ln
        )

    elif head[3] == 4:
        await read_exact(
            reader,
            16
        )

    else:
        raise ConnectionError("invalid SOCKS5 address")

    await read_exact(
        reader,
        2
    )

    return reader, writer


class SecureStream:
    def __init__(self, reader, writer, key):
        self.reader = reader
        self.writer = writer
        self.key = key
        self.send_lock = asyncio.Lock()

    async def send(self, obj):
        raw = canonical(obj)

        if len(raw) > MAX_FRAME:
            raise ValueError("secure frame too large")

        encrypted = aead_encrypt(
            self.key,
            raw
        )

        async with self.send_lock:
            self.writer.write(
                len(encrypted).to_bytes(
                    4,
                    "big"
                ) +
                encrypted
            )

            await self.writer.drain()

    async def recv(self):
        size = int.from_bytes(
            await read_exact(
                self.reader,
                4
            ),
            "big"
        )

        if size <= 28 or size > MAX_FRAME + 128:
            raise ValueError("invalid secure frame size")

        encrypted = await read_exact(
            self.reader,
            size
        )

        raw = aead_decrypt(
            self.key,
            encrypted
        )

        if len(raw) > MAX_FRAME:
            raise ValueError("secure frame too large")

        return json.loads(
            raw.decode()
        )

    async def close(self):
        self.writer.close()

        try:
            await self.writer.wait_closed()
        except Exception:
            pass


async def node_client_handshake(reader, writer, node_pub):
    private_key = x25519.X25519PrivateKey.generate()

    public_key = (
        private_key
        .public_key()
        .public_bytes(
            Encoding.Raw,
            PublicFormat.Raw
        )
    )

    writer.write(public_key)
    await writer.drain()

    response = await read_exact(
        reader,
        60
    )

    node_key = (
        x25519
        .X25519PublicKey
        .from_public_bytes(
            node_pub
        )
    )

    shared1 = private_key.exchange(
        node_key
    )

    handshake_key = hkdf(
        None,
        shared1,
        b"Nios-Node-Handshake-v1"
    )

    ephemeral_pub = aead_decrypt(
        handshake_key,
        response
    )

    if len(ephemeral_pub) != 32:
        raise ConnectionError("node handshake failed")

    ephemeral_key = (
        x25519
        .X25519PublicKey
        .from_public_bytes(
            ephemeral_pub
        )
    )

    shared2 = private_key.exchange(
        ephemeral_key
    )

    session_key = hkdf(
        None,
        shared1 + shared2,
        b"Nios-Node-Transport-v1"
    )

    return SecureStream(
        reader,
        writer,
        session_key
    )


async def node_server_handshake(reader, writer, static_private):
    client_pub = await read_exact(
        reader,
        32
    )

    client_key = (
        x25519
        .X25519PublicKey
        .from_public_bytes(
            client_pub
        )
    )

    shared1 = static_private.exchange(
        client_key
    )

    handshake_key = hkdf(
        None,
        shared1,
        b"Nios-Node-Handshake-v1"
    )

    ephemeral_private = x25519.X25519PrivateKey.generate()

    shared2 = ephemeral_private.exchange(
        client_key
    )

    ephemeral_pub = (
        ephemeral_private
        .public_key()
        .public_bytes(
            Encoding.Raw,
            PublicFormat.Raw
        )
    )

    writer.write(
        aead_encrypt(
            handshake_key,
            ephemeral_pub
        )
    )

    await writer.drain()

    session_key = hkdf(
        None,
        shared1 + shared2,
        b"Nios-Node-Transport-v1"
    )

    return SecureStream(
        reader,
        writer,
        session_key
    )


class NodeRate:
    def __init__(self):
        self.times = deque()

    def allow(self):
        now = time.monotonic()

        while self.times and now - self.times[0] > NODE_RATE_WINDOW:
            self.times.popleft()

        if len(self.times) >= NODE_RATE_LIMIT:
            return False

        self.times.append(now)
        return True


class NodeServer:
    def __init__(self, key_path=NODE_KEY_PATH, db_path=NODE_DB_PATH):
        self.key_path = Path(key_path)
        self.db_path = Path(db_path)
        self.static_private = self.load_key()
        self.clients = {}
        self.server = None
        self.db_lock = threading.RLock()

        self.init_db()

    def load_key(self):
        if self.key_path.exists():
            raw = self.key_path.read_bytes()

            return (
                x25519
                .X25519PrivateKey
                .from_private_bytes(
                    raw
                )
            )

        private_key = x25519.X25519PrivateKey.generate()

        raw = private_key.private_bytes(
            Encoding.Raw,
            PrivateFormat.Raw,
            NoEncryption()
        )

        tmp = self.key_path.with_suffix(
            self.key_path.suffix + ".tmp"
        )

        tmp.write_bytes(raw)
        os.replace(tmp, self.key_path)

        if os.name != "nt":
            try:
                os.chmod(
                    self.key_path,
                    0o600
                )
            except OSError:
                pass

        return private_key

    def public_key_b64(self):
        return b64e(
            self.static_private
            .public_key()
            .public_bytes(
                Encoding.Raw,
                PublicFormat.Raw
            )
        )

    def init_db(self):
        with sqlite3.connect(
            self.db_path
        ) as db:
            db.execute(
                "PRAGMA journal_mode=WAL"
            )

            db.execute(
                """
                CREATE TABLE IF NOT EXISTS users(
                    peer_id TEXT PRIMARY KEY,
                    pub TEXT NOT NULL,
                    created INTEGER NOT NULL
                )
                """
            )

            db.commit()

    def bind_identity(self, peer_id, pub_b64):
        with self.db_lock:
            with sqlite3.connect(
                self.db_path,
                timeout=5
            ) as db:
                db.execute(
                    "BEGIN IMMEDIATE"
                )

                row = db.execute(
                    "SELECT pub FROM users WHERE peer_id=?",
                    (peer_id,)
                ).fetchone()

                if row and row[0] != pub_b64:
                    db.rollback()
                    return False

                if not row:
                    db.execute(
                        """
                        INSERT INTO users(
                            peer_id,
                            pub,
                            created
                        )
                        VALUES(?,?,?)
                        """,
                        (
                            peer_id,
                            pub_b64,
                            int(time.time())
                        )
                    )

                db.commit()
                return True

    async def start(self, host="0.0.0.0", port=7234):
        if self.server:
            return self.server

        self.server = await asyncio.start_server(
            self.handle_client,
            host,
            int(port)
        )

        return self.server

    async def stop(self):
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.server = None

        for entry in list(
            self.clients.values()
        ):
            try:
                await entry["stream"].close()
            except Exception:
                pass

        self.clients.clear()

    async def handle_client(self, reader, writer):
        peer_id = None
        stream = None
        rate = NodeRate()

        try:
            stream = await asyncio.wait_for(
                node_server_handshake(
                    reader,
                    writer,
                    self.static_private
                ),
                timeout=10
            )

            init = await asyncio.wait_for(
                stream.recv(),
                timeout=10
            )

            if init.get("action") != "auth_init":
                raise ConnectionError("auth_init required")

            pub_b64 = init.get(
                "pub",
                ""
            )

            p2p_port = int(
                init.get(
                    "p2p_port",
                    0
                )
            )

            pub = b64d(pub_b64)

            if len(pub) != 32:
                raise ConnectionError("bad identity key")

            peer_id = init.get(
                "peer_id",
                ""
            )

            if peer_id_from_pub(pub) != peer_id:
                raise ConnectionError("peer id mismatch")

            if p2p_port < 0 or p2p_port > 65535:
                raise ConnectionError("bad p2p port")

            challenge = secrets.token_hex(32)

            await stream.send({
                "type": "challenge",
                "challenge": challenge
            })

            response = await asyncio.wait_for(
                stream.recv(),
                timeout=10
            )

            if response.get("action") != "auth_resp":
                raise ConnectionError("auth_resp required")

            signed = {
                "type": "node_auth",
                "peer_id": peer_id,
                "challenge": challenge,
                "p2p_port": p2p_port
            }

            verify_obj(
                pub,
                signed,
                response.get(
                    "sig",
                    ""
                )
            )

            if not self.bind_identity(
                peer_id,
                pub_b64
            ):
                raise ConnectionError("identity conflict")

            remote = (
                writer.get_extra_info(
                    "peername"
                ) or ("", 0)
            )

            old = self.clients.get(
                peer_id
            )

            if old:
                try:
                    await old["stream"].close()
                except Exception:
                    pass

            self.clients[
                peer_id
            ] = {
                "stream": stream,
                "ip": remote[0],
                "p2p_port": p2p_port,
                "pub": pub_b64
            }

            await stream.send({
                "type": "system",
                "text": f"Session ID:{peer_id}"
            })

            print(
                f"[+] {peer_id} connected from {remote[0]}"
            )

            while True:
                message = await stream.recv()

                if not rate.allow():
                    raise ConnectionError("rate limit exceeded")

                action = message.get(
                    "action"
                )

                if action == "relay":
                    target = message.get(
                        "to",
                        ""
                    )

                    body = message.get(
                        "body",
                        ""
                    )

                    if (
                        not isinstance(
                            body,
                            str
                        ) or
                        len(
                            body.encode()
                        ) > MAX_RELAY_BODY
                    ):
                        raise ValueError("relay body too large")

                    target_entry = self.clients.get(
                        target
                    )

                    if target_entry:
                        try:
                            await target_entry[
                                "stream"
                            ].send({
                                "type": "relay",
                                "from": peer_id,
                                "body": body
                            })

                        except Exception:
                            await stream.send({
                                "type": "delivery_error",
                                "to": target
                            })

                    else:
                        await stream.send({
                            "type": "delivery_error",
                            "to": target
                        })

                elif action == "route_req":
                    target = message.get(
                        "to",
                        ""
                    )

                    request_id = message.get(
                        "req_id",
                        ""
                    )

                    target_entry = self.clients.get(
                        target
                    )

                    if (
                        target_entry and
                        target_entry[
                            "p2p_port"
                        ]
                    ):
                        await stream.send({
                            "type": "route_info",
                            "req_id": request_id,
                            "peer": target,
                            "host": target_entry[
                                "ip"
                            ],
                            "port": target_entry[
                                "p2p_port"
                            ]
                        })

                    else:
                        await stream.send({
                            "type": "route_info",
                            "req_id": request_id,
                            "peer": target,
                            "host": None,
                            "port": None
                        })

                elif action == "ping":
                    await stream.send({
                        "type": "pong",
                        "t": message.get(
                            "t"
                        )
                    })

                else:
                    raise ValueError("unknown node action")

        except asyncio.IncompleteReadError:
            pass

        except Exception as exc:
            print(
                f"[!] Node client error {peer_id or '?'}: {exc}"
            )

        finally:
            if (
                peer_id and
                self.clients.get(
                    peer_id,
                    {}
                ).get(
                    "stream"
                ) is stream
            ):
                self.clients.pop(
                    peer_id,
                    None
                )

            if peer_id:
                print(
                    f"[-] {peer_id} disconnected"
                )

            if stream:
                try:
                    await stream.close()
                except Exception:
                    pass

            else:
                writer.close()

                try:
                    await writer.wait_closed()
                except Exception:
                    pass


class DoubleRatchet:
    def __init__(
        self,
        root_key,
        dhs_private,
        dhr_public=None,
        cks=None,
        ckr=None,
        ns=0,
        nr=0,
        pn=0,
        skipped=None,
        sid=""
    ):
        self.root_key = root_key
        self.dhs_private = dhs_private
        self.dhr_public = dhr_public
        self.cks = cks
        self.ckr = ckr
        self.ns = ns
        self.nr = nr
        self.pn = pn
        self.skipped = skipped or {}
        self.sid = sid

    @classmethod
    def responder(cls, shared_secret, ratchet_private, sid):
        return cls(
            shared_secret,
            ratchet_private,
            None,
            None,
            None,
            0,
            0,
            0,
            {},
            sid
        )

    @classmethod
    def initiator(cls, shared_secret, peer_ratchet_public, sid):
        dhs = x25519.X25519PrivateKey.generate()

        peer = (
            x25519
            .X25519PublicKey
            .from_public_bytes(
                peer_ratchet_public
            )
        )

        root_key, cks = kdf_rk(
            shared_secret,
            dhs.exchange(
                peer
            )
        )

        return cls(
            root_key,
            dhs,
            peer_ratchet_public,
            cks,
            None,
            0,
            0,
            0,
            {},
            sid
        )

    def copy(self):
        private_raw = (
            self.dhs_private
            .private_bytes(
                Encoding.Raw,
                PrivateFormat.Raw,
                NoEncryption()
            )
        )

        return DoubleRatchet(
            self.root_key,
            x25519.X25519PrivateKey.from_private_bytes(
                private_raw
            ),
            self.dhr_public,
            self.cks,
            self.ckr,
            self.ns,
            self.nr,
            self.pn,
            dict(self.skipped),
            self.sid
        )

    def public_key(self):
        return (
            self.dhs_private
            .public_key()
            .public_bytes(
                Encoding.Raw,
                PublicFormat.Raw
            )
        )

    def skip_message_keys(self, until):
        if until < self.nr:
            return

        if until - self.nr > MAX_SKIP:
            raise ValueError("too many skipped messages")

        if self.ckr is None:
            if until != self.nr:
                raise ValueError("receiving chain unavailable")

            return

        while self.nr < until:
            self.ckr, message_key = kdf_ck(
                self.ckr
            )

            key_id = (
                f"{b64e(self.dhr_public)}:"
                f"{self.nr}"
            )

            self.skipped[
                key_id
            ] = message_key

            self.nr += 1

            while len(self.skipped) > MAX_SKIPPED_KEYS:
                oldest = next(
                    iter(self.skipped)
                )

                self.skipped.pop(
                    oldest,
                    None
                )

    def dh_ratchet(self, peer_dh):
        self.pn = self.ns
        self.ns = 0
        self.nr = 0
        self.dhr_public = peer_dh

        peer = (
            x25519
            .X25519PublicKey
            .from_public_bytes(
                peer_dh
            )
        )

        self.root_key, self.ckr = kdf_rk(
            self.root_key,
            self.dhs_private.exchange(
                peer
            )
        )

        self.dhs_private = x25519.X25519PrivateKey.generate()

        self.root_key, self.cks = kdf_rk(
            self.root_key,
            self.dhs_private.exchange(
                peer
            )
        )

    def encrypt(self, message_type, payload):
        if self.cks is None:
            raise RuntimeError("sending chain is not ready")

        self.cks, message_key = kdf_ck(
            self.cks
        )

        header = {
            "v": PROTOCOL_VERSION,
            "sid": self.sid,
            "dh": b64e(
                self.public_key()
            ),
            "pn": self.pn,
            "n": self.ns
        }

        self.ns += 1

        body = {
            "t": message_type,
            "p": payload,
            "pad": secrets.token_hex(
                secrets.randbelow(48) + 8
            )
        }

        aad = canonical(
            header
        )

        encrypted = aead_encrypt(
            message_key,
            canonical(body),
            aad
        )

        return {
            "type": "dr",
            "header": header,
            "cipher": b64e(
                encrypted
            )
        }

    def decrypt(self, packet):
        header = packet.get(
            "header"
        ) or {}

        if (
            header.get("v") != PROTOCOL_VERSION or
            header.get("sid") != self.sid
        ):
            raise ValueError("invalid ratchet header")

        peer_dh = b64d(
            header.get(
                "dh",
                ""
            )
        )

        if len(peer_dh) != 32:
            raise ValueError("invalid ratchet dh")

        n = int(
            header.get(
                "n",
                -1
            )
        )

        pn = int(
            header.get(
                "pn",
                -1
            )
        )

        if n < 0 or pn < 0:
            raise ValueError("invalid ratchet counters")

        skipped_id = (
            f"{header['dh']}:{n}"
        )

        if skipped_id in self.skipped:
            message_key = self.skipped[
                skipped_id
            ]

            raw = aead_decrypt(
                message_key,
                b64d(
                    packet[
                        "cipher"
                    ]
                ),
                canonical(
                    header
                )
            )

            self.skipped.pop(
                skipped_id,
                None
            )

            return json.loads(
                raw.decode()
            )

        tmp = self.copy()

        if tmp.dhr_public != peer_dh:
            tmp.skip_message_keys(
                pn
            )

            tmp.dh_ratchet(
                peer_dh
            )

        if n < tmp.nr:
            raise ValueError("duplicate or replayed message")

        tmp.skip_message_keys(
            n
        )

        if tmp.ckr is None:
            raise ValueError("receiving chain unavailable")

        tmp.ckr, message_key = kdf_ck(
            tmp.ckr
        )

        tmp.nr += 1

        raw = aead_decrypt(
            message_key,
            b64d(
                packet[
                    "cipher"
                ]
            ),
            canonical(
                header
            )
        )

        body = json.loads(
            raw.decode()
        )

        self.root_key = tmp.root_key
        self.dhs_private = tmp.dhs_private
        self.dhr_public = tmp.dhr_public
        self.cks = tmp.cks
        self.ckr = tmp.ckr
        self.ns = tmp.ns
        self.nr = tmp.nr
        self.pn = tmp.pn
        self.skipped = tmp.skipped

        return body


class Identity:
    def __init__(self, ephemeral=False):
        self.ephemeral = ephemeral

        if ephemeral:
            self.private = ed25519.Ed25519PrivateKey.generate()
        else:
            self.private = self.load_or_create()

        self.public = (
            self.private
            .public_key()
            .public_bytes(
                Encoding.Raw,
                PublicFormat.Raw
            )
        )

        self.peer_id = peer_id_from_pub(
            self.public
        )

    def load_or_create(self):
        if IDENTITY_PATH.exists():
            raw = IDENTITY_PATH.read_bytes()

            return (
                ed25519
                .Ed25519PrivateKey
                .from_private_bytes(
                    raw
                )
            )

        private = ed25519.Ed25519PrivateKey.generate()

        raw = private.private_bytes(
            Encoding.Raw,
            PrivateFormat.Raw,
            NoEncryption()
        )

        tmp = IDENTITY_PATH.with_suffix(
            IDENTITY_PATH.suffix + ".tmp"
        )

        tmp.write_bytes(raw)
        os.replace(tmp, IDENTITY_PATH)

        if os.name != "nt":
            try:
                os.chmod(
                    IDENTITY_PATH,
                    0o600
                )
            except OSError:
                pass

        return private


class DirectPeer:
    def __init__(self, reader, writer, peer_id):
        self.reader = reader
        self.writer = writer
        self.peer_id = peer_id
        self.lock = asyncio.Lock()

    async def send(self, body):
        async with self.lock:
            await write_frame(
                self.writer,
                {
                    "type": "env",
                    "body": body
                },
                MAX_RELAY_BODY
            )

    async def close(self):
        self.writer.close()

        try:
            await self.writer.wait_closed()
        except Exception:
            pass


class MessengerApp:
    def __init__(self, loop):
        self.loop = loop
        self.cfg = load_json(
            CONFIG_PATH,
            {}
        )

        self.identity = None
        self.node_stream = None
        self.node_reader_task = None
        self.node_host = None
        self.node_port = None
        self.node_key = None
        self.p2p_server = None
        self.p2p_port = 0
        self.direct = {}
        self.direct_fail_until = {}
        self.pending_routes = {}
        self.chats = {}
        self.history = {}
        self.verified = self.cfg.get(
            "verified",
            {}
        )
        self.incoming_files = {}
        self.replay = ReplayCache()
        self.active_peer = None
        self.embedded_node = None
        self.proxy_runtime_password = ""

    def save_cfg(self):
        cfg = dict(
            self.cfg
        )

        cfg["verified"] = self.verified
        cfg.pop(
            "proxy_password",
            None
        )

        atomic_write_json(
            CONFIG_PATH,
            cfg
        )

    def export_node_installers(self, port=7234):
        if getattr(
            sys,
            "frozen",
            False
        ):
            raise RuntimeError(
                "Installer export requires running the source .py version."
            )

        source_path = Path(__file__).resolve()

        if not source_path.exists():
            raise FileNotFoundError(
                str(source_path)
            )

        encoded = base64.b64encode(
            source_path.read_bytes()
        ).decode()

        bat_chunks = [
            encoded[i:i + 6800]
            for i in range(
                0,
                len(encoded),
                6800
            )
        ]

        win_lines = [
            "@echo off",
            "chcp 65001 >nul",
            "setlocal EnableExtensions",
            "title Nios Node Installer",
            "net session >nul 2>&1",
            "if %errorlevel% neq 0 (",
            "  powershell -NoProfile -ExecutionPolicy Bypass -Command \"Start-Process -FilePath '%~f0' -Verb RunAs\"",
            "  exit /b",
            ")",
            "cd /d %~dp0",
            f"set \"NIOS_PORT={int(port)}\"",
            "echo [*] Preparing Nios Node...",
            "if exist nios_node.b64 del /f /q nios_node.b64",
            "if exist nios_node.py del /f /q nios_node.py"
        ]

        for chunk in bat_chunks:
            win_lines.append(
                f">>nios_node.b64 echo {chunk}"
            )

        win_lines += [
            "echo [*] Restoring node source...",
            "powershell -NoProfile -ExecutionPolicy Bypass -Command \"$b=[IO.File]::ReadAllText('nios_node.b64').Replace([Environment]::NewLine,'');[IO.File]::WriteAllBytes('nios_node.py',[Convert]::FromBase64String($b))\"",
            "if %errorlevel% neq 0 (",
            "  echo [!] Failed to restore node source.",
            "  pause",
            "  exit /b 1",
            ")",
            "del /f /q nios_node.b64",
            "set \"PYCMD=\"",
            "where py >nul 2>&1",
            "if %errorlevel% equ 0 set \"PYCMD=py -3\"",
            "if not defined PYCMD (",
            "  where python >nul 2>&1",
            "  if %errorlevel% equ 0 set \"PYCMD=python\"",
            ")",
            "if not defined PYCMD (",
            "  echo [*] Python not found. Trying winget...",
            "  where winget >nul 2>&1",
            "  if %errorlevel% neq 0 (",
            "    echo [!] Python and winget were not found.",
            "    echo Install Python 3.11+ and run this installer again.",
            "    pause",
            "    exit /b 1",
            "  )",
            "  winget install -e --id Python.Python.3.12 --accept-source-agreements --accept-package-agreements",
            "  if exist \"%LocalAppData%\\Programs\\Python\\Python312\\python.exe\" set \"PYCMD=\\\"%LocalAppData%\\Programs\\Python\\Python312\\python.exe\\\"\"",
            "  if not defined PYCMD set \"PYCMD=py -3\"",
            ")",
            "echo [*] Installing cryptography...",
            "call %PYCMD% -m pip install --upgrade pip",
            "call %PYCMD% -m pip install cryptography",
            "if %errorlevel% neq 0 (",
            "  echo [!] Dependency installation failed.",
            "  pause",
            "  exit /b 1",
            ")",
            "echo [*] Configuring Windows Firewall...",
            "netsh advfirewall firewall delete rule name=\"Nios Node TCP\" >nul 2>&1",
            "netsh advfirewall firewall add rule name=\"Nios Node TCP\" dir=in action=allow protocol=TCP localport=%NIOS_PORT%",
            "echo.",
            "echo [+] Nios Node is ready.",
            "echo [+] TCP Port: %NIOS_PORT%",
            "echo [+] If this PC is behind a router, NAT/CGNAT may still prevent external access.",
            "echo.",
            "call %PYCMD% nios_node.py --node %NIOS_PORT%",
            "echo.",
            "echo [!] Node stopped.",
            "pause"
        ]

        linux_lines = [
            "#!/usr/bin/env bash",
            "set -e",
            'cd "$(dirname "$0")"',
            f"NIOS_PORT={int(port)}",
            'echo "[*] Preparing Nios Node..."',
            "cat > nios_node.b64 <<'NIOS_BASE64'"
        ]

        linux_lines += [
            encoded[i:i + 76]
            for i in range(
                0,
                len(encoded),
                76
            )
        ]

        linux_lines += [
            "NIOS_BASE64",
            'base64 -d nios_node.b64 > nios_node.py',
            "rm -f nios_node.b64",
            'echo "[*] Checking Python..."',
            'if ! command -v python3 >/dev/null 2>&1; then',
            '  if command -v apt-get >/dev/null 2>&1; then',
            '    sudo apt-get update',
            '    sudo apt-get install -y python3 python3-pip',
            '  elif command -v dnf >/dev/null 2>&1; then',
            '    sudo dnf install -y python3 python3-pip',
            '  elif command -v yum >/dev/null 2>&1; then',
            '    sudo yum install -y python3 python3-pip',
            '  elif command -v pacman >/dev/null 2>&1; then',
            '    sudo pacman -Sy --noconfirm python python-pip',
            '  else',
            '    echo "[!] Unsupported package manager."',
            '    exit 1',
            '  fi',
            'fi',
            'echo "[*] Installing cryptography..."',
            'python3 -m pip install --user cryptography 2>/dev/null || python3 -m pip install cryptography --break-system-packages 2>/dev/null || sudo python3 -m pip install cryptography',
            'echo "[*] Configuring firewall..."',
            'if command -v ufw >/dev/null 2>&1; then',
            '  sudo ufw allow "$NIOS_PORT/tcp" || true',
            'elif command -v firewall-cmd >/dev/null 2>&1; then',
            '  sudo firewall-cmd --permanent --add-port="$NIOS_PORT/tcp" || true',
            '  sudo firewall-cmd --reload || true',
            'elif command -v iptables >/dev/null 2>&1; then',
            '  sudo iptables -C INPUT -p tcp --dport "$NIOS_PORT" -j ACCEPT 2>/dev/null || sudo iptables -A INPUT -p tcp --dport "$NIOS_PORT" -j ACCEPT',
            'fi',
            'chmod 600 nios_node.py',
            'echo ""',
            'echo "[+] Nios Node is ready."',
            'echo "[+] TCP Port: $NIOS_PORT"',
            'echo "[+] NAT/CGNAT may still require router or provider configuration."',
            'echo ""',
            'exec python3 nios_node.py --node "$NIOS_PORT"'
        ]

        win_path = BASE / "deploy_node_win.bat"
        lin_path = BASE / "deploy_node_linux.sh"

        win_path.write_text(
            "\r\n".join(win_lines),
            encoding="utf-8"
        )

        lin_path.write_text(
            "\n".join(linux_lines),
            encoding="utf-8",
            newline="\n"
        )

        if os.name != "nt":
            try:
                os.chmod(
                    lin_path,
                    0o755
                )
            except OSError:
                pass

        return win_path, lin_path

    def add_history(self, peer, sender, content, is_file=False):
        with state_lock:
            self.history.setdefault(
                peer,
                []
            ).append({
                "from": sender,
                "content": content,
                "is_file": is_file,
                "time": int(
                    time.time()
                )
            })

            if len(
                self.history[
                    peer
                ]
            ) > 500:
                self.history[
                    peer
                ] = self.history[
                    peer
                ][-500:]

    def notify(self, text, color=C_YELLOW):
        sys.stdout.write(
            f"\r\033[K"
            f"{color}"
            f"{text}"
            f"{C_RESET}\n> "
        )

        sys.stdout.flush()

    def proxy_config(self):
        proxy = dict(
            self.cfg.get(
                "proxy",
                {}
            )
        )

        if not proxy.get(
            "enabled"
        ):
            return None

        proxy["password"] = self.proxy_runtime_password
        return proxy

    async def start_p2p_listener(self):
        if self.p2p_server:
            return

        wanted = int(
            self.cfg.get(
                "p2p_port",
                7240
            )
        )

        try:
            self.p2p_server = await asyncio.start_server(
                self.handle_p2p_incoming,
                "0.0.0.0",
                wanted
            )

        except OSError:
            self.p2p_server = await asyncio.start_server(
                self.handle_p2p_incoming,
                "0.0.0.0",
                0
            )

        sock = self.p2p_server.sockets[0]

        self.p2p_port = int(
            sock.getsockname()[1]
        )

    async def stop_p2p_listener(self):
        if self.p2p_server:
            self.p2p_server.close()

            await self.p2p_server.wait_closed()

            self.p2p_server = None

        for direct in list(
            self.direct.values()
        ):
            try:
                await direct.close()
            except Exception:
                pass

        self.direct.clear()

    async def connect_node(self, host, port, node_key_b64, ephemeral=False):
        await self.disconnect()

        self.identity = Identity(
            ephemeral=ephemeral
        )

        if ephemeral:
            self.verified = {}
        else:
            self.verified = self.cfg.get(
                "verified",
                {}
            )

        await self.start_p2p_listener()

        reader, writer = await open_stream(
            host,
            int(port),
            self.proxy_config()
        )

        node_public = b64d(
            node_key_b64
        )

        if len(node_public) != 32:
            raise ValueError("invalid node key")

        stream = await asyncio.wait_for(
            node_client_handshake(
                reader,
                writer,
                node_public
            ),
            timeout=12
        )

        await stream.send({
            "action": "auth_init",
            "peer_id": self.identity.peer_id,
            "pub": b64e(
                self.identity.public
            ),
            "p2p_port": self.p2p_port
        })

        challenge = await asyncio.wait_for(
            stream.recv(),
            timeout=10
        )

        if challenge.get("type") != "challenge":
            raise ConnectionError("node challenge missing")

        signed = {
            "type": "node_auth",
            "peer_id": self.identity.peer_id,
            "challenge": challenge[
                "challenge"
            ],
            "p2p_port": self.p2p_port
        }

        await stream.send({
            "action": "auth_resp",
            "sig": sign_obj(
                self.identity.private,
                signed
            )
        })

        system = await asyncio.wait_for(
            stream.recv(),
            timeout=10
        )

        if system.get("type") != "system":
            raise ConnectionError("node auth failed")

        self.node_stream = stream
        self.node_host = host
        self.node_port = int(port)
        self.node_key = node_key_b64

        self.node_reader_task = asyncio.create_task(
            self.node_reader()
        )

        if not ephemeral:
            self.cfg["host"] = host
            self.cfg["port"] = int(port)
            self.cfg["node_key"] = node_key_b64
            self.save_cfg()

    async def disconnect(self):
        if self.node_reader_task:
            self.node_reader_task.cancel()

            try:
                await self.node_reader_task
            except BaseException:
                pass

            self.node_reader_task = None

        if self.node_stream:
            try:
                await self.node_stream.close()
            except Exception:
                pass

            self.node_stream = None

        await self.stop_p2p_listener()

        for incoming in list(
            self.incoming_files.values()
        ):
            try:
                part = incoming.get(
                    "part"
                )

                if part and Path(part).exists():
                    Path(part).unlink()
            except Exception:
                pass

        with state_lock:
            self.chats.clear()
            self.history.clear()
            self.incoming_files.clear()
            self.pending_routes.clear()
            self.active_peer = None

        self.direct_fail_until.clear()
        self.identity = None

    async def node_reader(self):
        try:
            while self.node_stream:
                message = await self.node_stream.recv()

                typ = message.get(
                    "type"
                )

                if typ == "relay":
                    peer = message.get(
                        "from",
                        ""
                    )

                    body = message.get(
                        "body",
                        ""
                    )

                    if not isinstance(
                        body,
                        str
                    ):
                        continue

                    await self.handle_envelope(
                        peer,
                        json.loads(
                            body
                        )
                    )

                elif typ == "route_info":
                    request_id = message.get(
                        "req_id"
                    )

                    future = self.pending_routes.pop(
                        request_id,
                        None
                    )

                    if future and not future.done():
                        future.set_result((
                            message.get(
                                "host"
                            ),
                            message.get(
                                "port"
                            )
                        ))

                elif typ == "delivery_error":
                    self.notify(
                        f"[!] Peer {message.get('to')} is offline.",
                        C_RED
                    )

        except asyncio.CancelledError:
            return

        except Exception as exc:
            if self.node_stream:
                self.notify(
                    f"[!] Node connection lost: {exc}",
                    C_RED
                )

            self.node_stream = None

    async def get_route(self, peer):
        if not self.node_stream:
            return None

        request_id = uuid.uuid4().hex
        future = self.loop.create_future()

        self.pending_routes[
            request_id
        ] = future

        try:
            await self.node_stream.send({
                "action": "route_req",
                "to": peer,
                "req_id": request_id
            })

            host, port = await asyncio.wait_for(
                future,
                timeout=3
            )

            if host and port:
                return (
                    host,
                    int(port)
                )

            return None

        except Exception:
            self.pending_routes.pop(
                request_id,
                None
            )

            return None

    def verified_key_ok(self, peer, pub_b64):
        expected = self.verified.get(
            peer
        )

        return (
            expected is None or
            expected == pub_b64
        )

    async def p2p_auth_outgoing(self, peer, reader, writer):
        nonce = secrets.token_hex(
            24
        )

        base = {
            "type": "p2p_auth1",
            "v": PROTOCOL_VERSION,
            "from": self.identity.peer_id,
            "to": peer,
            "pub": b64e(
                self.identity.public
            ),
            "nonce": nonce,
            "ts": int(
                time.time()
            )
        }

        message = dict(base)

        message["sig"] = sign_obj(
            self.identity.private,
            base
        )

        await write_frame(
            writer,
            message,
            32 * 1024
        )

        response = await asyncio.wait_for(
            read_frame(
                reader,
                32 * 1024
            ),
            timeout=6
        )

        if response.get("type") != "p2p_auth2":
            raise ConnectionError("invalid p2p response")

        pub = b64d(
            response.get(
                "pub",
                ""
            )
        )

        if len(pub) != 32:
            raise ConnectionError("bad p2p identity")

        if (
            peer_id_from_pub(pub) != peer or
            response.get("from") != peer or
            response.get("to") != self.identity.peer_id
        ):
            raise ConnectionError("p2p identity mismatch")

        if (
            response.get("nonce1") != nonce or
            not now_ok(
                response.get(
                    "ts"
                )
            )
        ):
            raise ConnectionError("p2p transcript mismatch")

        if not self.verified_key_ok(
            peer,
            b64e(pub)
        ):
            raise ConnectionError("verified identity changed")

        base2 = dict(
            response
        )

        signature = base2.pop(
            "sig",
            ""
        )

        verify_obj(
            pub,
            base2,
            signature
        )

        if not self.replay.add((
            "p2p2",
            peer,
            response.get(
                "nonce2"
            )
        )):
            raise ConnectionError("p2p replay")

    async def handle_p2p_incoming(self, reader, writer):
        peer = None

        try:
            if not self.identity:
                raise ConnectionError("not connected")

            message = await asyncio.wait_for(
                read_frame(
                    reader,
                    32 * 1024
                ),
                timeout=6
            )

            if message.get("type") != "p2p_auth1":
                raise ConnectionError("invalid p2p auth")

            pub = b64d(
                message.get(
                    "pub",
                    ""
                )
            )

            if len(pub) != 32:
                raise ConnectionError("bad identity")

            peer = message.get(
                "from",
                ""
            )

            if (
                message.get("to") != self.identity.peer_id or
                peer_id_from_pub(pub) != peer or
                not now_ok(
                    message.get(
                        "ts"
                    )
                )
            ):
                raise ConnectionError("p2p auth mismatch")

            if not self.verified_key_ok(
                peer,
                b64e(pub)
            ):
                raise ConnectionError("verified identity changed")

            base = dict(
                message
            )

            signature = base.pop(
                "sig",
                ""
            )

            verify_obj(
                pub,
                base,
                signature
            )

            if not self.replay.add((
                "p2p1",
                peer,
                message.get(
                    "nonce"
                )
            )):
                raise ConnectionError("p2p replay")

            nonce2 = secrets.token_hex(
                24
            )

            base2 = {
                "type": "p2p_auth2",
                "v": PROTOCOL_VERSION,
                "from": self.identity.peer_id,
                "to": peer,
                "pub": b64e(
                    self.identity.public
                ),
                "nonce1": message[
                    "nonce"
                ],
                "nonce2": nonce2,
                "ts": int(
                    time.time()
                )
            }

            response = dict(
                base2
            )

            response["sig"] = sign_obj(
                self.identity.private,
                base2
            )

            await write_frame(
                writer,
                response,
                32 * 1024
            )

            await self.register_direct(
                peer,
                reader,
                writer
            )

        except Exception:
            writer.close()

            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def register_direct(self, peer, reader, writer):
        old = self.direct.get(
            peer
        )

        if old:
            try:
                await old.close()
            except Exception:
                pass

        direct = DirectPeer(
            reader,
            writer,
            peer
        )

        self.direct[
            peer
        ] = direct

        self.direct_fail_until.pop(
            peer,
            None
        )

        self.notify(
            f"[+] P2P connected: {peer}",
            C_GREEN
        )

        try:
            while True:
                frame = await read_frame(
                    reader,
                    MAX_RELAY_BODY
                )

                if frame.get("type") != "env":
                    raise ValueError("invalid p2p frame")

                body = frame.get(
                    "body",
                    ""
                )

                if (
                    not isinstance(
                        body,
                        str
                    ) or
                    len(
                        body.encode()
                    ) > MAX_RELAY_BODY
                ):
                    raise ValueError("p2p body too large")

                await self.handle_envelope(
                    peer,
                    json.loads(
                        body
                    )
                )

        except Exception:
            pass

        finally:
            if self.direct.get(peer) is direct:
                self.direct.pop(
                    peer,
                    None
                )

            await direct.close()

    async def connect_direct(self, peer, host, port):
        if peer in self.direct:
            return True

        try:
            reader, writer = await asyncio.wait_for(
                open_stream(
                    host,
                    int(port),
                    self.proxy_config()
                ),
                timeout=4
            )

            await asyncio.wait_for(
                self.p2p_auth_outgoing(
                    peer,
                    reader,
                    writer
                ),
                timeout=7
            )

            asyncio.create_task(
                self.register_direct(
                    peer,
                    reader,
                    writer
                )
            )

            for _ in range(30):
                if peer in self.direct:
                    return True

                await asyncio.sleep(
                    0.02
                )

            return peer in self.direct

        except Exception:
            return False

    async def ensure_direct(self, peer):
        if peer in self.direct:
            return True

        blocked_until = self.direct_fail_until.get(
            peer,
            0
        )

        if time.time() < blocked_until:
            return False

        route = await self.get_route(
            peer
        )

        if not route:
            self.direct_fail_until[
                peer
            ] = time.time() + 30

            return False

        success = await self.connect_direct(
            peer,
            route[0],
            route[1]
        )

        if not success:
            self.direct_fail_until[
                peer
            ] = time.time() + 60

        return success

    async def send_envelope(self, peer, envelope, prefer_p2p=True):
        body = canonical(
            envelope
        ).decode()

        if len(
            body.encode()
        ) > MAX_RELAY_BODY:
            raise ValueError("envelope too large")

        if prefer_p2p:
            if peer in self.direct:
                try:
                    await self.direct[
                        peer
                    ].send(
                        body
                    )

                    return "p2p"

                except Exception:
                    self.direct.pop(
                        peer,
                        None
                    )

            if await self.ensure_direct(
                peer
            ):
                try:
                    await self.direct[
                        peer
                    ].send(
                        body
                    )

                    return "p2p"

                except Exception:
                    self.direct.pop(
                        peer,
                        None
                    )

        if not self.node_stream:
            raise ConnectionError("no P2P and node unavailable")

        await self.node_stream.send({
            "action": "relay",
            "to": peer,
            "body": body
        })

        return "node"

    async def start_chat(self, peer):
        if not self.identity:
            raise RuntimeError("not connected")

        peer = peer.strip().upper()

        if (
            len(peer) != 32 or
            not re.fullmatch(
                r"[0-9A-F]{32}",
                peer
            )
        ):
            raise ValueError("PeerID must be 32 hex chars")

        with state_lock:
            existing = self.chats.get(
                peer
            )

            if (
                existing and
                existing.get(
                    "status"
                ) in {
                    "secured",
                    "connecting"
                }
            ):
                return

        ephemeral = x25519.X25519PrivateKey.generate()
        nonce = secrets.token_hex(24)

        base = {
            "type": "hello",
            "v": PROTOCOL_VERSION,
            "from": self.identity.peer_id,
            "to": peer,
            "identity": b64e(
                self.identity.public
            ),
            "eph": b64e(
                ephemeral
                .public_key()
                .public_bytes(
                    Encoding.Raw,
                    PublicFormat.Raw
                )
            ),
            "nonce": nonce,
            "ts": int(
                time.time()
            )
        }

        envelope = dict(
            base
        )

        envelope["sig"] = sign_obj(
            self.identity.private,
            base
        )

        with state_lock:
            self.chats[
                peer
            ] = {
                "status": "connecting",
                "role": "initiator",
                "init_eph": ephemeral,
                "hello": base,
                "peer_identity": None,
                "ratchet": None,
                "sas_key": None,
                "sid": None
            }

        await self.send_envelope(
            peer,
            envelope
        )

    async def handle_hello(self, peer, envelope):
        if (
            envelope.get("from") != peer or
            envelope.get("to") != self.identity.peer_id or
            envelope.get("v") != PROTOCOL_VERSION
        ):
            return

        if not now_ok(
            envelope.get(
                "ts"
            )
        ):
            return

        public = b64d(
            envelope.get(
                "identity",
                ""
            )
        )

        ephemeral_public = b64d(
            envelope.get(
                "eph",
                ""
            )
        )

        if (
            len(public) != 32 or
            len(ephemeral_public) != 32 or
            peer_id_from_pub(public) != peer
        ):
            return

        base = dict(
            envelope
        )

        signature = base.pop(
            "sig",
            ""
        )

        try:
            verify_obj(
                public,
                base,
                signature
            )
        except Exception:
            return

        if not self.replay.add((
            "hello",
            peer,
            envelope.get(
                "nonce"
            )
        )):
            return

        public_b64 = b64e(
            public
        )

        if not self.verified_key_ok(
            peer,
            public_b64
        ):
            with state_lock:
                self.chats[
                    peer
                ] = {
                    "status": "compromised",
                    "peer_identity": public_b64
                }

            self.notify(
                f"[!!!] Verified key changed for {peer}.",
                C_RED
            )

            return

        with state_lock:
            current = self.chats.get(
                peer
            )

            if (
                current and
                current.get("status") == "connecting" and
                current.get("role") == "initiator"
            ):
                if self.identity.peer_id < peer:
                    return

        response_ephemeral = x25519.X25519PrivateKey.generate()
        ratchet_private = x25519.X25519PrivateKey.generate()
        nonce2 = secrets.token_hex(24)

        welcome_base = {
            "type": "welcome",
            "v": PROTOCOL_VERSION,
            "from": self.identity.peer_id,
            "to": peer,
            "identity": b64e(
                self.identity.public
            ),
            "init_nonce": envelope[
                "nonce"
            ],
            "resp_nonce": nonce2,
            "init_eph": envelope[
                "eph"
            ],
            "resp_eph": b64e(
                response_ephemeral
                .public_key()
                .public_bytes(
                    Encoding.Raw,
                    PublicFormat.Raw
                )
            ),
            "ratchet": b64e(
                ratchet_private
                .public_key()
                .public_bytes(
                    Encoding.Raw,
                    PublicFormat.Raw
                )
            ),
            "ts": int(
                time.time()
            )
        }

        shared = response_ephemeral.exchange(
            x25519.X25519PublicKey.from_public_bytes(
                ephemeral_public
            )
        )

        transcript = hashlib.sha256(
            canonical(base) +
            canonical(welcome_base)
        ).digest()

        shared_secret = hkdf(
            None,
            shared,
            b"Nios-E2E-Init-v1" +
            transcript
        )

        sid = hashlib.sha256(
            b"Nios-SID-v1" +
            transcript
        ).hexdigest()[:24]

        sas_key = hkdf(
            None,
            shared_secret,
            b"Nios-Stable-SAS-v1" +
            transcript
        )

        ratchet = DoubleRatchet.responder(
            shared_secret,
            ratchet_private,
            sid
        )

        with state_lock:
            self.chats[
                peer
            ] = {
                "status": "secured",
                "role": "responder",
                "peer_identity": public_b64,
                "ratchet": ratchet,
                "sas_key": sas_key,
                "sid": sid
            }

        welcome = dict(
            welcome_base
        )

        welcome["sig"] = sign_obj(
            self.identity.private,
            welcome_base
        )

        await self.send_envelope(
            peer,
            welcome
        )

        self.notify(
            f"[+] Secure session created with {peer}.",
            C_GREEN
        )

    async def handle_welcome(self, peer, envelope):
        if (
            envelope.get("from") != peer or
            envelope.get("to") != self.identity.peer_id or
            envelope.get("v") != PROTOCOL_VERSION
        ):
            return

        if not now_ok(
            envelope.get(
                "ts"
            )
        ):
            return

        with state_lock:
            state = self.chats.get(
                peer
            )

        if (
            not state or
            state.get("status") != "connecting" or
            state.get("role") != "initiator"
        ):
            return

        if (
            envelope.get("init_nonce") !=
            state["hello"]["nonce"] or
            envelope.get("init_eph") !=
            state["hello"]["eph"]
        ):
            return

        public = b64d(
            envelope.get(
                "identity",
                ""
            )
        )

        response_ephemeral = b64d(
            envelope.get(
                "resp_eph",
                ""
            )
        )

        ratchet_public = b64d(
            envelope.get(
                "ratchet",
                ""
            )
        )

        if (
            len(public) != 32 or
            len(response_ephemeral) != 32 or
            len(ratchet_public) != 32 or
            peer_id_from_pub(public) != peer
        ):
            return

        base = dict(
            envelope
        )

        signature = base.pop(
            "sig",
            ""
        )

        try:
            verify_obj(
                public,
                base,
                signature
            )
        except Exception:
            return

        if not self.replay.add((
            "welcome",
            peer,
            envelope.get(
                "resp_nonce"
            )
        )):
            return

        public_b64 = b64e(
            public
        )

        if not self.verified_key_ok(
            peer,
            public_b64
        ):
            with state_lock:
                self.chats[
                    peer
                ] = {
                    "status": "compromised",
                    "peer_identity": public_b64
                }

            self.notify(
                f"[!!!] Verified key changed for {peer}.",
                C_RED
            )

            return

        shared = state[
            "init_eph"
        ].exchange(
            x25519.X25519PublicKey.from_public_bytes(
                response_ephemeral
            )
        )

        transcript = hashlib.sha256(
            canonical(
                state["hello"]
            ) +
            canonical(base)
        ).digest()

        shared_secret = hkdf(
            None,
            shared,
            b"Nios-E2E-Init-v1" +
            transcript
        )

        sid = hashlib.sha256(
            b"Nios-SID-v1" +
            transcript
        ).hexdigest()[:24]

        sas_key = hkdf(
            None,
            shared_secret,
            b"Nios-Stable-SAS-v1" +
            transcript
        )

        ratchet = DoubleRatchet.initiator(
            shared_secret,
            ratchet_public,
            sid
        )

        with state_lock:
            self.chats[
                peer
            ] = {
                "status": "secured",
                "role": "initiator",
                "peer_identity": public_b64,
                "ratchet": ratchet,
                "sas_key": sas_key,
                "sid": sid
            }

        self.notify(
            f"[+] Double Ratchet established with {peer}.",
            C_GREEN
        )

        await self.send_e2e(
            peer,
            "dr_init",
            {
                "ok": True
            }
        )

    async def send_e2e(self, peer, typ, payload):
        with state_lock:
            state = self.chats.get(
                peer
            )

            if (
                not state or
                state.get("status") != "secured"
            ):
                raise RuntimeError("chat is not secured")

            packet = state[
                "ratchet"
            ].encrypt(
                typ,
                payload
            )

        await self.send_envelope(
            peer,
            packet
        )

    async def handle_dr(self, peer, envelope):
        with state_lock:
            state = self.chats.get(
                peer
            )

        if (
            not state or
            state.get("status") != "secured"
        ):
            return

        try:
            with state_lock:
                body = state[
                    "ratchet"
                ].decrypt(
                    envelope
                )

        except Exception as exc:
            with state_lock:
                if peer in self.chats:
                    self.chats[
                        peer
                    ][
                        "status"
                    ] = "compromised"

            direct = self.direct.pop(
                peer,
                None
            )

            if direct:
                await direct.close()

            self.notify(
                f"[!!!] Ratchet validation failed for {peer}: {exc}",
                C_RED
            )

            return

        typ = body.get(
            "t"
        )

        payload = body.get(
            "p"
        )

        if typ == "dr_init":
            self.notify(
                f"[+] Ratchet synchronized with {peer}.",
                C_GREEN
            )

            return

        if typ == "txt":
            text = str(
                payload
            )

            if len(
                text.encode()
            ) > MAX_TEXT:
                return

            self.add_history(
                peer,
                peer,
                text
            )

            if self.active_peer != peer:
                self.notify(
                    f"[!] New message from {peer}",
                    C_YELLOW
                )

            return

        if typ == "cmd":
            await self.handle_cmd(
                peer,
                payload
            )

            return

        if typ == "file_start":
            await self.handle_file_start(
                peer,
                payload
            )

            return

        if typ == "file_chunk":
            await self.handle_file_chunk(
                peer,
                payload
            )

            return

        if typ == "file_end":
            await self.handle_file_end(
                peer,
                payload
            )

    async def handle_cmd(self, peer, payload):
        if not isinstance(
            payload,
            dict
        ):
            return

        op = payload.get(
            "op"
        )

        with state_lock:
            state = self.chats.get(
                peer
            )

            sas = (
                state.get(
                    "sas_key"
                )
                if state
                else None
            )

        if not sas:
            return

        token = b64e(
            hashlib.sha256(
                sas
            ).digest()[:8]
        )

        if op == "check":
            received = str(
                payload.get(
                    "token"
                )
            )

            await self.send_e2e(
                peer,
                "cmd",
                {
                    "op": "check_resp",
                    "ok": hmac.compare_digest(
                        received,
                        token
                    )
                }
            )

        elif op == "check_resp":
            ok = bool(
                payload.get(
                    "ok"
                )
            )

            if ok:
                self.add_history(
                    peer,
                    "System",
                    "In-band check matched. Manual SAS comparison is still required."
                )

            else:
                self.add_history(
                    peer,
                    "System",
                    "Encryption check mismatch. Chat blocked."
                )

                with state_lock:
                    self.chats[
                        peer
                    ][
                        "status"
                    ] = "compromised"

                self.notify(
                    f"[!!!] Check mismatch for {peer}.",
                    C_RED
                )

    async def handle_file_start(self, peer, payload):
        if peer not in self.verified:
            return

        if not isinstance(
            payload,
            dict
        ):
            return

        file_id = str(
            payload.get(
                "id",
                ""
            )
        )

        name = safe_filename(
            payload.get(
                "name",
                "file.bin"
            )
        )

        size = int(
            payload.get(
                "size",
                -1
            )
        )

        sha256_value = str(
            payload.get(
                "sha256",
                ""
            )
        )

        chunks = int(
            payload.get(
                "chunks",
                -1
            )
        )

        if (
            not file_id or
            size < 0 or
            size > MAX_FILE_SIZE or
            chunks < 0 or
            len(sha256_value) != 64
        ):
            return

        path = unique_download_path(
            name
        )

        part = Path(
            str(path) + ".part"
        )

        try:
            if part.exists():
                part.unlink()

            part.touch()

        except OSError:
            return

        self.incoming_files[(
            peer,
            file_id
        )] = {
            "path": path,
            "part": part,
            "size": size,
            "sha256": sha256_value,
            "chunks": chunks,
            "index": 0,
            "written": 0,
            "hash": hashlib.sha256()
        }

        self.notify(
            f"[*] Incoming file from {peer}: {name} ({size} bytes)",
            C_CYAN
        )

    async def handle_file_chunk(self, peer, payload):
        if peer not in self.verified:
            return

        if not isinstance(
            payload,
            dict
        ):
            return

        file_id = str(
            payload.get(
                "id",
                ""
            )
        )

        state = self.incoming_files.get((
            peer,
            file_id
        ))

        if not state:
            return

        index = int(
            payload.get(
                "index",
                -1
            )
        )

        if index != state[
            "index"
        ]:
            self.incoming_files.pop(
                (
                    peer,
                    file_id
                ),
                None
            )

            try:
                state[
                    "part"
                ].unlink()
            except OSError:
                pass

            return

        try:
            data = b64d(
                payload.get(
                    "data",
                    ""
                )
            )
        except Exception:
            return

        if (
            len(data) > FILE_CHUNK or
            state["written"] + len(data) > state["size"]
        ):
            return

        with open(
            state["part"],
            "ab"
        ) as f:
            f.write(data)

        state["hash"].update(
            data
        )

        state["written"] += len(
            data
        )

        state["index"] += 1

    async def handle_file_end(self, peer, payload):
        if peer not in self.verified:
            return

        if not isinstance(
            payload,
            dict
        ):
            return

        file_id = str(
            payload.get(
                "id",
                ""
            )
        )

        state = self.incoming_files.pop(
            (
                peer,
                file_id
            ),
            None
        )

        if not state:
            return

        good = (
            state["written"] == state["size"] and
            state["index"] == state["chunks"] and
            hmac.compare_digest(
                state["hash"].hexdigest(),
                state["sha256"]
            )
        )

        if not good:
            try:
                state[
                    "part"
                ].unlink()
            except OSError:
                pass

            self.notify(
                f"[!] File verification failed from {peer}.",
                C_RED
            )

            return

        os.replace(
            state["part"],
            state["path"]
        )

        self.add_history(
            peer,
            peer,
            f"{state['path'].name} (saved to downloads)",
            True
        )

        self.notify(
            f"[+] File saved: {state['path']}",
            C_GREEN
        )

    async def handle_envelope(self, peer, envelope):
        typ = envelope.get(
            "type"
        )

        try:
            if typ == "hello":
                await self.handle_hello(
                    peer,
                    envelope
                )

            elif typ == "welcome":
                await self.handle_welcome(
                    peer,
                    envelope
                )

            elif typ == "dr":
                await self.handle_dr(
                    peer,
                    envelope
                )

        except Exception as exc:
            self.notify(
                f"[!] Invalid packet from {peer}: {exc}",
                C_RED
            )

    async def send_text(self, peer, text):
        if len(
            text.encode()
        ) > MAX_TEXT:
            raise ValueError("text message too large")

        await self.send_e2e(
            peer,
            "txt",
            text
        )

        self.add_history(
            peer,
            self.identity.peer_id,
            text
        )

    async def send_check(self, peer):
        with state_lock:
            state = self.chats.get(
                peer
            )

            if (
                not state or
                state.get("status") != "secured"
            ):
                raise RuntimeError("chat not secured")

            token = b64e(
                hashlib.sha256(
                    state["sas_key"]
                ).digest()[:8]
            )

        self.add_history(
            peer,
            "System",
            "In-band check sent. Manual SAS is still authoritative."
        )

        await self.send_e2e(
            peer,
            "cmd",
            {
                "op": "check",
                "token": token
            }
        )

    async def send_file(self, peer, path):
        path = Path(path)

        if peer not in self.verified:
            raise PermissionError("verify peer before file transfer")

        if not path.exists() or not path.is_file():
            raise FileNotFoundError(
                str(path)
            )

        size = path.stat().st_size

        if size > MAX_FILE_SIZE:
            raise ValueError(
                f"file too large, max {MAX_FILE_SIZE} bytes"
            )

        hasher = hashlib.sha256()

        with open(
            path,
            "rb"
        ) as f:
            while True:
                chunk = f.read(
                    1024 * 1024
                )

                if not chunk:
                    break

                hasher.update(
                    chunk
                )

        total_chunks = (
            size +
            FILE_CHUNK -
            1
        ) // FILE_CHUNK

        file_id = uuid.uuid4().hex

        await self.send_e2e(
            peer,
            "file_start",
            {
                "id": file_id,
                "name": path.name,
                "size": size,
                "sha256": hasher.hexdigest(),
                "chunks": total_chunks
            }
        )

        with open(
            path,
            "rb"
        ) as f:
            index = 0

            while True:
                chunk = f.read(
                    FILE_CHUNK
                )

                if not chunk:
                    break

                await self.send_e2e(
                    peer,
                    "file_chunk",
                    {
                        "id": file_id,
                        "index": index,
                        "data": b64e(
                            chunk
                        )
                    }
                )

                index += 1

                if total_chunks:
                    pct = int(
                        index *
                        100 /
                        total_chunks
                    )

                    print(
                        f"\r{C_CYAN}"
                        f"Sending {path.name}: {pct}%"
                        f"{C_RESET}",
                        end="",
                        flush=True
                    )

        await self.send_e2e(
            peer,
            "file_end",
            {
                "id": file_id
            }
        )

        print()

        self.add_history(
            peer,
            self.identity.peer_id,
            path.name,
            True
        )

    async def manual_direct(self, peer, host, port):
        success = await self.connect_direct(
            peer,
            host,
            int(port)
        )

        if not success:
            raise ConnectionError("direct connection failed")

    async def start_embedded_node(self, port=7234):
        if self.embedded_node:
            return self.embedded_node.public_key_b64()

        node = NodeServer()

        await node.start(
            "0.0.0.0",
            int(port)
        )

        self.embedded_node = node

        return node.public_key_b64()

    async def stop_embedded_node(self):
        if self.embedded_node:
            await self.embedded_node.stop()
            self.embedded_node = None


def run_coro(loop, coroutine, timeout=None):
    future = asyncio.run_coroutine_threadsafe(
        coroutine,
        loop
    )

    return future.result(
        timeout
    )


def loop_thread(loop):
    asyncio.set_event_loop(
        loop
    )

    loop.run_forever()


def show_chat(app, peer):
    clear_screen()

    with state_lock:
        state = app.chats.get(
            peer,
            {}
        )

        history = list(
            app.history.get(
                peer,
                []
            )
        )

        status = state.get(
            "status",
            "unknown"
        )

        sas = state.get(
            "sas_key"
        )

        peer_identity = state.get(
            "peer_identity"
        )

    verified = peer in app.verified

    route = (
        "P2P"
        if peer in app.direct
        else "NODE"
    )

    print(
        f"{C_BLUE}{C_BOLD}"
        f"--- CHAT: {peer} ---"
        f"{C_RESET}"
    )

    print(
        f"Status: {status} | "
        f"Verified: {'yes' if verified else 'no'} | "
        f"Route: {route}"
    )

    if sas:
        print(
            f"SAS: "
            f"{C_GREEN}"
            f"{sas_words(sas)}"
            f"{C_RESET}"
        )

    if peer_identity:
        try:
            print(
                "Peer fingerprint: "
                +
                format_fingerprint(
                    b64d(
                        peer_identity
                    )
                )
            )
        except Exception:
            pass

    print(
        f"\n{C_YELLOW}"
        f"/b | /verify | /check | "
        f"/f <path> | "
        f"/direct <host> <port> | /info"
        f"{C_RESET}\n"
    )

    for message in history:
        if (
            app.identity and
            message["from"] ==
            app.identity.peer_id
        ):
            name = "You"
            color = C_GREEN

        elif message["from"] == "System":
            name = "System"
            color = C_YELLOW

        else:
            name = "Peer"
            color = C_CYAN

        if message["is_file"]:
            print(
                f"{color}[{name}]:"
                f"{C_RESET} "
                f"{C_YELLOW}[FILE: "
                f"{message['content']}]"
                f"{C_RESET}"
            )

        else:
            print(
                f"{color}[{name}]:"
                f"{C_RESET} "
                f"{message['content']}"
            )

    print(
        "\n> ",
        end="",
        flush=True
    )


def chat_loop(app, loop, peer):
    app.active_peer = peer

    while True:
        show_chat(
            app,
            peer
        )

        text = input().strip()

        if text in {
            "/b",
            "/back"
        }:
            break

        if not text:
            continue

        with state_lock:
            state = app.chats.get(
                peer,
                {}
            )

            status = state.get(
                "status"
            )

        if text == "/info":
            continue

        if status == "compromised":
            print(
                f"{C_RED}"
                f"Chat is blocked."
                f"{C_RESET}"
            )

            input(
                "Enter..."
            )

            continue

        if text == "/verify":
            with state_lock:
                state = app.chats.get(
                    peer,
                    {}
                )

                if (
                    state.get("status") != "secured" or
                    not state.get("peer_identity")
                ):
                    success = False

                else:
                    app.verified[
                        peer
                    ] = state[
                        "peer_identity"
                    ]

                    app.cfg[
                        "verified"
                    ] = app.verified

                    app.save_cfg()

                    success = True

            if success:
                print(
                    f"{C_GREEN}"
                    f"Peer verified."
                    f"{C_RESET}"
                )

            else:
                print(
                    f"{C_RED}"
                    f"Chat is not secured."
                    f"{C_RESET}"
                )

            input(
                "Enter..."
            )

            continue

        if text == "/check":
            try:
                run_coro(
                    loop,
                    app.send_check(
                        peer
                    ),
                    10
                )

            except Exception as error:
                print(
                    f"{C_RED}"
                    f"{error}"
                    f"{C_RESET}"
                )

                input(
                    "Enter..."
                )

            continue

        if text.startswith(
            "/f "
        ):
            path = text[
                3:
            ].strip()

            try:
                run_coro(
                    loop,
                    app.send_file(
                        peer,
                        path
                    )
                )

            except Exception as error:
                print(
                    f"{C_RED}"
                    f"{error}"
                    f"{C_RESET}"
                )

                input(
                    "Enter..."
                )

            continue

        if text.startswith(
            "/direct "
        ):
            parts = text.split()

            if len(parts) != 3:
                print(
                    "Usage: /direct host port"
                )

                input(
                    "Enter..."
                )

                continue

            try:
                run_coro(
                    loop,
                    app.manual_direct(
                        peer,
                        parts[1],
                        int(
                            parts[2]
                        )
                    ),
                    12
                )

            except Exception as error:
                print(
                    f"{C_RED}"
                    f"{error}"
                    f"{C_RESET}"
                )

                input(
                    "Enter..."
                )

            continue

        if status != "secured":
            print(
                f"{C_YELLOW}"
                f"Secure session isn't ready."
                f"{C_RESET}"
            )

            input(
                "Enter..."
            )

            continue

        try:
            run_coro(
                loop,
                app.send_text(
                    peer,
                    text
                ),
                20
            )

        except Exception as error:
            print(
                f"{C_RED}"
                f"{error}"
                f"{C_RESET}"
            )

            input(
                "Enter..."
            )

    app.active_peer = None


def session_menu(app, loop):
    while app.node_stream:
        clear_screen()

        peer_id = (
            app.identity.peer_id
            if app.identity
            else "-"
        )

        print(
            f"{C_BLUE}{C_BOLD}"
            f"--- Session ---"
            f"{C_RESET}"
        )

        print(
            f"Your PeerID: "
            f"{C_GREEN}"
            f"{peer_id}"
            f"{C_RESET}"
        )

        print(
            f"P2P listen port: "
            f"{app.p2p_port}"
        )

        proxy = app.cfg.get(
            "proxy",
            {}
        )

        if proxy.get(
            "enabled"
        ):
            print(
                f"{C_MAGENTA}"
                f"SOCKS5 enabled: node sees "
                f"the proxy connection IP."
                f"{C_RESET}"
            )

            print(
                f"{C_YELLOW}"
                f"The proxy itself can still "
                f"see your source IP."
                f"{C_RESET}"
            )

        print(
            "\n1. New chat"
        )
        print(
            "2. Active chats"
        )
        print(
            "3. Security overview"
        )
        print(
            "4. Disconnect"
        )

        choice = input(
            "\n> "
        ).strip()

        if choice == "1":
            peer = input(
                "PeerID: "
            ).strip().upper()

            try:
                run_coro(
                    loop,
                    app.start_chat(
                        peer
                    ),
                    15
                )

                chat_loop(
                    app,
                    loop,
                    peer
                )

            except Exception as error:
                print(
                    f"{C_RED}"
                    f"{error}"
                    f"{C_RESET}"
                )

                input(
                    "Enter..."
                )

        elif choice == "2":
            with state_lock:
                peers = list(
                    app.chats.keys()
                )

            if not peers:
                print(
                    "No chats."
                )

                input(
                    "Enter..."
                )

                continue

            clear_screen()

            for index, peer in enumerate(
                peers
            ):
                with state_lock:
                    state = app.chats.get(
                        peer,
                        {}
                    )

                verified = (
                    "Verified"
                    if peer in app.verified
                    else "Unverified"
                )

                route = (
                    "P2P"
                    if peer in app.direct
                    else "NODE"
                )

                print(
                    f"{index}. "
                    f"{peer} "
                    f"[{verified}] "
                    f"[{state.get('status')}] "
                    f"[{route}]"
                )

            selected = input(
                "\nNumber or b: "
            ).strip()

            if (
                selected.isdigit() and
                int(selected) < len(peers)
            ):
                chat_loop(
                    app,
                    loop,
                    peers[
                        int(
                            selected
                        )
                    ]
                )

        elif choice == "3":
            clear_screen()

            print(
                f"{C_BLUE}"
                f"--- Security ---"
                f"{C_RESET}\n"
            )

            print(
                "Node transport uses pinned X25519 + AES-GCM."
            )

            print(
                "Peer identities use Ed25519 signatures."
            )

            print(
                "Initial E2E handshake uses ephemeral X25519."
            )

            print(
                "Messages use a DH Double Ratchet with separate send and receive chains."
            )

            print(
                "Skipped message keys are bounded and one-time use."
            )

            print(
                "SAS is stable for the current E2E session."
            )

            print(
                "P2P TCP is attempted before node relay."
            )

            print(
                "If NAT, CGNAT or firewall prevents direct TCP, relay fallback is automatic."
            )

            print(
                "Direct P2P reveals the endpoints to each other."
            )

            print(
                "SOCKS5 can hide your direct connection IP from the node, but the proxy sees it."
            )

            print(
                "This protocol is custom and has not received an independent cryptographic audit."
            )

            input(
                "\nEnter..."
            )

        elif choice == "4":
            run_coro(
                loop,
                app.disconnect(),
                10
            )

            break


def proxy_menu(app):
    clear_screen()

    current = app.cfg.get(
        "proxy",
        {}
    )

    print(
        f"{C_BLUE}"
        f"--- SOCKS5 Privacy Proxy ---"
        f"{C_RESET}\n"
    )

    print(
        "Use only a SOCKS5 proxy you are legally permitted to use."
    )

    print(
        "The node will normally see the proxy connection IP instead of your direct IP."
    )

    print(
        "The proxy itself can still see your source IP and destination."
    )

    print(
        "This improves network privacy from the node; it does not provide anonymity.\n"
    )

    enabled = input(
        f"Enable SOCKS5? "
        f"[{'y' if current.get('enabled') else 'n'}] "
        f"(y/n): "
    ).strip().lower()

    if enabled not in {
        "y",
        "n"
    }:
        enabled = (
            "y"
            if current.get(
                "enabled"
            )
            else "n"
        )

    if enabled == "n":
        app.cfg[
            "proxy"
        ] = {
            "enabled": False
        }

        app.proxy_runtime_password = ""
        app.save_cfg()
        return

    host = input(
        f"Proxy host "
        f"[{current.get('host', '127.0.0.1')}]: "
    ).strip() or current.get(
        "host",
        "127.0.0.1"
    )

    port_input = input(
        f"Proxy port "
        f"[{current.get('port', 1080)}]: "
    ).strip()

    port = (
        int(port_input)
        if port_input
        else int(
            current.get(
                "port",
                1080
            )
        )
    )

    username = input(
        f"Username "
        f"[{current.get('username', '')}]: "
    ).strip() or current.get(
        "username",
        ""
    )

    password = input(
        "Password "
        "(kept only in memory, blank if none): "
    )

    app.proxy_runtime_password = password

    app.cfg[
        "proxy"
    ] = {
        "enabled": True,
        "host": host,
        "port": port,
        "username": username
    }

    app.save_cfg()


async def standalone_node(port):
    node = NodeServer()

    await node.start(
        "0.0.0.0",
        port
    )

    print(
        f"PORT: {port}"
    )

    print(
        f"NODE KEY: "
        f"{node.public_key_b64()}"
    )

    print(
        "Press Ctrl+C to stop."
    )

    try:
        await asyncio.Event().wait()

    finally:
        await node.stop()


def main():
    if (
        len(sys.argv) >= 2 and
        sys.argv[1] == "--node"
    ):
        port = (
            int(
                sys.argv[2]
            )
            if len(sys.argv) >= 3
            else 7234
        )

        try:
            asyncio.run(
                standalone_node(
                    port
                )
            )

        except KeyboardInterrupt:
            pass

        return

    loop = asyncio.new_event_loop()

    thread = threading.Thread(
        target=loop_thread,
        args=(loop,),
        daemon=True
    )

    thread.start()

    app = MessengerApp(
        loop
    )

    while True:
        clear_screen()

        print(
            f"{C_BLUE}{C_BOLD}"
            f"--- Nios E2E Manager ---"
            f"{C_RESET}"
        )

        print(
            f"Downloads: {DOWNLOADS}\n"
        )

        print(
            "1. Connect to node"
        )

        print(
            "2. Connect with ephemeral identity"
        )

        print(
            "3. Start embedded node"
        )

        print(
            "4. Create node installers"
        )

        print(
            "5. SOCKS5 privacy settings"
        )

        print(
            "6. Exit"
        )

        if app.embedded_node:
            print(
                f"\n{C_GREEN}"
                f"Embedded node is running."
                f"{C_RESET}"
            )

        choice = input(
            "\n> "
        ).strip()

        if choice in {
            "1",
            "2"
        }:
            ephemeral = choice == "2"

            saved_host = app.cfg.get(
                "host",
                ""
            )

            saved_port = app.cfg.get(
                "port",
                7234
            )

            saved_key = app.cfg.get(
                "node_key",
                ""
            )

            host = input(
                f"Host [{saved_host}]: "
            ).strip() or saved_host

            port_input = input(
                f"Port [{saved_port}]: "
            ).strip()

            port = (
                int(port_input)
                if port_input
                else int(saved_port)
            )

            display_key = (
                saved_key[:14] + "..."
                if saved_key
                else ""
            )

            key = input(
                f"Node key "
                f"[{display_key}]: "
            ).strip() or saved_key

            if not host or not key:
                print(
                    f"{C_RED}"
                    f"Host and node key required."
                    f"{C_RESET}"
                )

                input(
                    "Enter..."
                )

                continue

            proxy = app.cfg.get(
                "proxy",
                {}
            )

            if (
                proxy.get("enabled") and
                proxy.get("username") and
                not app.proxy_runtime_password
            ):
                app.proxy_runtime_password = input(
                    "SOCKS5 password for this run: "
                )

            try:
                run_coro(
                    loop,
                    app.connect_node(
                        host,
                        port,
                        key,
                        ephemeral
                    ),
                    20
                )

                session_menu(
                    app,
                    loop
                )

            except Exception as error:
                print(
                    f"{C_RED}"
                    f"Connection failed: "
                    f"{error}"
                    f"{C_RESET}"
                )

                try:
                    run_coro(
                        loop,
                        app.disconnect(),
                        8
                    )
                except Exception:
                    pass

                input(
                    "Enter..."
                )

        elif choice == "3":
            port_input = input(
                "Embedded node port [7234]: "
            ).strip()

            port = (
                int(port_input)
                if port_input
                else 7234
            )

            try:
                key = run_coro(
                    loop,
                    app.start_embedded_node(
                        port
                    ),
                    10
                )

                print(
                    f"{C_GREEN}"
                    f"Embedded node started."
                    f"{C_RESET}"
                )

                print(
                    "Local host: 127.0.0.1"
                )

                print(
                    f"Port: {port}"
                )

                print(
                    f"Node key: {key}"
                )

                print(
                    "For remote users the port must be reachable from their network."
                )

            except Exception as error:
                print(
                    f"{C_RED}"
                    f"{error}"
                    f"{C_RESET}"
                )

            input(
                "\nEnter..."
            )

        elif choice == "4":
            port_input = input(
                "Node port for installers [7234]: "
            ).strip()

            port = (
                int(port_input)
                if port_input
                else 7234
            )

            try:
                win_path, lin_path = app.export_node_installers(
                    port
                )

                print(
                    f"{C_GREEN}"
                    f"[+] Installers created."
                    f"{C_RESET}\n"
                )

                print(
                    f"Windows: {win_path}"
                )

                print(
                    f"Linux:   {lin_path}"
                )

                print(
                    "\nThe full server-capable source is embedded inside both installers."
                )

                print(
                    "Windows BAT requests administrator rights, installs cryptography, opens the firewall port and launches the node."
                )

                print(
                    "Linux SH installs Python/pip if needed, installs cryptography, attempts firewall configuration and launches the node."
                )

                print(
                    "Router NAT or CGNAT cannot be fixed automatically by these scripts."
                )

            except Exception as error:
                print(
                    f"{C_RED}"
                    f"Export failed: "
                    f"{error}"
                    f"{C_RESET}"
                )

            input(
                "\nEnter..."
            )

        elif choice == "5":
            try:
                proxy_menu(
                    app
                )

            except Exception as error:
                print(
                    f"{C_RED}"
                    f"{error}"
                    f"{C_RESET}"
                )

                input(
                    "Enter..."
                )

        elif choice == "6":
            try:
                run_coro(
                    loop,
                    app.disconnect(),
                    8
                )

                run_coro(
                    loop,
                    app.stop_embedded_node(),
                    8
                )

            except Exception:
                pass

            loop.call_soon_threadsafe(
                loop.stop
            )

            thread.join(
                timeout=2
            )

            break


if __name__ == "__main__":
    main()
