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
import ipaddress
import uuid
import shutil
import stat
import concurrent.futures
from pathlib import Path
from collections import deque

from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
from cryptography.hazmat.primitives.serialization import PublicFormat, Encoding, PrivateFormat, NoEncryption
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

if os.name == "nt":
    os.system("")

def get_data_dir():
    if os.name == "nt":
        root = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "Nios"
    elif sys.platform == "darwin":
        root = Path.home() / "Library" / "Application Support" / "Nios"
    else:
        xdg = os.environ.get("XDG_DATA_HOME")
        root = Path(xdg) / "nios" if xdg else Path.home() / ".local" / "share" / "nios"

    root.mkdir(parents=True, exist_ok=True)

    if os.name != "nt":
        try:
            os.chmod(root, 0o700)
        except OSError:
            pass

    return root

DATA_DIR = get_data_dir()
DOWNLOADS = DATA_DIR / "downloads"
DOWNLOADS.mkdir(parents=True, exist_ok=True)

if os.name != "nt":
    try:
        os.chmod(DOWNLOADS, 0o700)
    except OSError:
        pass

CONFIG_PATH = DATA_DIR / "config.json"
IDENTITY_PATH = DATA_DIR / "identity.bin"
NODE_KEY_PATH = DATA_DIR / "node_server.bin"

C_BLUE = "\033[94m"
C_GREEN = "\033[92m"
C_RED = "\033[91m"
C_YELLOW = "\033[93m"
C_CYAN = "\033[96m"
C_MAGENTA = "\033[95m"
C_WHITE = "\033[97m"
C_BOLD = "\033[1m"
C_RESET = "\033[0m"

PROTOCOL_VERSION = 2

MAX_FRAME = 1024 * 1024
MAX_RELAY_BODY = 720 * 1024
MAX_TEXT = 128 * 1024

MAX_FILE_SIZE = 512 * 1024 * 1024
FILE_CHUNK = 96 * 1024
MAX_PENDING_FILE_OFFERS_PER_PEER = 4
MAX_ACTIVE_FILES_PER_PEER = 2
MAX_ACTIVE_FILES_TOTAL = 8
MAX_INCOMING_RESERVED = 1024 * 1024 * 1024
FILE_IDLE_TIMEOUT = 120
FILE_FREE_SPACE_MARGIN = 64 * 1024 * 1024

MAX_SKIP = 1000
MAX_SKIPPED_KEYS = 4000

HANDSHAKE_TTL = 180
P2P_GRANT_TTL = 90

NODE_MAX_CLIENTS = 512
NODE_MAX_CONNECTIONS_PER_IP = 8
NODE_MAX_HANDSHAKES = 64
NODE_IDLE_TIMEOUT = 100
NODE_RATE_WINDOW = 10
NODE_RATE_MESSAGES = 600
NODE_RATE_BYTES = 24 * 1024 * 1024

P2P_MAX_HANDSHAKES = 32
P2P_IP_WINDOW = 60
P2P_IP_LIMIT = 30

CRYPTO_REQUIREMENT = "cryptography>=42,<50"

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


class DuplicateMessage(Exception):
    pass


class OldSession(Exception):
    pass


class InvalidCiphertext(Exception):
    pass


class RatchetStateError(Exception):
    pass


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
    if isinstance(text, str):
        text = text.encode()

    return base64.b64decode(
        text,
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
        b"Nios-DoubleRatchet-RK-v2",
        64
    )

    return out[:32], out[32:]


def kdf_ck(chain_key):
    next_ck = hmac.new(
        chain_key,
        b"\x01",
        hashlib.sha256
    ).digest()

    message_key = hmac.new(
        chain_key,
        b"\x02",
        hashlib.sha256
    ).digest()

    return next_ck, message_key


def random_aead_encrypt(key, plaintext, aad=None):
    nonce = os.urandom(12)

    return nonce + AESGCM(key).encrypt(
        nonce,
        plaintext,
        aad
    )


def random_aead_decrypt(key, ciphertext, aad=None):
    if len(ciphertext) < 28:
        raise ValueError("ciphertext too short")

    return AESGCM(key).decrypt(
        ciphertext[:12],
        ciphertext[12:],
        aad
    )


def sequence_nonce(sequence):
    return b"\x00\x00\x00\x00" + int(sequence).to_bytes(
        8,
        "big"
    )


def safe_regular_file(path):
    path = Path(path)

    if not path.exists():
        return False

    if path.is_symlink():
        raise RuntimeError(
            f"Refusing symlink secret file: {path}"
        )

    st = path.stat()

    if not stat.S_ISREG(st.st_mode):
        raise RuntimeError(
            f"Secret path is not a regular file: {path}"
        )

    return True


def secure_write_file(path, data):
    path = Path(path)
    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    if path.exists() and path.is_symlink():
        raise RuntimeError(
            f"Refusing symlink path: {path}"
        )

    tmp = path.parent / (
        path.name +
        "." +
        secrets.token_hex(8) +
        ".tmp"
    )

    flags = (
        os.O_WRONLY |
        os.O_CREAT |
        os.O_EXCL
    )

    if hasattr(
        os,
        "O_NOFOLLOW"
    ):
        flags |= os.O_NOFOLLOW

    fd = os.open(
        tmp,
        flags,
        0o600
    )

    try:
        with os.fdopen(
            fd,
            "wb",
            closefd=True
        ) as f:
            f.write(data)
            f.flush()
            os.fsync(
                f.fileno()
            )

        os.replace(
            tmp,
            path
        )

        if os.name != "nt":
            os.chmod(
                path,
                0o600
            )

    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def atomic_write_json(path, obj):
    secure_write_file(
        path,
        json.dumps(
            obj,
            ensure_ascii=False,
            indent=2
        ).encode()
    )


def load_json(path, default):
    try:
        path = Path(path)

        if not path.exists():
            return default

        if path.is_symlink():
            return default

        with open(
            path,
            "r",
            encoding="utf-8"
        ) as f:
            obj = json.load(f)

        return obj if isinstance(
            obj,
            type(default)
        ) else default

    except Exception:
        return default


if os.name == "nt":
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_ubyte))
        ]

    def dpapi_protect(data):
        source_buffer = (
            ctypes.c_ubyte *
            len(data)
        ).from_buffer_copy(
            data
        )

        source_blob = DATA_BLOB(
            len(data),
            ctypes.cast(
                source_buffer,
                ctypes.POINTER(
                    ctypes.c_ubyte
                )
            )
        )

        output_blob = DATA_BLOB()

        ok = ctypes.windll.crypt32.CryptProtectData(
            ctypes.byref(
                source_blob
            ),
            "Nios Secret",
            None,
            None,
            None,
            0,
            ctypes.byref(
                output_blob
            )
        )

        if not ok:
            raise RuntimeError(
                "CryptProtectData failed"
            )

        try:
            return ctypes.string_at(
                output_blob.pbData,
                output_blob.cbData
            )
        finally:
            ctypes.windll.kernel32.LocalFree(
                output_blob.pbData
            )

    def dpapi_unprotect(data):
        source_buffer = (
            ctypes.c_ubyte *
            len(data)
        ).from_buffer_copy(
            data
        )

        source_blob = DATA_BLOB(
            len(data),
            ctypes.cast(
                source_buffer,
                ctypes.POINTER(
                    ctypes.c_ubyte
                )
            )
        )

        output_blob = DATA_BLOB()

        ok = ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(
                source_blob
            ),
            None,
            None,
            None,
            None,
            0,
            ctypes.byref(
                output_blob
            )
        )

        if not ok:
            raise RuntimeError(
                "CryptUnprotectData failed"
            )

        try:
            return ctypes.string_at(
                output_blob.pbData,
                output_blob.cbData
            )
        finally:
            ctypes.windll.kernel32.LocalFree(
                output_blob.pbData
            )

else:
    def dpapi_protect(data):
        return data

    def dpapi_unprotect(data):
        return data


def save_secret(path, raw):
    secure_write_file(
        path,
        dpapi_protect(
            raw
        )
    )


def load_secret(path):
    if not safe_regular_file(
        path
    ):
        return None

    return dpapi_unprotect(
        Path(path).read_bytes()
    )


def safe_filename(name):
    raw = os.path.basename(
        str(name).replace(
            "\\",
            "/"
        )
    )

    raw = re.sub(
        r"[^a-zA-Z0-9А-Яа-я_\-. ()]",
        "_",
        raw
    )

    return raw[:180] or "file.bin"


def unique_download_path(name):
    name = safe_filename(
        name
    )

    path = DOWNLOADS / name

    if not path.exists():
        return path

    stem = path.stem
    suffix = path.suffix

    for i in range(
        1,
        10000
    ):
        candidate = DOWNLOADS / (
            f"{stem}_{i}{suffix}"
        )

        if not candidate.exists():
            return candidate

    return DOWNLOADS / (
        f"{stem}_"
        f"{uuid.uuid4().hex[:8]}"
        f"{suffix}"
    )


def sas_word_list(key):
    raw = hkdf(
        None,
        key,
        b"Nios-Stable-SAS-Words-v2",
        8
    )

    return [
        WORDLIST[
            value & 63
        ]
        for value in raw
    ]


def sas_words(key):
    return " | ".join(
        sas_word_list(
            key
        )
    )


def format_fingerprint(pub):
    hx = hashlib.sha256(
        pub
    ).hexdigest().upper()

    return " ".join(
        hx[i:i + 4]
        for i in range(
            0,
            len(hx),
            4
        )
    )


def sign_obj(private_key, obj):
    return b64e(
        private_key.sign(
            canonical(
                obj
            )
        )
    )


def verify_obj(public_bytes, obj, signature_b64):
    public_key = (
        ed25519
        .Ed25519PublicKey
        .from_public_bytes(
            public_bytes
        )
    )

    public_key.verify(
        b64d(
            signature_b64
        ),
        canonical(
            obj
        )
    )


def now_ok(ts, ttl=HANDSHAKE_TTL):
    try:
        return abs(
            time.time() -
            float(ts)
        ) <= ttl

    except Exception:
        return False


class ReplayCache:
    def __init__(self):
        self.items = {}

    def add(self, key, ttl=HANDSHAKE_TTL):
        now = time.time()
        previous = self.items.get(
            key
        )

        if (
            previous is not None and
            now - previous < ttl
        ):
            return False

        self.items[
            key
        ] = now

        if len(
            self.items
        ) > 6000:
            cutoff = now - max(
                ttl * 2,
                600
            )

            self.items = {
                k: v
                for k, v
                in self.items.items()
                if v >= cutoff
            }

        return True


class SlidingRate:
    def __init__(
        self,
        window,
        max_messages,
        max_bytes
    ):
        self.window = window
        self.max_messages = max_messages
        self.max_bytes = max_bytes
        self.events = deque()
        self.total_bytes = 0

    def allow(self, size):
        now = time.monotonic()

        while (
            self.events and
            now -
            self.events[0][0] >
            self.window
        ):
            _, old_size = (
                self.events.popleft()
            )

            self.total_bytes -= old_size

        if (
            len(
                self.events
            ) >= self.max_messages or
            self.total_bytes +
            size >
            self.max_bytes
        ):
            return False

        self.events.append(
            (
                now,
                size
            )
        )

        self.total_bytes += size

        return True


async def read_exact(reader, size):
    return await reader.readexactly(
        size
    )


async def write_frame(writer, obj, max_size=MAX_FRAME):
    raw = canonical(
        obj
    )

    if len(
        raw
    ) > max_size:
        raise ValueError(
            "frame too large"
        )

    writer.write(
        len(
            raw
        ).to_bytes(
            4,
            "big"
        ) +
        raw
    )

    await writer.drain()


async def read_frame(reader, max_size=MAX_FRAME):
    raw_len = await read_exact(
        reader,
        4
    )

    size = int.from_bytes(
        raw_len,
        "big"
    )

    if (
        size <= 0 or
        size > max_size
    ):
        raise ValueError(
            "invalid frame size"
        )

    raw = await read_exact(
        reader,
        size
    )

    return json.loads(
        raw.decode()
    )


async def open_stream(
    host,
    port,
    proxy=None
):
    if (
        not proxy or
        not proxy.get(
            "enabled"
        )
    ):
        return await asyncio.open_connection(
            host,
            int(
                port
            )
        )

    proxy_host = proxy.get(
        "host"
    )

    proxy_port = int(
        proxy.get(
            "port",
            1080
        )
    )

    username = proxy.get(
        "username"
    ) or ""

    password = proxy.get(
        "password"
    ) or ""

    reader, writer = (
        await asyncio.open_connection(
            proxy_host,
            proxy_port
        )
    )

    methods = [
        0
    ]

    if username:
        methods.append(
            2
        )

    writer.write(
        bytes([
            5,
            len(
                methods
            ),
            *methods
        ])
    )

    await writer.drain()

    response = await read_exact(
        reader,
        2
    )

    if (
        response[0] != 5 or
        response[1] == 255
    ):
        writer.close()
        await writer.wait_closed()

        raise ConnectionError(
            "SOCKS5 negotiation failed"
        )

    if response[1] == 2:
        user_bytes = username.encode()
        pass_bytes = password.encode()

        if (
            len(
                user_bytes
            ) > 255 or
            len(
                pass_bytes
            ) > 255
        ):
            raise ValueError(
                "SOCKS5 credentials too long"
            )

        writer.write(
            bytes([
                1,
                len(
                    user_bytes
                )
            ]) +
            user_bytes +
            bytes([
                len(
                    pass_bytes
                )
            ]) +
            pass_bytes
        )

        await writer.drain()

        auth_response = (
            await read_exact(
                reader,
                2
            )
        )

        if auth_response != b"\x01\x00":
            writer.close()
            await writer.wait_closed()

            raise ConnectionError(
                "SOCKS5 authentication failed"
            )

    try:
        ip = ipaddress.ip_address(
            host
        )

        if ip.version == 4:
            atyp = 1
            address = ip.packed

        else:
            atyp = 4
            address = ip.packed

    except ValueError:
        host_bytes = host.encode(
            "idna"
        )

        if len(
            host_bytes
        ) > 255:
            raise ValueError(
                "destination hostname too long"
            )

        atyp = 3

        address = (
            bytes([
                len(
                    host_bytes
                )
            ]) +
            host_bytes
        )

    writer.write(
        b"\x05\x01\x00" +
        bytes([
            atyp
        ]) +
        address +
        int(
            port
        ).to_bytes(
            2,
            "big"
        )
    )

    await writer.drain()

    head = await read_exact(
        reader,
        4
    )

    if (
        head[0] != 5 or
        head[1] != 0
    ):
        writer.close()
        await writer.wait_closed()

        raise ConnectionError(
            f"SOCKS5 connect failed: "
            f"{head[1]}"
        )

    if head[3] == 1:
        await read_exact(
            reader,
            4
        )

    elif head[3] == 3:
        size = (
            await read_exact(
                reader,
                1
            )
        )[0]

        await read_exact(
            reader,
            size
        )

    elif head[3] == 4:
        await read_exact(
            reader,
            16
        )

    else:
        raise ConnectionError(
            "invalid SOCKS5 address type"
        )

    await read_exact(
        reader,
        2
    )

    return reader, writer


class SecureStream:
    def __init__(
        self,
        reader,
        writer,
        send_key,
        recv_key,
        send_label,
        recv_label
    ):
        self.reader = reader
        self.writer = writer
        self.send_key = send_key
        self.recv_key = recv_key
        self.send_label = send_label
        self.recv_label = recv_label
        self.send_sequence = 0
        self.recv_sequence = 0
        self.send_lock = asyncio.Lock()
        self.last_rx_size = 0

    def make_aad(
        self,
        label,
        sequence
    ):
        return (
            b"Nios-Node-Transport-v2|" +
            label +
            b"|" +
            int(
                sequence
            ).to_bytes(
                8,
                "big"
            )
        )

    async def send(self, obj):
        raw = canonical(
            obj
        )

        if len(
            raw
        ) > MAX_FRAME:
            raise ValueError(
                "secure frame too large"
            )

        async with self.send_lock:
            sequence = self.send_sequence
            nonce = sequence_nonce(
                sequence
            )

            aad = self.make_aad(
                self.send_label,
                sequence
            )

            encrypted = AESGCM(
                self.send_key
            ).encrypt(
                nonce,
                raw,
                aad
            )

            frame = (
                sequence.to_bytes(
                    8,
                    "big"
                ) +
                encrypted
            )

            self.writer.write(
                len(
                    frame
                ).to_bytes(
                    4,
                    "big"
                ) +
                frame
            )

            await self.writer.drain()

            self.send_sequence += 1

    async def recv(self):
        raw_len = await read_exact(
            self.reader,
            4
        )

        size = int.from_bytes(
            raw_len,
            "big"
        )

        if (
            size < 24 or
            size > MAX_FRAME + 64
        ):
            raise ValueError(
                "invalid secure frame size"
            )

        frame = await read_exact(
            self.reader,
            size
        )

        self.last_rx_size = size

        sequence = int.from_bytes(
            frame[:8],
            "big"
        )

        if sequence != self.recv_sequence:
            raise ConnectionError(
                "transport sequence mismatch"
            )

        nonce = sequence_nonce(
            sequence
        )

        aad = self.make_aad(
            self.recv_label,
            sequence
        )

        raw = AESGCM(
            self.recv_key
        ).decrypt(
            nonce,
            frame[8:],
            aad
        )

        self.recv_sequence += 1

        if len(
            raw
        ) > MAX_FRAME:
            raise ValueError(
                "secure frame too large"
            )

        obj = json.loads(
            raw.decode()
        )

        if not isinstance(
            obj,
            dict
        ):
            raise ValueError(
                "secure frame must contain object"
            )

        return obj

    async def close(self):
        self.writer.close()

        try:
            await self.writer.wait_closed()
        except Exception:
            pass


async def node_client_handshake(
    reader,
    writer,
    node_pub
):
    private_key = (
        x25519
        .X25519PrivateKey
        .generate()
    )

    public_key = (
        private_key
        .public_key()
        .public_bytes(
            Encoding.Raw,
            PublicFormat.Raw
        )
    )

    writer.write(
        public_key
    )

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

    shared_static = private_key.exchange(
        node_key
    )

    handshake_key = hkdf(
        None,
        shared_static,
        b"Nios-Node-Handshake-v2"
    )

    ephemeral_public = (
        random_aead_decrypt(
            handshake_key,
            response
        )
    )

    if len(
        ephemeral_public
    ) != 32:
        raise ConnectionError(
            "node handshake failed"
        )

    ephemeral_key = (
        x25519
        .X25519PublicKey
        .from_public_bytes(
            ephemeral_public
        )
    )

    shared_ephemeral = (
        private_key.exchange(
            ephemeral_key
        )
    )

    material = hkdf(
        None,
        shared_static +
        shared_ephemeral,
        b"Nios-Node-Directional-v2",
        64
    )

    c2s = material[:32]
    s2c = material[32:]

    return SecureStream(
        reader,
        writer,
        c2s,
        s2c,
        b"C2S",
        b"S2C"
    )


async def node_server_handshake(
    reader,
    writer,
    static_private
):
    client_public = await read_exact(
        reader,
        32
    )

    client_key = (
        x25519
        .X25519PublicKey
        .from_public_bytes(
            client_public
        )
    )

    shared_static = (
        static_private.exchange(
            client_key
        )
    )

    handshake_key = hkdf(
        None,
        shared_static,
        b"Nios-Node-Handshake-v2"
    )

    ephemeral_private = (
        x25519
        .X25519PrivateKey
        .generate()
    )

    ephemeral_public = (
        ephemeral_private
        .public_key()
        .public_bytes(
            Encoding.Raw,
            PublicFormat.Raw
        )
    )

    shared_ephemeral = (
        ephemeral_private.exchange(
            client_key
        )
    )

    writer.write(
        random_aead_encrypt(
            handshake_key,
            ephemeral_public
        )
    )

    await writer.drain()

    material = hkdf(
        None,
        shared_static +
        shared_ephemeral,
        b"Nios-Node-Directional-v2",
        64
    )

    c2s = material[:32]
    s2c = material[32:]

    return SecureStream(
        reader,
        writer,
        s2c,
        c2s,
        b"S2C",
        b"C2S"
    )


class NodeServer:
    def __init__(
        self,
        key_path=NODE_KEY_PATH
    ):
        self.key_path = Path(
            key_path
        )

        self.static_private = (
            self.load_key()
        )

        self.clients = {}
        self.server = None
        self.handshake_sem = asyncio.Semaphore(
            NODE_MAX_HANDSHAKES
        )

        self.ip_connections = {}
        self.route_grants = {}

    def load_key(self):
        raw = load_secret(
            self.key_path
        )

        if raw:
            if len(
                raw
            ) != 32:
                raise RuntimeError(
                    "invalid node private key"
                )

            return (
                x25519
                .X25519PrivateKey
                .from_private_bytes(
                    raw
                )
            )

        private_key = (
            x25519
            .X25519PrivateKey
            .generate()
        )

        raw = private_key.private_bytes(
            Encoding.Raw,
            PrivateFormat.Raw,
            NoEncryption()
        )

        save_secret(
            self.key_path,
            raw
        )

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

    def cleanup_grants(self):
        now = time.time()

        expired = [
            key
            for key, value
            in self.route_grants.items()
            if value[
                "expires"
            ] < now
        ]

        for key in expired:
            self.route_grants.pop(
                key,
                None
            )

    async def start(
        self,
        host="0.0.0.0",
        port=7234
    ):
        if self.server:
            return self.server

        self.server = (
            await asyncio.start_server(
                self.handle_client,
                host,
                int(
                    port
                )
            )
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
                await entry[
                    "stream"
                ].close()
            except Exception:
                pass

        self.clients.clear()

    async def handle_client(
        self,
        reader,
        writer
    ):
        remote = writer.get_extra_info(
            "peername"
        ) or (
            "",
            0
        )

        remote_ip = str(
            remote[0]
        )

        peer_id = None
        stream = None
        acquired_ip = False

        try:
            count = self.ip_connections.get(
                remote_ip,
                0
            )

            if count >= NODE_MAX_CONNECTIONS_PER_IP:
                writer.close()
                await writer.wait_closed()
                return

            if len(
                self.clients
            ) >= NODE_MAX_CLIENTS:
                writer.close()
                await writer.wait_closed()
                return

            self.ip_connections[
                remote_ip
            ] = count + 1

            acquired_ip = True

            async with self.handshake_sem:
                stream = (
                    await asyncio.wait_for(
                        node_server_handshake(
                            reader,
                            writer,
                            self.static_private
                        ),
                        timeout=8
                    )
                )

                init = (
                    await asyncio.wait_for(
                        stream.recv(),
                        timeout=8
                    )
                )

                if init.get(
                    "action"
                ) != "auth_init":
                    raise ConnectionError(
                        "auth_init required"
                    )

                public_b64 = init.get(
                    "pub",
                    ""
                )

                public = b64d(
                    public_b64
                )

                if len(
                    public
                ) != 32:
                    raise ConnectionError(
                        "invalid identity key"
                    )

                peer_id = str(
                    init.get(
                        "peer_id",
                        ""
                    )
                ).upper()

                if (
                    peer_id_from_pub(
                        public
                    ) != peer_id
                ):
                    raise ConnectionError(
                        "peer id mismatch"
                    )

                p2p_port = int(
                    init.get(
                        "p2p_port",
                        0
                    )
                )

                if (
                    p2p_port < 0 or
                    p2p_port > 65535
                ):
                    raise ConnectionError(
                        "invalid p2p port"
                    )

                challenge = (
                    secrets.token_hex(
                        32
                    )
                )

                await stream.send({
                    "type": "challenge",
                    "challenge": challenge
                })

                response = (
                    await asyncio.wait_for(
                        stream.recv(),
                        timeout=8
                    )
                )

                if response.get(
                    "action"
                ) != "auth_resp":
                    raise ConnectionError(
                        "auth_resp required"
                    )

                signed = {
                    "type": "node_auth",
                    "peer_id": peer_id,
                    "challenge": challenge,
                    "p2p_port": p2p_port
                }

                verify_obj(
                    public,
                    signed,
                    response.get(
                        "sig",
                        ""
                    )
                )

            old = self.clients.get(
                peer_id
            )

            if old:
                try:
                    await old[
                        "stream"
                    ].close()
                except Exception:
                    pass

            self.clients[
                peer_id
            ] = {
                "stream": stream,
                "ip": remote_ip,
                "p2p_port": p2p_port,
                "public": public_b64
            }

            rate = SlidingRate(
                NODE_RATE_WINDOW,
                NODE_RATE_MESSAGES,
                NODE_RATE_BYTES
            )

            await stream.send({
                "type": "system",
                "text": (
                    "Session ID:" +
                    peer_id
                )
            })

            print(
                f"[+] {peer_id} "
                f"connected from "
                f"{remote_ip}"
            )

            while True:
                message = (
                    await asyncio.wait_for(
                        stream.recv(),
                        timeout=NODE_IDLE_TIMEOUT
                    )
                )

                if not rate.allow(
                    stream.last_rx_size
                ):
                    raise ConnectionError(
                        "node rate limit exceeded"
                    )

                action = message.get(
                    "action"
                )

                if action == "relay":
                    target = str(
                        message.get(
                            "to",
                            ""
                        )
                    ).upper()

                    body = message.get(
                        "body",
                        ""
                    )

                    if not isinstance(
                        body,
                        str
                    ):
                        continue

                    if len(
                        body.encode()
                    ) > MAX_RELAY_BODY:
                        continue

                    try:
                        parsed = json.loads(
                            body
                        )
                    except (
                        json.JSONDecodeError,
                        UnicodeError
                    ):
                        continue

                    if not isinstance(
                        parsed,
                        dict
                    ):
                        continue

                    target_entry = (
                        self.clients.get(
                            target
                        )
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

                elif action == "route_grant":
                    self.cleanup_grants()

                    requester = str(
                        message.get(
                            "to",
                            ""
                        )
                    ).upper()

                    token = str(
                        message.get(
                            "token",
                            ""
                        )
                    )

                    if (
                        len(
                            token
                        ) < 32 or
                        len(
                            token
                        ) > 128
                    ):
                        continue

                    if requester not in self.clients:
                        continue

                    self.route_grants[(
                        peer_id,
                        requester
                    )] = {
                        "token": token,
                        "expires": (
                            time.time() +
                            P2P_GRANT_TTL
                        )
                    }

                elif action == "route_revoke":
                    requester = str(
                        message.get(
                            "to",
                            ""
                        )
                    ).upper()

                    self.route_grants.pop(
                        (
                            peer_id,
                            requester
                        ),
                        None
                    )

                elif action == "route_req":
                    self.cleanup_grants()

                    target = str(
                        message.get(
                            "to",
                            ""
                        )
                    ).upper()

                    request_id = str(
                        message.get(
                            "req_id",
                            ""
                        )
                    )

                    token = str(
                        message.get(
                            "token",
                            ""
                        )
                    )

                    grant = self.route_grants.get(
                        (
                            target,
                            peer_id
                        )
                    )

                    target_entry = (
                        self.clients.get(
                            target
                        )
                    )

                    allowed = (
                        grant is not None and
                        target_entry is not None and
                        target_entry.get(
                            "p2p_port"
                        ) and
                        hmac.compare_digest(
                            grant[
                                "token"
                            ],
                            token
                        ) and
                        grant[
                            "expires"
                        ] >= time.time()
                    )

                    if allowed:
                        self.route_grants.pop(
                            (
                                target,
                                peer_id
                            ),
                            None
                        )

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
                    continue

        except asyncio.TimeoutError:
            pass

        except asyncio.IncompleteReadError:
            pass

        except Exception as exc:
            print(
                f"[!] Node client "
                f"{peer_id or '?'}: "
                f"{exc}"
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
                for key in list(
                    self.route_grants
                ):
                    if (
                        key[0] == peer_id or
                        key[1] == peer_id
                    ):
                        self.route_grants.pop(
                            key,
                            None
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

            if acquired_ip:
                current = self.ip_connections.get(
                    remote_ip,
                    0
                )

                if current <= 1:
                    self.ip_connections.pop(
                        remote_ip,
                        None
                    )

                else:
                    self.ip_connections[
                        remote_ip
                    ] = current - 1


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
    def responder(
        cls,
        shared_secret,
        ratchet_private,
        sid
    ):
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
    def initiator(
        cls,
        shared_secret,
        peer_ratchet_public,
        sid
    ):
        dhs = (
            x25519
            .X25519PrivateKey
            .generate()
        )

        peer_key = (
            x25519
            .X25519PublicKey
            .from_public_bytes(
                peer_ratchet_public
            )
        )

        root_key, sending_chain = (
            kdf_rk(
                shared_secret,
                dhs.exchange(
                    peer_key
                )
            )
        )

        return cls(
            root_key,
            dhs,
            peer_ratchet_public,
            sending_chain,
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
            (
                x25519
                .X25519PrivateKey
                .from_private_bytes(
                    private_raw
                )
            ),
            self.dhr_public,
            self.cks,
            self.ckr,
            self.ns,
            self.nr,
            self.pn,
            dict(
                self.skipped
            ),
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

    def skip_message_keys(
        self,
        until
    ):
        if until < self.nr:
            return

        if (
            until -
            self.nr >
            MAX_SKIP
        ):
            raise RatchetStateError(
                "too many skipped messages"
            )

        if self.ckr is None:
            if until != self.nr:
                raise RatchetStateError(
                    "receiving chain unavailable"
                )

            return

        while self.nr < until:
            self.ckr, message_key = (
                kdf_ck(
                    self.ckr
                )
            )

            key_id = (
                f"{b64e(self.dhr_public)}:"
                f"{self.nr}"
            )

            self.skipped[
                key_id
            ] = message_key

            self.nr += 1

            while (
                len(
                    self.skipped
                ) >
                MAX_SKIPPED_KEYS
            ):
                oldest = next(
                    iter(
                        self.skipped
                    )
                )

                self.skipped.pop(
                    oldest,
                    None
                )

    def dh_ratchet(
        self,
        peer_dh
    ):
        self.pn = self.ns
        self.ns = 0
        self.nr = 0
        self.dhr_public = peer_dh

        peer_key = (
            x25519
            .X25519PublicKey
            .from_public_bytes(
                peer_dh
            )
        )

        self.root_key, self.ckr = (
            kdf_rk(
                self.root_key,
                self.dhs_private.exchange(
                    peer_key
                )
            )
        )

        self.dhs_private = (
            x25519
            .X25519PrivateKey
            .generate()
        )

        self.root_key, self.cks = (
            kdf_rk(
                self.root_key,
                self.dhs_private.exchange(
                    peer_key
                )
            )
        )

    def encrypt(
        self,
        message_type,
        payload
    ):
        if self.cks is None:
            raise RatchetStateError(
                "sending chain unavailable"
            )

        self.cks, message_key = (
            kdf_ck(
                self.cks
            )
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
                secrets.randbelow(
                    48
                ) + 8
            )
        }

        aad = canonical(
            header
        )

        encrypted = (
            random_aead_encrypt(
                message_key,
                canonical(
                    body
                ),
                aad
            )
        )

        return {
            "type": "dr",
            "header": header,
            "cipher": b64e(
                encrypted
            )
        }

    def decrypt(
        self,
        packet
    ):
        if not isinstance(
            packet,
            dict
        ):
            raise ValueError(
                "ratchet packet must be object"
            )

        header = packet.get(
            "header"
        )

        if not isinstance(
            header,
            dict
        ):
            raise ValueError(
                "missing ratchet header"
            )

        if header.get(
            "v"
        ) != PROTOCOL_VERSION:
            raise OldSession(
                "unsupported protocol version"
            )

        if header.get(
            "sid"
        ) != self.sid:
            raise OldSession(
                "different session id"
            )

        try:
            peer_dh = b64d(
                header.get(
                    "dh",
                    ""
                )
            )
        except Exception as exc:
            raise ValueError(
                "invalid ratchet dh encoding"
            ) from exc

        if len(
            peer_dh
        ) != 32:
            raise ValueError(
                "invalid ratchet dh size"
            )

        try:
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

        except Exception as exc:
            raise ValueError(
                "invalid counters"
            ) from exc

        if (
            n < 0 or
            pn < 0
        ):
            raise ValueError(
                "invalid ratchet counters"
            )

        cipher_b64 = packet.get(
            "cipher"
        )

        if not isinstance(
            cipher_b64,
            str
        ):
            raise ValueError(
                "missing ratchet ciphertext"
            )

        try:
            ciphertext = b64d(
                cipher_b64
            )
        except Exception as exc:
            raise ValueError(
                "invalid ciphertext encoding"
            ) from exc

        skipped_id = (
            f"{header['dh']}:{n}"
        )

        if skipped_id in self.skipped:
            message_key = self.skipped[
                skipped_id
            ]

            try:
                raw = random_aead_decrypt(
                    message_key,
                    ciphertext,
                    canonical(
                        header
                    )
                )

            except InvalidTag as exc:
                raise InvalidCiphertext(
                    "skipped-key AEAD failed"
                ) from exc

            self.skipped.pop(
                skipped_id,
                None
            )

            return json.loads(
                raw.decode()
            )

        tmp = self.copy()

        if tmp.dhr_public == peer_dh:
            if n < tmp.nr:
                raise DuplicateMessage(
                    "duplicate message"
                )

        else:
            tmp.skip_message_keys(
                pn
            )

            tmp.dh_ratchet(
                peer_dh
            )

        if n < tmp.nr:
            raise DuplicateMessage(
                "duplicate message"
            )

        tmp.skip_message_keys(
            n
        )

        if tmp.ckr is None:
            raise RatchetStateError(
                "receiving chain unavailable"
            )

        tmp.ckr, message_key = (
            kdf_ck(
                tmp.ckr
            )
        )

        tmp.nr += 1

        try:
            raw = random_aead_decrypt(
                message_key,
                ciphertext,
                canonical(
                    header
                )
            )

        except InvalidTag as exc:
            raise InvalidCiphertext(
                "AEAD validation failed"
            ) from exc

        body = json.loads(
            raw.decode()
        )

        if not isinstance(
            body,
            dict
        ):
            raise ValueError(
                "ratchet plaintext must be object"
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
    def __init__(
        self,
        ephemeral=False
    ):
        self.ephemeral = ephemeral

        if ephemeral:
            self.private = (
                ed25519
                .Ed25519PrivateKey
                .generate()
            )

        else:
            self.private = (
                self.load_or_create()
            )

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
        raw = load_secret(
            IDENTITY_PATH
        )

        if raw:
            if len(
                raw
            ) != 32:
                raise RuntimeError(
                    "invalid identity private key"
                )

            return (
                ed25519
                .Ed25519PrivateKey
                .from_private_bytes(
                    raw
                )
            )

        private_key = (
            ed25519
            .Ed25519PrivateKey
            .generate()
        )

        raw = private_key.private_bytes(
            Encoding.Raw,
            PrivateFormat.Raw,
            NoEncryption()
        )

        save_secret(
            IDENTITY_PATH,
            raw
        )

        return private_key


class DirectPeer:
    def __init__(
        self,
        reader,
        writer,
        peer_id
    ):
        self.reader = reader
        self.writer = writer
        self.peer_id = peer_id
        self.lock = asyncio.Lock()

    async def send(
        self,
        body
    ):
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
    def __init__(
        self,
        loop
    ):
        self.loop = loop

        self.cfg = load_json(
            CONFIG_PATH,
            {}
        )

        self.identity = None

        self.node_stream = None
        self.node_reader_task = None
        self.node_heartbeat_task = None
        self.file_cleanup_task = None

        self.node_host = None
        self.node_port = None
        self.node_key = None

        self.p2p_server = None
        self.p2p_port = 0
        self.p2p_sem = asyncio.Semaphore(
            P2P_MAX_HANDSHAKES
        )

        self.p2p_ip_attempts = {}

        self.direct = {}

        self.pending_routes = {}

        self.pending_p2p_requests = {}
        self.issued_p2p_tokens = {}

        self.chats = {}
        self.history = {}

        self.verified = self.cfg.get(
            "verified",
            {}
        )

        self.pending_file_offers = {}
        self.incoming_files = {}
        self.outgoing_files = {}
        self.incoming_reserved = 0

        self.replay = ReplayCache()

        self.active_peer = None

        self.embedded_node = None

        self.proxy_runtime_password = ""

    def save_cfg(self):
        cfg = dict(
            self.cfg
        )

        cfg[
            "verified"
        ] = self.verified

        cfg.pop(
            "proxy_password",
            None
        )

        atomic_write_json(
            CONFIG_PATH,
            cfg
        )

    def notify(
        self,
        text,
        color=C_YELLOW
    ):
        sys.stdout.write(
            "\r\033[K"
            f"{color}"
            f"{text}"
            f"{C_RESET}\n"
            "> "
        )

        sys.stdout.flush()

    def notify_message(
        self,
        peer,
        text
    ):
        if self.active_peer == peer:
            self.notify(
                f"[Peer]: {text}",
                C_CYAN
            )

        else:
            self.notify(
                f"[!] New message from "
                f"{peer}: {text}",
                C_YELLOW
            )

    def add_history(
        self,
        peer,
        sender,
        content,
        is_file=False
    ):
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

        proxy[
            "password"
        ] = self.proxy_runtime_password

        return proxy

    def verified_key_ok(
        self,
        peer,
        public_b64
    ):
        expected = self.verified.get(
            peer
        )

        return (
            expected is None or
            expected == public_b64
        )

    def p2p_ip_allowed(
        self,
        ip
    ):
        now = time.monotonic()

        bucket = self.p2p_ip_attempts.setdefault(
            ip,
            deque()
        )

        while (
            bucket and
            now -
            bucket[0] >
            P2P_IP_WINDOW
        ):
            bucket.popleft()

        if len(
            bucket
        ) >= P2P_IP_LIMIT:
            return False

        bucket.append(
            now
        )

        return True

    async def start_p2p_listener(
        self
    ):
        if self.p2p_server:
            return

        wanted = int(
            self.cfg.get(
                "p2p_port",
                7240
            )
        )

        try:
            self.p2p_server = (
                await asyncio.start_server(
                    self.handle_p2p_incoming,
                    "0.0.0.0",
                    wanted
                )
            )

        except OSError:
            self.p2p_server = (
                await asyncio.start_server(
                    self.handle_p2p_incoming,
                    "0.0.0.0",
                    0
                )
            )

        sock = self.p2p_server.sockets[
            0
        ]

        self.p2p_port = int(
            sock.getsockname()[1]
        )

    async def stop_p2p_listener(
        self
    ):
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

    async def connect_node(
        self,
        host,
        port,
        node_key_b64,
        ephemeral=False
    ):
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

        reader, writer = (
            await asyncio.wait_for(
                open_stream(
                    host,
                    int(
                        port
                    ),
                    self.proxy_config()
                ),
                timeout=10
            )
        )

        node_public = b64d(
            node_key_b64
        )

        if len(
            node_public
        ) != 32:
            writer.close()
            await writer.wait_closed()

            raise ValueError(
                "invalid node public key"
            )

        stream = (
            await asyncio.wait_for(
                node_client_handshake(
                    reader,
                    writer,
                    node_public
                ),
                timeout=10
            )
        )

        await stream.send({
            "action": "auth_init",
            "peer_id": self.identity.peer_id,
            "pub": b64e(
                self.identity.public
            ),
            "p2p_port": self.p2p_port
        })

        challenge = (
            await asyncio.wait_for(
                stream.recv(),
                timeout=8
            )
        )

        if challenge.get(
            "type"
        ) != "challenge":
            raise ConnectionError(
                "node challenge missing"
            )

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

        system = (
            await asyncio.wait_for(
                stream.recv(),
                timeout=8
            )
        )

        if system.get(
            "type"
        ) != "system":
            raise ConnectionError(
                "node authentication failed"
            )

        self.node_stream = stream
        self.node_host = host
        self.node_port = int(
            port
        )
        self.node_key = node_key_b64

        self.node_reader_task = (
            asyncio.create_task(
                self.node_reader()
            )
        )

        self.node_heartbeat_task = (
            asyncio.create_task(
                self.node_heartbeat()
            )
        )

        self.file_cleanup_task = (
            asyncio.create_task(
                self.file_cleanup_loop()
            )
        )

        if not ephemeral:
            self.cfg[
                "host"
            ] = host

            self.cfg[
                "port"
            ] = int(
                port
            )

            self.cfg[
                "node_key"
            ] = node_key_b64

            self.save_cfg()

    async def node_heartbeat(
        self
    ):
        try:
            while self.node_stream:
                await asyncio.sleep(
                    30
                )

                if not self.node_stream:
                    return

                try:
                    await self.node_stream.send({
                        "action": "ping",
                        "t": time.time()
                    })

                except Exception:
                    return

        except asyncio.CancelledError:
            return

    async def disconnect(
        self
    ):
        for task_name in [
            "node_reader_task",
            "node_heartbeat_task",
            "file_cleanup_task"
        ]:
            task = getattr(
                self,
                task_name
            )

            if task:
                task.cancel()

                if task is not asyncio.current_task():
                    try:
                        await task
                    except BaseException:
                        pass

                setattr(
                    self,
                    task_name,
                    None
                )

        if self.node_stream:
            try:
                await self.node_stream.close()
            except Exception:
                pass

            self.node_stream = None

        await self.stop_p2p_listener()

        for state in list(
            self.incoming_files.values()
        ):
            self.cleanup_incoming_state(
                state
            )

        with state_lock:
            self.chats.clear()
            self.history.clear()

        self.pending_routes.clear()
        self.pending_p2p_requests.clear()
        self.issued_p2p_tokens.clear()

        self.pending_file_offers.clear()
        self.incoming_files.clear()
        self.outgoing_files.clear()
        self.incoming_reserved = 0

        self.identity = None
        self.active_peer = None

    async def node_reader(
        self
    ):
        try:
            while self.node_stream:
                try:
                    message = (
                        await self.node_stream.recv()
                    )

                except asyncio.CancelledError:
                    return

                except Exception as exc:
                    self.notify(
                        f"[!] Node connection lost: "
                        f"{exc}",
                        C_RED
                    )

                    break

                if not isinstance(
                    message,
                    dict
                ):
                    continue

                typ = message.get(
                    "type"
                )

                if typ == "relay":
                    peer = str(
                        message.get(
                            "from",
                            ""
                        )
                    ).upper()

                    body = message.get(
                        "body",
                        ""
                    )

                    if not isinstance(
                        body,
                        str
                    ):
                        continue

                    try:
                        envelope = json.loads(
                            body
                        )

                    except (
                        json.JSONDecodeError,
                        UnicodeError
                    ):
                        continue

                    if not isinstance(
                        envelope,
                        dict
                    ):
                        continue

                    try:
                        await self.handle_envelope(
                            peer,
                            envelope
                        )

                    except Exception as exc:
                        self.notify(
                            f"[!] Dropped invalid packet "
                            f"from {peer}: {exc}",
                            C_RED
                        )

                elif typ == "route_info":
                    request_id = str(
                        message.get(
                            "req_id",
                            ""
                        )
                    )

                    future = self.pending_routes.pop(
                        request_id,
                        None
                    )

                    if (
                        future and
                        not future.done()
                    ):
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
                        f"[!] Peer "
                        f"{message.get('to')} "
                        f"is offline.",
                        C_RED
                    )

                elif typ == "pong":
                    pass

        finally:
            if self.node_stream:
                try:
                    await self.node_stream.close()
                except Exception:
                    pass

            self.node_stream = None

    async def relay_envelope(
        self,
        peer,
        envelope
    ):
        if not self.node_stream:
            raise ConnectionError(
                "node unavailable"
            )

        body = canonical(
            envelope
        ).decode()

        if len(
            body.encode()
        ) > MAX_RELAY_BODY:
            raise ValueError(
                "envelope too large"
            )

        await self.node_stream.send({
            "action": "relay",
            "to": peer,
            "body": body
        })

        return "node"

    async def send_envelope(
        self,
        peer,
        envelope,
        allow_direct=True
    ):
        body = canonical(
            envelope
        ).decode()

        if len(
            body.encode()
        ) > MAX_RELAY_BODY:
            raise ValueError(
                "envelope too large"
            )

        if (
            allow_direct and
            peer in self.direct
        ):
            direct = self.direct.get(
                peer
            )

            try:
                await direct.send(
                    body
                )

                return "p2p"

            except Exception:
                self.direct.pop(
                    peer,
                    None
                )

                try:
                    await direct.close()
                except Exception:
                    pass

        return await self.relay_envelope(
            peer,
            envelope
        )

    async def start_chat(
        self,
        peer
    ):
        if not self.identity:
            raise RuntimeError(
                "not connected"
            )

        peer = peer.strip().upper()

        if (
            len(
                peer
            ) != 32 or
            not re.fullmatch(
                r"[0-9A-F]{32}",
                peer
            )
        ):
            raise ValueError(
                "PeerID must be 32 hex chars"
            )

        with state_lock:
            current = self.chats.get(
                peer
            )

            if (
                current and
                current.get(
                    "status"
                ) in {
                    "secured",
                    "connecting"
                }
            ):
                return

        ephemeral = (
            x25519
            .X25519PrivateKey
            .generate()
        )

        nonce = secrets.token_hex(
            24
        )

        hello = {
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
            hello
        )

        envelope[
            "sig"
        ] = sign_obj(
            self.identity.private,
            hello
        )

        with state_lock:
            self.chats[
                peer
            ] = {
                "status": "connecting",
                "role": "initiator",
                "init_eph": ephemeral,
                "hello": hello,
                "peer_identity": None,
                "ratchet": None,
                "sas_key": None,
                "sid": None,
                "bad_packets": 0
            }

        await self.send_envelope(
            peer,
            envelope,
            allow_direct=False
        )

    async def handle_hello(
        self,
        peer,
        envelope
    ):
        if not self.identity:
            return

        if (
            envelope.get(
                "from"
            ) != peer or
            envelope.get(
                "to"
            ) != self.identity.peer_id or
            envelope.get(
                "v"
            ) != PROTOCOL_VERSION
        ):
            return

        if not now_ok(
            envelope.get(
                "ts"
            )
        ):
            return

        try:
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

        except Exception:
            return

        if (
            len(
                public
            ) != 32 or
            len(
                ephemeral_public
            ) != 32 or
            peer_id_from_pub(
                public
            ) != peer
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

        replay_key = (
            "hello",
            peer,
            envelope.get(
                "nonce"
            )
        )

        if not self.replay.add(
            replay_key
        ):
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
                    "peer_identity": public_b64,
                    "reason": "verified identity changed"
                }

            self.notify(
                f"[!!!] Verified identity "
                f"changed for {peer}.",
                C_RED
            )

            return

        with state_lock:
            existing = self.chats.get(
                peer
            )

            if (
                existing and
                existing.get(
                    "status"
                ) == "connecting" and
                existing.get(
                    "role"
                ) == "initiator"
            ):
                if self.identity.peer_id < peer:
                    return

        response_ephemeral = (
            x25519
            .X25519PrivateKey
            .generate()
        )

        ratchet_private = (
            x25519
            .X25519PrivateKey
            .generate()
        )

        response_nonce = (
            secrets.token_hex(
                24
            )
        )

        welcome = {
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
            "resp_nonce": response_nonce,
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

        shared = (
            response_ephemeral.exchange(
                x25519
                .X25519PublicKey
                .from_public_bytes(
                    ephemeral_public
                )
            )
        )

        transcript_hash = (
            hashlib.sha256(
                canonical(
                    base
                ) +
                canonical(
                    welcome
                ) +
                public +
                self.identity.public
            ).digest()
        )

        shared_secret = hkdf(
            None,
            shared,
            (
                b"Nios-E2E-Init-v2" +
                transcript_hash
            )
        )

        sid = hashlib.sha256(
            b"Nios-SID-v2" +
            transcript_hash
        ).hexdigest()[:24]

        sas_key = hkdf(
            None,
            shared_secret,
            (
                b"Nios-SAS-v2" +
                transcript_hash
            )
        )

        ratchet = (
            DoubleRatchet.responder(
                shared_secret,
                ratchet_private,
                sid
            )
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
                "sid": sid,
                "bad_packets": 0
            }

        outbound = dict(
            welcome
        )

        outbound[
            "sig"
        ] = sign_obj(
            self.identity.private,
            welcome
        )

        await self.send_envelope(
            peer,
            outbound,
            allow_direct=False
        )

        self.notify(
            f"[+] Secure session created "
            f"with {peer}.",
            C_GREEN
        )

    async def handle_welcome(
        self,
        peer,
        envelope
    ):
        if not self.identity:
            return

        if (
            envelope.get(
                "from"
            ) != peer or
            envelope.get(
                "to"
            ) != self.identity.peer_id or
            envelope.get(
                "v"
            ) != PROTOCOL_VERSION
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
            state.get(
                "status"
            ) != "connecting" or
            state.get(
                "role"
            ) != "initiator"
        ):
            return

        if (
            envelope.get(
                "init_nonce"
            ) != state[
                "hello"
            ][
                "nonce"
            ] or
            envelope.get(
                "init_eph"
            ) != state[
                "hello"
            ][
                "eph"
            ]
        ):
            return

        try:
            public = b64d(
                envelope.get(
                    "identity",
                    ""
                )
            )

            response_ephemeral = (
                b64d(
                    envelope.get(
                        "resp_eph",
                        ""
                    )
                )
            )

            ratchet_public = (
                b64d(
                    envelope.get(
                        "ratchet",
                        ""
                    )
                )
            )

        except Exception:
            return

        if (
            len(
                public
            ) != 32 or
            len(
                response_ephemeral
            ) != 32 or
            len(
                ratchet_public
            ) != 32 or
            peer_id_from_pub(
                public
            ) != peer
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
                    "peer_identity": public_b64,
                    "reason": "verified identity changed"
                }

            self.notify(
                f"[!!!] Verified identity "
                f"changed for {peer}.",
                C_RED
            )

            return

        shared = state[
            "init_eph"
        ].exchange(
            x25519
            .X25519PublicKey
            .from_public_bytes(
                response_ephemeral
            )
        )

        transcript_hash = hashlib.sha256(
            canonical(
                state[
                    "hello"
                ]
            ) +
            canonical(
                base
            ) +
            self.identity.public +
            public
        ).digest()

        shared_secret = hkdf(
            None,
            shared,
            (
                b"Nios-E2E-Init-v2" +
                transcript_hash
            )
        )

        sid = hashlib.sha256(
            b"Nios-SID-v2" +
            transcript_hash
        ).hexdigest()[:24]

        sas_key = hkdf(
            None,
            shared_secret,
            (
                b"Nios-SAS-v2" +
                transcript_hash
            )
        )

        ratchet = (
            DoubleRatchet.initiator(
                shared_secret,
                ratchet_public,
                sid
            )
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
                "sid": sid,
                "bad_packets": 0
            }

        self.notify(
            f"[+] Double Ratchet "
            f"established with {peer}.",
            C_GREEN
        )

        await self.send_e2e(
            peer,
            "dr_init",
            {
                "ok": True
            },
            allow_direct=False
        )

    async def send_e2e(
        self,
        peer,
        typ,
        payload,
        allow_direct=True
    ):
        with state_lock:
            state = self.chats.get(
                peer
            )

            if (
                not state or
                state.get(
                    "status"
                ) != "secured"
            ):
                raise RuntimeError(
                    "chat is not secured"
                )

            packet = state[
                "ratchet"
            ].encrypt(
                typ,
                payload
            )

        return await self.send_envelope(
            peer,
            packet,
            allow_direct=allow_direct
        )

    async def handle_dr(
        self,
        peer,
        envelope
    ):
        with state_lock:
            state = self.chats.get(
                peer
            )

        if (
            not state or
            state.get(
                "status"
            ) != "secured"
        ):
            return

        try:
            with state_lock:
                body = state[
                    "ratchet"
                ].decrypt(
                    envelope
                )

        except DuplicateMessage:
            return

        except OldSession:
            return

        except InvalidCiphertext:
            with state_lock:
                state[
                    "bad_packets"
                ] = min(
                    state.get(
                        "bad_packets",
                        0
                    ) + 1,
                    1000
                )

                bad_count = state[
                    "bad_packets"
                ]

            if bad_count in {
                3,
                10,
                25
            }:
                self.notify(
                    f"[!] Invalid encrypted packets "
                    f"from {peer}: {bad_count}",
                    C_YELLOW
                )

            return

        except RatchetStateError as exc:
            self.notify(
                f"[!] Ratchet state error "
                f"from {peer}: {exc}. "
                f"Session was not marked compromised.",
                C_YELLOW
            )

            return

        except (
            ValueError,
            json.JSONDecodeError
        ):
            return

        except Exception:
            return

        with state_lock:
            state[
                "bad_packets"
            ] = 0

        typ = body.get(
            "t"
        )

        payload = body.get(
            "p"
        )

        if typ == "dr_init":
            self.notify(
                f"[+] Ratchet synchronized "
                f"with {peer}.",
                C_GREEN
            )

            return

        if typ == "txt":
            if not isinstance(
                payload,
                str
            ):
                return

            if len(
                payload.encode()
            ) > MAX_TEXT:
                return

            self.add_history(
                peer,
                peer,
                payload
            )

            self.notify_message(
                peer,
                payload
            )

            return

        if typ == "cmd":
            await self.handle_cmd(
                peer,
                payload
            )

            return

        if typ == "file_offer":
            await self.handle_file_offer(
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

            return

    async def handle_cmd(
        self,
        peer,
        payload
    ):
        if not isinstance(
            payload,
            dict
        ):
            return

        op = payload.get(
            "op"
        )

        if op == "check":
            with state_lock:
                state = self.chats.get(
                    peer
                )

                if not state:
                    return

                sas_key = state.get(
                    "sas_key"
                )

            if not sas_key:
                return

            expected = b64e(
                hashlib.sha256(
                    sas_key
                ).digest()[:8]
            )

            received = str(
                payload.get(
                    "token",
                    ""
                )
            )

            await self.send_e2e(
                peer,
                "cmd",
                {
                    "op": "check_resp",
                    "ok": hmac.compare_digest(
                        expected,
                        received
                    )
                }
            )

        elif op == "check_resp":
            if payload.get(
                "ok"
            ):
                self.add_history(
                    peer,
                    "System",
                    "In-band key check matched. Manual SAS verification is still authoritative."
                )

                self.notify(
                    f"[+] Encryption check "
                    f"matched with {peer}.",
                    C_GREEN
                )

            else:
                self.add_history(
                    peer,
                    "System",
                    "In-band key check mismatch."
                )

                self.notify(
                    f"[!] Encryption check mismatch "
                    f"with {peer}. "
                    f"Session was not permanently marked compromised.",
                    C_RED
                )

        elif op == "p2p_request":
            self.pending_p2p_requests[
                peer
            ] = time.time()

            self.notify(
                f"[P2P] {peer} requests "
                f"a direct connection. "
                f"Use /p2p accept or /p2p deny.",
                C_MAGENTA
            )

        elif op == "p2p_deny":
            self.notify(
                f"[P2P] {peer} denied "
                f"direct connection.",
                C_YELLOW
            )

        elif op == "p2p_grant":
            token = str(
                payload.get(
                    "token",
                    ""
                )
            )

            if (
                len(
                    token
                ) < 32 or
                len(
                    token
                ) > 128
            ):
                return

            asyncio.create_task(
                self.consume_p2p_grant(
                    peer,
                    token
                )
            )

        elif op == "file_accept":
            file_id = str(
                payload.get(
                    "id",
                    ""
                )
            )

            state = self.outgoing_files.get(
                (
                    peer,
                    file_id
                )
            )

            if state:
                asyncio.create_task(
                    self.stream_outgoing_file(
                        peer,
                        file_id
                    )
                )

        elif op == "file_reject":
            file_id = str(
                payload.get(
                    "id",
                    ""
                )
            )

            self.outgoing_files.pop(
                (
                    peer,
                    file_id
                ),
                None
            )

            self.notify(
                f"[FILE] {peer} rejected "
                f"file {file_id}.",
                C_YELLOW
            )

    async def request_p2p(
        self,
        peer
    ):
        if peer in self.direct:
            self.notify(
                "[P2P] Direct connection already active.",
                C_GREEN
            )

            return

        await self.send_e2e(
            peer,
            "cmd",
            {
                "op": "p2p_request"
            },
            allow_direct=False
        )

        self.notify(
            f"[P2P] Request sent to {peer}.",
            C_MAGENTA
        )

    async def accept_p2p(
        self,
        peer
    ):
        request_time = (
            self.pending_p2p_requests.get(
                peer
            )
        )

        if (
            request_time is None or
            time.time() -
            request_time >
            P2P_GRANT_TTL
        ):
            raise RuntimeError(
                "no active P2P request"
            )

        if not self.node_stream:
            raise RuntimeError(
                "node unavailable"
            )

        token = secrets.token_urlsafe(
            32
        )

        self.issued_p2p_tokens[
            peer
        ] = {
            "token": token,
            "expires": (
                time.time() +
                P2P_GRANT_TTL
            )
        }

        self.pending_p2p_requests.pop(
            peer,
            None
        )

        await self.node_stream.send({
            "action": "route_grant",
            "to": peer,
            "token": token
        })

        await self.send_e2e(
            peer,
            "cmd",
            {
                "op": "p2p_grant",
                "token": token
            },
            allow_direct=False
        )

        self.notify(
            f"[P2P] Direct access granted "
            f"to {peer}.",
            C_GREEN
        )

    async def deny_p2p(
        self,
        peer
    ):
        self.pending_p2p_requests.pop(
            peer,
            None
        )

        await self.send_e2e(
            peer,
            "cmd",
            {
                "op": "p2p_deny"
            },
            allow_direct=False
        )

    async def get_route(
        self,
        peer,
        token
    ):
        if not self.node_stream:
            return None

        request_id = (
            uuid.uuid4().hex
        )

        future = self.loop.create_future()

        self.pending_routes[
            request_id
        ] = future

        try:
            await self.node_stream.send({
                "action": "route_req",
                "to": peer,
                "req_id": request_id,
                "token": token
            })

            host, port = (
                await asyncio.wait_for(
                    future,
                    timeout=4
                )
            )

            if (
                host and
                port
            ):
                return (
                    host,
                    int(
                        port
                    )
                )

            return None

        finally:
            self.pending_routes.pop(
                request_id,
                None
            )

    async def consume_p2p_grant(
        self,
        peer,
        token
    ):
        route = await self.get_route(
            peer,
            token
        )

        if not route:
            self.notify(
                f"[P2P] Direct route unavailable. "
                f"Continuing through node.",
                C_YELLOW
            )

            return

        success = await self.connect_direct(
            peer,
            route[
                0
            ],
            route[
                1
            ],
            token
        )

        if success:
            self.notify(
                f"[P2P] Direct connection "
                f"established with {peer}.",
                C_GREEN
            )

        else:
            self.notify(
                f"[P2P] Direct connection failed. "
                f"Messages continue through node.",
                C_YELLOW
            )

    async def p2p_auth_outgoing(
        self,
        peer,
        reader,
        writer,
        token
    ):
        nonce1 = secrets.token_hex(
            24
        )

        auth1 = {
            "type": "p2p_auth1",
            "v": PROTOCOL_VERSION,
            "from": self.identity.peer_id,
            "to": peer,
            "pub": b64e(
                self.identity.public
            ),
            "token": token,
            "nonce1": nonce1,
            "ts": int(
                time.time()
            )
        }

        outbound1 = dict(
            auth1
        )

        outbound1[
            "sig"
        ] = sign_obj(
            self.identity.private,
            auth1
        )

        await write_frame(
            writer,
            outbound1,
            32 * 1024
        )

        response = (
            await asyncio.wait_for(
                read_frame(
                    reader,
                    32 * 1024
                ),
                timeout=5
            )
        )

        if not isinstance(
            response,
            dict
        ):
            raise ConnectionError(
                "invalid p2p auth2"
            )

        if response.get(
            "type"
        ) != "p2p_auth2":
            raise ConnectionError(
                "invalid p2p auth2"
            )

        try:
            peer_public = b64d(
                response.get(
                    "pub",
                    ""
                )
            )

        except Exception as exc:
            raise ConnectionError(
                "invalid p2p public key"
            ) from exc

        if (
            len(
                peer_public
            ) != 32 or
            peer_id_from_pub(
                peer_public
            ) != peer or
            response.get(
                "from"
            ) != peer or
            response.get(
                "to"
            ) != self.identity.peer_id or
            response.get(
                "nonce1"
            ) != nonce1 or
            not now_ok(
                response.get(
                    "ts"
                )
            )
        ):
            raise ConnectionError(
                "p2p auth2 mismatch"
            )

        if not self.verified_key_ok(
            peer,
            b64e(
                peer_public
            )
        ):
            raise ConnectionError(
                "verified identity changed"
            )

        auth2 = dict(
            response
        )

        signature2 = auth2.pop(
            "sig",
            ""
        )

        verify_obj(
            peer_public,
            auth2,
            signature2
        )

        nonce2 = str(
            response.get(
                "nonce2",
                ""
            )
        )

        transcript_hash = (
            hashlib.sha256(
                canonical(
                    auth1
                ) +
                canonical(
                    auth2
                )
            ).hexdigest()
        )

        auth3 = {
            "type": "p2p_auth3",
            "v": PROTOCOL_VERSION,
            "from": self.identity.peer_id,
            "to": peer,
            "nonce1": nonce1,
            "nonce2": nonce2,
            "transcript": transcript_hash,
            "ts": int(
                time.time()
            )
        }

        outbound3 = dict(
            auth3
        )

        outbound3[
            "sig"
        ] = sign_obj(
            self.identity.private,
            auth3
        )

        await write_frame(
            writer,
            outbound3,
            32 * 1024
        )

    async def handle_p2p_incoming(
        self,
        reader,
        writer
    ):
        remote = writer.get_extra_info(
            "peername"
        ) or (
            "",
            0
        )

        remote_ip = str(
            remote[
                0
            ]
        )

        if not self.p2p_ip_allowed(
            remote_ip
        ):
            writer.close()
            await writer.wait_closed()
            return

        async with self.p2p_sem:
            peer = None

            try:
                if not self.identity:
                    raise ConnectionError(
                        "not connected"
                    )

                message = (
                    await asyncio.wait_for(
                        read_frame(
                            reader,
                            32 * 1024
                        ),
                        timeout=5
                    )
                )

                if not isinstance(
                    message,
                    dict
                ):
                    raise ConnectionError(
                        "invalid p2p auth"
                    )

                if message.get(
                    "type"
                ) != "p2p_auth1":
                    raise ConnectionError(
                        "p2p auth1 required"
                    )

                peer = str(
                    message.get(
                        "from",
                        ""
                    )
                ).upper()

                token = str(
                    message.get(
                        "token",
                        ""
                    )
                )

                grant = self.issued_p2p_tokens.get(
                    peer
                )

                if (
                    not grant or
                    grant[
                        "expires"
                    ] < time.time() or
                    not hmac.compare_digest(
                        grant[
                            "token"
                        ],
                        token
                    )
                ):
                    raise ConnectionError(
                        "invalid P2P grant"
                    )

                peer_public = b64d(
                    message.get(
                        "pub",
                        ""
                    )
                )

                if (
                    len(
                        peer_public
                    ) != 32 or
                    peer_id_from_pub(
                        peer_public
                    ) != peer or
                    message.get(
                        "to"
                    ) != self.identity.peer_id or
                    not now_ok(
                        message.get(
                            "ts"
                        )
                    )
                ):
                    raise ConnectionError(
                        "invalid p2p identity"
                    )

                if not self.verified_key_ok(
                    peer,
                    b64e(
                        peer_public
                    )
                ):
                    raise ConnectionError(
                        "verified identity changed"
                    )

                auth1 = dict(
                    message
                )

                signature1 = auth1.pop(
                    "sig",
                    ""
                )

                verify_obj(
                    peer_public,
                    auth1,
                    signature1
                )

                replay_key = (
                    "p2p1",
                    peer,
                    auth1.get(
                        "nonce1"
                    )
                )

                if not self.replay.add(
                    replay_key
                ):
                    raise ConnectionError(
                        "replayed p2p auth1"
                    )

                nonce2 = (
                    secrets.token_hex(
                        24
                    )
                )

                auth2 = {
                    "type": "p2p_auth2",
                    "v": PROTOCOL_VERSION,
                    "from": self.identity.peer_id,
                    "to": peer,
                    "pub": b64e(
                        self.identity.public
                    ),
                    "nonce1": auth1[
                        "nonce1"
                    ],
                    "nonce2": nonce2,
                    "ts": int(
                        time.time()
                    )
                }

                outbound2 = dict(
                    auth2
                )

                outbound2[
                    "sig"
                ] = sign_obj(
                    self.identity.private,
                    auth2
                )

                await write_frame(
                    writer,
                    outbound2,
                    32 * 1024
                )

                response3 = (
                    await asyncio.wait_for(
                        read_frame(
                            reader,
                            32 * 1024
                        ),
                        timeout=5
                    )
                )

                if not isinstance(
                    response3,
                    dict
                ):
                    raise ConnectionError(
                        "invalid p2p auth3"
                    )

                if (
                    response3.get(
                        "type"
                    ) != "p2p_auth3" or
                    response3.get(
                        "from"
                    ) != peer or
                    response3.get(
                        "to"
                    ) != self.identity.peer_id or
                    response3.get(
                        "nonce1"
                    ) != auth1[
                        "nonce1"
                    ] or
                    response3.get(
                        "nonce2"
                    ) != nonce2 or
                    not now_ok(
                        response3.get(
                            "ts"
                        )
                    )
                ):
                    raise ConnectionError(
                        "invalid p2p auth3 transcript"
                    )

                transcript_hash = (
                    hashlib.sha256(
                        canonical(
                            auth1
                        ) +
                        canonical(
                            auth2
                        )
                    ).hexdigest()
                )

                if not hmac.compare_digest(
                    str(
                        response3.get(
                            "transcript",
                            ""
                        )
                    ),
                    transcript_hash
                ):
                    raise ConnectionError(
                        "p2p transcript hash mismatch"
                    )

                auth3 = dict(
                    response3
                )

                signature3 = auth3.pop(
                    "sig",
                    ""
                )

                verify_obj(
                    peer_public,
                    auth3,
                    signature3
                )

                replay3 = (
                    "p2p3",
                    peer,
                    auth3[
                        "nonce2"
                    ]
                )

                if not self.replay.add(
                    replay3
                ):
                    raise ConnectionError(
                        "replayed p2p auth3"
                    )

                self.issued_p2p_tokens.pop(
                    peer,
                    None
                )

                await self.register_direct(
                    peer,
                    reader,
                    writer
                )

                return

            except Exception:
                writer.close()

                try:
                    await writer.wait_closed()
                except Exception:
                    pass

    async def connect_direct(
        self,
        peer,
        host,
        port,
        token
    ):
        if peer in self.direct:
            return True

        try:
            reader, writer = (
                await asyncio.wait_for(
                    open_stream(
                        host,
                        int(
                            port
                        ),
                        self.proxy_config()
                    ),
                    timeout=5
                )
            )

            await asyncio.wait_for(
                self.p2p_auth_outgoing(
                    peer,
                    reader,
                    writer,
                    token
                ),
                timeout=8
            )

            asyncio.create_task(
                self.register_direct(
                    peer,
                    reader,
                    writer
                )
            )

            for _ in range(
                50
            ):
                if peer in self.direct:
                    return True

                await asyncio.sleep(
                    0.02
                )

            return peer in self.direct

        except Exception:
            return False

    async def register_direct(
        self,
        peer,
        reader,
        writer
    ):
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

                if not isinstance(
                    frame,
                    dict
                ):
                    continue

                if frame.get(
                    "type"
                ) != "env":
                    continue

                body = frame.get(
                    "body",
                    ""
                )

                if not isinstance(
                    body,
                    str
                ):
                    continue

                if len(
                    body.encode()
                ) > MAX_RELAY_BODY:
                    continue

                try:
                    envelope = json.loads(
                        body
                    )

                except (
                    json.JSONDecodeError,
                    UnicodeError
                ):
                    continue

                if not isinstance(
                    envelope,
                    dict
                ):
                    continue

                try:
                    await self.handle_envelope(
                        peer,
                        envelope
                    )

                except Exception:
                    continue

        except Exception:
            pass

        finally:
            if self.direct.get(
                peer
            ) is direct:
                self.direct.pop(
                    peer,
                    None
                )

            await direct.close()

            if self.node_stream:
                self.notify(
                    f"[P2P] Direct connection to "
                    f"{peer} closed. "
                    f"Falling back to node.",
                    C_YELLOW
                )

    async def send_text(
        self,
        peer,
        text
    ):
        if len(
            text.encode()
        ) > MAX_TEXT:
            raise ValueError(
                "message too large"
            )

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

    async def send_check(
        self,
        peer
    ):
        with state_lock:
            state = self.chats.get(
                peer
            )

            if (
                not state or
                state.get(
                    "status"
                ) != "secured"
            ):
                raise RuntimeError(
                    "chat is not secured"
                )

            sas_key = state[
                "sas_key"
            ]

        token = b64e(
            hashlib.sha256(
                sas_key
            ).digest()[:8]
        )

        await self.send_e2e(
            peer,
            "cmd",
            {
                "op": "check",
                "token": token
            }
        )

    async def offer_file(
        self,
        peer,
        file_path
    ):
        if peer not in self.verified:
            raise PermissionError(
                "verify peer before file transfer"
            )

        path = Path(
            file_path
        )

        if (
            not path.exists() or
            not path.is_file()
        ):
            raise FileNotFoundError(
                str(
                    path
                )
            )

        size = path.stat().st_size

        if size > MAX_FILE_SIZE:
            raise ValueError(
                "file too large"
            )

        active_for_peer = sum(
            1
            for (
                p,
                _
            ) in self.outgoing_files
            if p == peer
        )

        if (
            active_for_peer >=
            MAX_ACTIVE_FILES_PER_PEER
        ):
            raise RuntimeError(
                "too many outgoing file transfers"
            )

        hasher = hashlib.sha256()

        with open(
            path,
            "rb"
        ) as f:
            while True:
                chunk = f.read(
                    1024 *
                    1024
                )

                if not chunk:
                    break

                hasher.update(
                    chunk
                )

        file_id = (
            secrets.token_hex(
                8
            )
        )

        total_chunks = (
            size +
            FILE_CHUNK -
            1
        ) // FILE_CHUNK

        state = {
            "peer": peer,
            "id": file_id,
            "path": path,
            "name": path.name,
            "size": size,
            "sha256": hasher.hexdigest(),
            "chunks": total_chunks,
            "created": time.time(),
            "sending": False
        }

        self.outgoing_files[(
            peer,
            file_id
        )] = state

        await self.send_e2e(
            peer,
            "file_offer",
            {
                "id": file_id,
                "name": path.name,
                "size": size,
                "sha256": state[
                    "sha256"
                ],
                "chunks": total_chunks
            }
        )

        self.notify(
            f"[FILE] Offer sent. ID: "
            f"{file_id}",
            C_CYAN
        )

    async def handle_file_offer(
        self,
        peer,
        payload
    ):
        if peer not in self.verified:
            return

        if not isinstance(
            payload,
            dict
        ):
            return

        peer_pending = sum(
            1
            for (
                p,
                _
            ) in self.pending_file_offers
            if p == peer
        )

        if (
            peer_pending >=
            MAX_PENDING_FILE_OFFERS_PER_PEER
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

        try:
            size = int(
                payload.get(
                    "size",
                    -1
                )
            )

            chunks = int(
                payload.get(
                    "chunks",
                    -1
                )
            )

        except Exception:
            return

        sha256_value = str(
            payload.get(
                "sha256",
                ""
            )
        )

        if (
            not file_id or
            len(
                file_id
            ) > 64 or
            size < 0 or
            size > MAX_FILE_SIZE or
            chunks < 0 or
            len(
                sha256_value
            ) != 64
        ):
            return

        self.pending_file_offers[(
            peer,
            file_id
        )] = {
            "peer": peer,
            "id": file_id,
            "name": name,
            "size": size,
            "sha256": sha256_value,
            "chunks": chunks,
            "created": time.time()
        }

        self.notify(
            f"[FILE] {peer} offers "
            f"{name} ({size} bytes), "
            f"ID {file_id}. "
            f"Use /accept {file_id} "
            f"or /reject {file_id}.",
            C_MAGENTA
        )

    async def accept_file(
        self,
        peer,
        file_id
    ):
        offer = self.pending_file_offers.get(
            (
                peer,
                file_id
            )
        )

        if not offer:
            raise RuntimeError(
                "file offer not found"
            )

        if peer not in self.verified:
            raise RuntimeError(
                "peer not verified"
            )

        active_total = len(
            self.incoming_files
        )

        active_peer = sum(
            1
            for (
                p,
                _
            ) in self.incoming_files
            if p == peer
        )

        if (
            active_total >=
            MAX_ACTIVE_FILES_TOTAL
        ):
            raise RuntimeError(
                "too many active incoming files"
            )

        if (
            active_peer >=
            MAX_ACTIVE_FILES_PER_PEER
        ):
            raise RuntimeError(
                "too many active files from this peer"
            )

        if (
            self.incoming_reserved +
            offer[
                "size"
            ] >
            MAX_INCOMING_RESERVED
        ):
            raise RuntimeError(
                "incoming file quota exceeded"
            )

        free_space = shutil.disk_usage(
            DOWNLOADS
        ).free

        if (
            free_space <
            offer[
                "size"
            ] +
            FILE_FREE_SPACE_MARGIN
        ):
            raise RuntimeError(
                "not enough free disk space"
            )

        final_path = (
            unique_download_path(
                offer[
                    "name"
                ]
            )
        )

        part_path = Path(
            str(
                final_path
            ) +
            "." +
            file_id +
            ".part"
        )

        fd = os.open(
            part_path,
            (
                os.O_WRONLY |
                os.O_CREAT |
                os.O_EXCL
            ),
            0o600
        )

        os.close(
            fd
        )

        state = {
            **offer,
            "final": final_path,
            "part": part_path,
            "index": 0,
            "written": 0,
            "hash": hashlib.sha256(),
            "last_activity": time.time()
        }

        self.incoming_files[(
            peer,
            file_id
        )] = state

        self.incoming_reserved += (
            offer[
                "size"
            ]
        )

        self.pending_file_offers.pop(
            (
                peer,
                file_id
            ),
            None
        )

        await self.send_e2e(
            peer,
            "cmd",
            {
                "op": "file_accept",
                "id": file_id
            }
        )

        self.notify(
            f"[FILE] Accepted {file_id}.",
            C_GREEN
        )

    async def reject_file(
        self,
        peer,
        file_id
    ):
        offer = self.pending_file_offers.pop(
            (
                peer,
                file_id
            ),
            None
        )

        if not offer:
            raise RuntimeError(
                "file offer not found"
            )

        await self.send_e2e(
            peer,
            "cmd",
            {
                "op": "file_reject",
                "id": file_id
            }
        )

    async def stream_outgoing_file(
        self,
        peer,
        file_id
    ):
        state = self.outgoing_files.get(
            (
                peer,
                file_id
            )
        )

        if not state:
            return

        if state.get(
            "sending"
        ):
            return

        state[
            "sending"
        ] = True

        path = state[
            "path"
        ]

        try:
            if not path.exists():
                raise FileNotFoundError(
                    str(
                        path
                    )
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

                    total = max(
                        state[
                            "chunks"
                        ],
                        1
                    )

                    pct = int(
                        index *
                        100 /
                        total
                    )

                    self.notify(
                        f"[FILE] "
                        f"{state['name']}: "
                        f"{pct}%",
                        C_CYAN
                    )

            await self.send_e2e(
                peer,
                "file_end",
                {
                    "id": file_id
                }
            )

            self.add_history(
                peer,
                self.identity.peer_id,
                state[
                    "name"
                ],
                True
            )

        except Exception as exc:
            self.notify(
                f"[FILE] Send failed: "
                f"{exc}",
                C_RED
            )

        finally:
            self.outgoing_files.pop(
                (
                    peer,
                    file_id
                ),
                None
            )

    async def handle_file_chunk(
        self,
        peer,
        payload
    ):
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

        state = self.incoming_files.get(
            (
                peer,
                file_id
            )
        )

        if not state:
            return

        try:
            index = int(
                payload.get(
                    "index",
                    -1
                )
            )

        except Exception:
            self.abort_incoming(
                peer,
                file_id
            )

            return

        if index != state[
            "index"
        ]:
            self.abort_incoming(
                peer,
                file_id
            )

            return

        try:
            data = b64d(
                payload.get(
                    "data",
                    ""
                )
            )

        except Exception:
            self.abort_incoming(
                peer,
                file_id
            )

            return

        if (
            len(
                data
            ) > FILE_CHUNK or
            state[
                "written"
            ] +
            len(
                data
            ) >
            state[
                "size"
            ]
        ):
            self.abort_incoming(
                peer,
                file_id
            )

            return

        with open(
            state[
                "part"
            ],
            "ab"
        ) as f:
            f.write(
                data
            )

        state[
            "hash"
        ].update(
            data
        )

        state[
            "written"
        ] += len(
            data
        )

        state[
            "index"
        ] += 1

        state[
            "last_activity"
        ] = time.time()

    async def handle_file_end(
        self,
        peer,
        payload
    ):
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

        self.incoming_reserved = max(
            0,
            self.incoming_reserved -
            state[
                "size"
            ]
        )

        good = (
            state[
                "written"
            ] ==
            state[
                "size"
            ] and
            state[
                "index"
            ] ==
            state[
                "chunks"
            ] and
            hmac.compare_digest(
                state[
                    "hash"
                ].hexdigest(),
                state[
                    "sha256"
                ]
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
                f"[FILE] Integrity check failed "
                f"for {file_id}.",
                C_RED
            )

            return

        os.replace(
            state[
                "part"
            ],
            state[
                "final"
            ]
        )

        self.add_history(
            peer,
            peer,
            str(
                state[
                    "final"
                ]
            ),
            True
        )

        self.notify(
            f"[FILE] Saved: "
            f"{state['final']}",
            C_GREEN
        )

    def cleanup_incoming_state(
        self,
        state
    ):
        try:
            part = state.get(
                "part"
            )

            if (
                part and
                Path(
                    part
                ).exists()
            ):
                Path(
                    part
                ).unlink()

        except OSError:
            pass

        self.incoming_reserved = max(
            0,
            self.incoming_reserved -
            int(
                state.get(
                    "size",
                    0
                )
            )
        )

    def abort_incoming(
        self,
        peer,
        file_id
    ):
        state = self.incoming_files.pop(
            (
                peer,
                file_id
            ),
            None
        )

        if state:
            self.cleanup_incoming_state(
                state
            )

    async def file_cleanup_loop(
        self
    ):
        try:
            while True:
                await asyncio.sleep(
                    10
                )

                now = time.time()

                for key, offer in list(
                    self.pending_file_offers.items()
                ):
                    if (
                        now -
                        offer[
                            "created"
                        ] >
                        FILE_IDLE_TIMEOUT
                    ):
                        self.pending_file_offers.pop(
                            key,
                            None
                        )

                for (
                    peer,
                    file_id
                ), state in list(
                    self.incoming_files.items()
                ):
                    if (
                        now -
                        state[
                            "last_activity"
                        ] >
                        FILE_IDLE_TIMEOUT
                    ):
                        self.abort_incoming(
                            peer,
                            file_id
                        )

                for key, state in list(
                    self.outgoing_files.items()
                ):
                    if (
                        not state.get(
                            "sending"
                        ) and
                        now -
                        state[
                            "created"
                        ] >
                        FILE_IDLE_TIMEOUT
                    ):
                        self.outgoing_files.pop(
                            key,
                            None
                        )

                for peer, grant in list(
                    self.issued_p2p_tokens.items()
                ):
                    if grant[
                        "expires"
                    ] < now:
                        self.issued_p2p_tokens.pop(
                            peer,
                            None
                        )

                for peer, request_time in list(
                    self.pending_p2p_requests.items()
                ):
                    if (
                        now -
                        request_time >
                        P2P_GRANT_TTL
                    ):
                        self.pending_p2p_requests.pop(
                            peer,
                            None
                        )

        except asyncio.CancelledError:
            return

    async def handle_envelope(
        self,
        peer,
        envelope
    ):
        if not isinstance(
            envelope,
            dict
        ):
            return

        typ = envelope.get(
            "type"
        )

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

    async def reset_chat(
        self,
        peer
    ):
        direct = self.direct.pop(
            peer,
            None
        )

        if direct:
            try:
                await direct.close()
            except Exception:
                pass

        with state_lock:
            self.chats.pop(
                peer,
                None
            )

        await self.start_chat(
            peer
        )

    async def start_embedded_node(
        self,
        port=7234
    ):
        if self.embedded_node:
            return (
                self.embedded_node
                .public_key_b64()
            )

        node = NodeServer()

        await node.start(
            "0.0.0.0",
            int(
                port
            )
        )

        self.embedded_node = node

        return node.public_key_b64()

    async def stop_embedded_node(
        self
    ):
        if self.embedded_node:
            await self.embedded_node.stop()

            self.embedded_node = None

    def export_node_installers(
        self,
        port=7234
    ):
        if getattr(
            sys,
            "frozen",
            False
        ):
            raise RuntimeError(
                "Run the source .py version to export installers."
            )

        source_path = Path(
            __file__
        ).resolve()

        if not source_path.exists():
            raise FileNotFoundError(
                str(
                    source_path
                )
            )

        encoded = base64.b64encode(
            source_path.read_bytes()
        ).decode()

        bat_chunks = [
            encoded[
                i:i + 6800
            ]
            for i in range(
                0,
                len(
                    encoded
                ),
                6800
            )
        ]

        win_lines = [
            "@echo off",
            "chcp 65001 >nul",
            "setlocal EnableExtensions",
            "title Nios Node Installer",
            f"set \"NIOS_PORT={int(port)}\"",
            "set \"NIOS_ROOT=%LOCALAPPDATA%\\NiosNode\"",
            "set \"NIOS_SCRIPT=%NIOS_ROOT%\\nios_node.py\"",
            "set \"NIOS_VENV=%NIOS_ROOT%\\venv\"",
            "if not exist \"%NIOS_ROOT%\" mkdir \"%NIOS_ROOT%\"",
            "if exist \"%NIOS_ROOT%\\nios_node.b64\" del /f /q \"%NIOS_ROOT%\\nios_node.b64\"",
            "echo [*] Restoring Nios node..."
        ]

        for chunk in bat_chunks:
            win_lines.append(
                f">>\"%NIOS_ROOT%\\nios_node.b64\" echo {chunk}"
            )

        win_lines += [
            "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"$b=[IO.File]::ReadAllText($env:LOCALAPPDATA+'\\NiosNode\\nios_node.b64').Replace([Environment]::NewLine,'');[IO.File]::WriteAllBytes($env:LOCALAPPDATA+'\\NiosNode\\nios_node.py',[Convert]::FromBase64String($b))\"",
            "if errorlevel 1 (",
            "  echo [!] Failed to restore Nios source.",
            "  pause",
            "  exit /b 1",
            ")",
            "del /f /q \"%NIOS_ROOT%\\nios_node.b64\"",
            "where py.exe >nul 2>&1",
            "if errorlevel 1 (",
            "  echo [!] Python Launcher was not found.",
            "  echo Install Python 3.11 or newer from python.org, then run this installer again.",
            "  pause",
            "  exit /b 1",
            ")",
            "if not exist \"%NIOS_VENV%\\Scripts\\python.exe\" (",
            "  echo [*] Creating isolated Python environment...",
            "  py.exe -3 -m venv \"%NIOS_VENV%\"",
            "  if errorlevel 1 (",
            "    echo [!] Failed to create virtual environment.",
            "    pause",
            "    exit /b 1",
            "  )",
            ")",
            "echo [*] Installing dependency into isolated environment...",
            f"\"%NIOS_VENV%\\Scripts\\python.exe\" -m pip install \"{CRYPTO_REQUIREMENT}\"",
            "if errorlevel 1 (",
            "  echo [!] Dependency installation failed.",
            "  pause",
            "  exit /b 1",
            ")",
            "echo [*] Requesting firewall rule...",
            "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"$p=$env:NIOS_PORT; Start-Process -FilePath ($env:SystemRoot+'\\System32\\WindowsPowerShell\\v1.0\\powershell.exe') -Verb RunAs -Wait -ArgumentList @('-NoProfile','-Command',\\\"if (-not (Get-NetFirewallRule -DisplayName 'Nios Node TCP' -ErrorAction SilentlyContinue)) { New-NetFirewallRule -DisplayName 'Nios Node TCP' -Direction Inbound -Action Allow -Protocol TCP -LocalPort $p }\\\")\"",
            "echo.",
            "echo [+] Nios Node is ready.",
            "echo [+] Port: %NIOS_PORT%",
            "echo [+] NAT or CGNAT may still require router/provider configuration.",
            "echo.",
            "\"%NIOS_VENV%\\Scripts\\python.exe\" \"%NIOS_SCRIPT%\" --node %NIOS_PORT%",
            "echo.",
            "echo [!] Node stopped.",
            "pause"
        ]

        linux_lines = [
            "#!/usr/bin/env bash",
            "set -e",
            f"NIOS_PORT={int(port)}",
            'NIOS_ROOT="${XDG_DATA_HOME:-$HOME/.local/share}/nios-node"',
            'NIOS_SCRIPT="$NIOS_ROOT/nios_node.py"',
            'NIOS_VENV="$NIOS_ROOT/venv"',
            'mkdir -p "$NIOS_ROOT"',
            'chmod 700 "$NIOS_ROOT"',
            'cat > "$NIOS_ROOT/nios_node.b64" <<\'NIOS_BASE64\''
        ]

        linux_lines += [
            encoded[
                i:i + 76
            ]
            for i in range(
                0,
                len(
                    encoded
                ),
                76
            )
        ]

        linux_lines += [
            "NIOS_BASE64",
            'base64 -d "$NIOS_ROOT/nios_node.b64" > "$NIOS_SCRIPT"',
            'rm -f "$NIOS_ROOT/nios_node.b64"',
            'chmod 600 "$NIOS_SCRIPT"',
            'if ! command -v python3 >/dev/null 2>&1; then',
            '  echo "[!] Python 3 is required. Install Python 3.11+ with your system package manager."',
            '  exit 1',
            'fi',
            'if [ ! -x "$NIOS_VENV/bin/python" ]; then',
            '  echo "[*] Creating isolated Python environment..."',
            '  python3 -m venv "$NIOS_VENV"',
            'fi',
            'echo "[*] Installing dependency into isolated environment..."',
            f'"$NIOS_VENV/bin/python" -m pip install "{CRYPTO_REQUIREMENT}"',
            'if command -v ufw >/dev/null 2>&1; then',
            '  echo "[*] Requesting UFW rule..."',
            '  sudo ufw allow "$NIOS_PORT/tcp" || true',
            'elif command -v firewall-cmd >/dev/null 2>&1; then',
            '  echo "[*] Requesting firewalld rule..."',
            '  sudo firewall-cmd --permanent --add-port="$NIOS_PORT/tcp" || true',
            '  sudo firewall-cmd --reload || true',
            'else',
            '  echo "[!] No supported firewall manager detected. Ensure TCP port $NIOS_PORT is allowed if required."',
            'fi',
            'echo ""',
            'echo "[+] Nios Node is ready."',
            'echo "[+] Port: $NIOS_PORT"',
            'echo "[+] NAT or CGNAT may still require router/provider configuration."',
            'echo ""',
            'exec "$NIOS_VENV/bin/python" "$NIOS_SCRIPT" --node "$NIOS_PORT"'
        ]

        win_path = Path.cwd() / (
            "deploy_node_win.bat"
        )

        linux_path = Path.cwd() / (
            "deploy_node_linux.sh"
        )

        win_path.write_text(
            "\r\n".join(
                win_lines
            ),
            encoding="utf-8"
        )

        linux_path.write_text(
            "\n".join(
                linux_lines
            ),
            encoding="utf-8"
        )

        if os.name != "nt":
            try:
                os.chmod(
                    linux_path,
                    0o755
                )
            except OSError:
                pass

        return (
            win_path,
            linux_path
        )


def run_coro(
    loop,
    coroutine,
    timeout=None
):
    future = (
        asyncio
        .run_coroutine_threadsafe(
            coroutine,
            loop
        )
    )

    try:
        return future.result(
            timeout
        )

    except concurrent.futures.TimeoutError:
        future.cancel()
        raise


def loop_thread(
    loop
):
    asyncio.set_event_loop(
        loop
    )

    loop.run_forever()


def show_chat(
    app,
    peer
):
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

    sas_key = state.get(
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
        f"Verified: "
        f"{'yes' if verified else 'no'} | "
        f"Route: {route}"
    )

    if sas_key:
        print(
            f"SAS: "
            f"{C_GREEN}"
            f"{sas_words(sas_key)}"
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
        f"/b | /verify | /check | /reset | "
        f"/p2p | /p2p accept | /p2p deny | "
        f"/f <path> | /files | "
        f"/accept <id> | /reject <id>"
        f"{C_RESET}\n"
    )

    for message in history:
        sender = message[
            "from"
        ]

        if (
            app.identity and
            sender ==
            app.identity.peer_id
        ):
            label = "You"
            color = C_GREEN

        elif sender == "System":
            label = "System"
            color = C_YELLOW

        else:
            label = "Peer"
            color = C_CYAN

        if message[
            "is_file"
        ]:
            print(
                f"{color}[{label}]:"
                f"{C_RESET} "
                f"{C_YELLOW}"
                f"[FILE: "
                f"{message['content']}]"
                f"{C_RESET}"
            )

        else:
            print(
                f"{color}[{label}]:"
                f"{C_RESET} "
                f"{message['content']}"
            )

    print(
        "\n> ",
        end="",
        flush=True
    )


def show_file_offers(
    app,
    peer
):
    offers = [
        value
        for (
            p,
            _
        ), value
        in app.pending_file_offers.items()
        if p == peer
    ]

    if not offers:
        print(
            "No pending file offers."
        )

        return

    for offer in offers:
        print(
            f"{offer['id']} | "
            f"{offer['name']} | "
            f"{offer['size']} bytes"
        )


def verify_peer_interactive(
    app,
    peer
):
    with state_lock:
        state = app.chats.get(
            peer,
            {}
        )

        if (
            state.get(
                "status"
            ) != "secured" or
            not state.get(
                "peer_identity"
            ) or
            not state.get(
                "sas_key"
            )
        ):
            print(
                f"{C_RED}"
                f"Chat is not secured."
                f"{C_RESET}"
            )

            input(
                "Enter..."
            )

            return

        words = sas_word_list(
            state[
                "sas_key"
            ]
        )

        peer_identity = state[
            "peer_identity"
        ]

    print()
    print(
        f"{C_YELLOW}"
        f"Compare this SAS through "
        f"an independent channel:"
        f"{C_RESET}"
    )

    print(
        f"{C_GREEN}"
        +
        " | ".join(
            words
        )
        +
        f"{C_RESET}"
    )

    print()
    print(
        "Do not confirm based only on "
        "what arrived through this chat."
    )

    expected = (
        words[-2] +
        " " +
        words[-1]
    )

    typed = input(
        "Type the final two words exactly: "
    ).strip().lower()

    if not hmac.compare_digest(
        typed,
        expected.lower()
    ):
        print(
            f"{C_RED}"
            f"Verification cancelled."
            f"{C_RESET}"
        )

        input(
            "Enter..."
        )

        return

    app.verified[
        peer
    ] = peer_identity

    app.cfg[
        "verified"
    ] = app.verified

    app.save_cfg()

    app.add_history(
        peer,
        "System",
        "SAS manually confirmed and identity pinned."
    )

    print(
        f"{C_GREEN}"
        f"Peer verified."
        f"{C_RESET}"
    )

    input(
        "Enter..."
    )


def chat_loop(
    app,
    loop,
    peer
):
    app.active_peer = peer

    try:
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
                return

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

            if status == "compromised":
                print(
                    f"{C_RED}"
                    f"Chat is blocked because "
                    f"the verified identity changed."
                    f"{C_RESET}"
                )

                input(
                    "Enter..."
                )

                continue

            if text == "/verify":
                verify_peer_interactive(
                    app,
                    peer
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

                except Exception as exc:
                    print(
                        f"{C_RED}"
                        f"{exc}"
                        f"{C_RESET}"
                    )

                    input(
                        "Enter..."
                    )

                continue

            if text == "/reset":
                try:
                    run_coro(
                        loop,
                        app.reset_chat(
                            peer
                        ),
                        15
                    )

                except Exception as exc:
                    print(
                        f"{C_RED}"
                        f"{exc}"
                        f"{C_RESET}"
                    )

                    input(
                        "Enter..."
                    )

                continue

            if text == "/p2p":
                try:
                    run_coro(
                        loop,
                        app.request_p2p(
                            peer
                        ),
                        10
                    )

                except Exception as exc:
                    print(
                        f"{C_RED}"
                        f"{exc}"
                        f"{C_RESET}"
                    )

                    input(
                        "Enter..."
                    )

                continue

            if text == "/p2p accept":
                try:
                    run_coro(
                        loop,
                        app.accept_p2p(
                            peer
                        ),
                        10
                    )

                except Exception as exc:
                    print(
                        f"{C_RED}"
                        f"{exc}"
                        f"{C_RESET}"
                    )

                    input(
                        "Enter..."
                    )

                continue

            if text == "/p2p deny":
                try:
                    run_coro(
                        loop,
                        app.deny_p2p(
                            peer
                        ),
                        10
                    )

                except Exception as exc:
                    print(
                        f"{C_RED}"
                        f"{exc}"
                        f"{C_RESET}"
                    )

                    input(
                        "Enter..."
                    )

                continue

            if text == "/files":
                show_file_offers(
                    app,
                    peer
                )

                input(
                    "Enter..."
                )

                continue

            if text.startswith(
                "/accept "
            ):
                file_id = text.split(
                    " ",
                    1
                )[1].strip()

                try:
                    run_coro(
                        loop,
                        app.accept_file(
                            peer,
                            file_id
                        ),
                        10
                    )

                except Exception as exc:
                    print(
                        f"{C_RED}"
                        f"{exc}"
                        f"{C_RESET}"
                    )

                    input(
                        "Enter..."
                    )

                continue

            if text.startswith(
                "/reject "
            ):
                file_id = text.split(
                    " ",
                    1
                )[1].strip()

                try:
                    run_coro(
                        loop,
                        app.reject_file(
                            peer,
                            file_id
                        ),
                        10
                    )

                except Exception as exc:
                    print(
                        f"{C_RED}"
                        f"{exc}"
                        f"{C_RESET}"
                    )

                    input(
                        "Enter..."
                    )

                continue

            if text.startswith(
                "/f "
            ):
                file_path = text[
                    3:
                ].strip()

                try:
                    run_coro(
                        loop,
                        app.offer_file(
                            peer,
                            file_path
                        )
                    )

                except Exception as exc:
                    print(
                        f"{C_RED}"
                        f"{exc}"
                        f"{C_RESET}"
                    )

                    input(
                        "Enter..."
                    )

                continue

            if status != "secured":
                print(
                    f"{C_YELLOW}"
                    f"Secure session is not ready."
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

            except Exception as exc:
                print(
                    f"{C_RED}"
                    f"{exc}"
                    f"{C_RESET}"
                )

                input(
                    "Enter..."
                )

    finally:
        app.active_peer = None


def session_menu(
    app,
    loop
):
    while app.node_stream:
        clear_screen()

        print(
            f"{C_BLUE}{C_BOLD}"
            f"--- Nios Session ---"
            f"{C_RESET}"
        )

        print(
            f"Your PeerID: "
            f"{C_GREEN}"
            f"{app.identity.peer_id}"
            f"{C_RESET}"
        )

        print(
            f"P2P listener port: "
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
                f"SOCKS5 enabled."
                f"{C_RESET}"
            )

            print(
                f"{C_YELLOW}"
                f"The node sees the proxy "
                f"connection IP, but the proxy "
                f"still sees your source IP."
                f"{C_RESET}"
            )

        print()
        print(
            "1. New chat"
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

            except Exception as exc:
                print(
                    f"{C_RED}"
                    f"{exc}"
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
                    "No active chats."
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

                route = (
                    "P2P"
                    if peer in app.direct
                    else "NODE"
                )

                verified = (
                    "Verified"
                    if peer in app.verified
                    else "Unverified"
                )

                print(
                    f"{index}. "
                    f"{peer} "
                    f"[{state.get('status')}] "
                    f"[{verified}] "
                    f"[{route}]"
                )

            selection = input(
                "\nNumber or b: "
            ).strip()

            if (
                selection.isdigit() and
                int(
                    selection
                ) < len(
                    peers
                )
            ):
                chat_loop(
                    app,
                    loop,
                    peers[
                        int(
                            selection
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
                "Node transport:"
            )

            print(
                " - pinned X25519 node key"
            )

            print(
                " - separate client→server "
                "and server→client AES-GCM keys"
            )

            print(
                " - monotonic 64-bit sequence "
                "numbers used as nonce counters"
            )

            print()
            print(
                "E2E:"
            )

            print(
                " - Ed25519 identity signatures"
            )

            print(
                " - ephemeral X25519 handshake"
            )

            print(
                " - DH Double Ratchet"
            )

            print(
                " - bounded skipped keys"
            )

            print(
                " - stable manual SAS"
            )

            print()
            print(
                "P2P:"
            )

            print(
                " - disabled until E2E exists"
            )

            print(
                " - explicit consent required"
            )

            print(
                " - node route lookup requires "
                "one-time grant token"
            )

            print(
                " - auth1/auth2/auth3 signed "
                "challenge-response"
            )

            print(
                " - if direct connection fails, "
                "messages remain on node relay"
            )

            print()
            print(
                "Files:"
            )

            print(
                " - verified peers only"
            )

            print(
                " - explicit offer/accept"
            )

            print(
                " - transfer/disk quotas"
            )

            print(
                " - SHA-256 final integrity check"
            )

            print()
            print(
                f"{C_YELLOW}"
                f"This is still a custom "
                f"unaudited protocol."
                f"{C_RESET}"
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

            return


def proxy_menu(
    app
):
    clear_screen()

    current = app.cfg.get(
        "proxy",
        {}
    )

    print(
        f"{C_BLUE}"
        f"--- SOCKS5 Privacy ---"
        f"{C_RESET}\n"
    )

    print(
        "Use only a SOCKS5 proxy "
        "you are permitted to use."
    )

    print(
        "The node normally sees the proxy "
        "connection IP instead of your "
        "direct connection IP."
    )

    print(
        "The proxy itself can see your "
        "source IP and destination."
    )

    print(
        "This is privacy routing, "
        "not anonymity.\n"
    )

    current_enabled = bool(
        current.get(
            "enabled"
        )
    )

    answer = input(
        f"Enable SOCKS5? "
        f"[{'y' if current_enabled else 'n'}] "
        f"(y/n): "
    ).strip().lower()

    if answer not in {
        "y",
        "n"
    }:
        answer = (
            "y"
            if current_enabled
            else "n"
        )

    if answer == "n":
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
        int(
            port_input
        )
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
        "(memory only, blank if none): "
    )

    app.proxy_runtime_password = (
        password
    )

    app.cfg[
        "proxy"
    ] = {
        "enabled": True,
        "host": host,
        "port": port,
        "username": username
    }

    app.save_cfg()


async def standalone_node(
    port
):
    node = NodeServer()

    await node.start(
        "0.0.0.0",
        int(
            port
        )
    )

    print(
        f"PORT: {port}"
    )

    print(
        f"NODE KEY: "
        f"{node.public_key_b64()}"
    )

    print()
    print(
        "Press Ctrl+C to stop."
    )

    try:
        await asyncio.Event().wait()

    finally:
        await node.stop()


def main():
    if (
        len(
            sys.argv
        ) >= 2 and
        sys.argv[
            1
        ] == "--node"
    ):
        port = (
            int(
                sys.argv[
                    2
                ]
            )
            if len(
                sys.argv
            ) >= 3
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
        args=(
            loop,
        ),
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
            f"Data: {DATA_DIR}"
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
            ephemeral = (
                choice == "2"
            )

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
                int(
                    port_input
                )
                if port_input
                else int(
                    saved_port
                )
            )

            shown_key = (
                saved_key[
                    :14
                ] + "..."
                if saved_key
                else ""
            )

            key = input(
                f"Node key [{shown_key}]: "
            ).strip() or saved_key

            if (
                not host or
                not key
            ):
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
                proxy.get(
                    "enabled"
                ) and
                proxy.get(
                    "username"
                ) and
                not app.proxy_runtime_password
            ):
                app.proxy_runtime_password = input(
                    "SOCKS5 password "
                    "for this run: "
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

            except Exception as exc:
                print(
                    f"{C_RED}"
                    f"Connection failed: "
                    f"{exc}"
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
                int(
                    port_input
                )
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
                    f"[+] Embedded node started."
                    f"{C_RESET}"
                )

                print(
                    f"Port: {port}"
                )

                print(
                    f"Node key: {key}"
                )

                print(
                    "Remote access may still require "
                    "router port forwarding if you are "
                    "behind NAT."
                )

            except Exception as exc:
                print(
                    f"{C_RED}"
                    f"{exc}"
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
                int(
                    port_input
                )
                if port_input
                else 7234
            )

            try:
                win_path, linux_path = (
                    app.export_node_installers(
                        port
                    )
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
                    f"Linux:   {linux_path}"
                )

                print()
                print(
                    "Both installers contain the "
                    "full Nios source."
                )

                print(
                    "They create an isolated venv "
                    "instead of running pip as administrator."
                )

                print(
                    "Only the firewall operation may "
                    "request elevated privileges."
                )

            except Exception as exc:
                print(
                    f"{C_RED}"
                    f"Export failed: "
                    f"{exc}"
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

            except Exception as exc:
                print(
                    f"{C_RED}"
                    f"{exc}"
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

            return


if __name__ == "__main__":
    main()
