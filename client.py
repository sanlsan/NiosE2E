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
import urllib.request
import urllib.parse
from pathlib import Path
from collections import deque, OrderedDict

from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
from cryptography.hazmat.primitives.serialization import PublicFormat, Encoding, PrivateFormat, NoEncryption
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

try:
    from prompt_toolkit import PromptSession
    from prompt_toolkit.patch_stdout import patch_stdout
except ImportError:
    PromptSession = None
    patch_stdout = None

if os.name == "nt":
    os.system("")

APP_VERSION = "0.4.0"
PROTOCOL_VERSION = 3

CRYPTO_REQUIREMENT = "cryptography>=42,<50"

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
MAX_REPLAY_ITEMS = 10000

MAX_CHATS = 128
MAX_UNVERIFIED_CHATS = 32
MAX_HISTORY_MESSAGES_PER_PEER = 200
MAX_HISTORY_BYTES_PER_PEER = 2 * 1024 * 1024
MAX_HISTORY_BYTES_TOTAL = 32 * 1024 * 1024

HANDSHAKE_TTL = 180
P2P_GRANT_TTL = 90

NODE_MAX_CLIENTS = 512
NODE_MAX_ACCEPTED_CONNECTIONS = 640
NODE_MAX_CONNECTIONS_PER_IP = 8
NODE_MAX_HANDSHAKES = 64
NODE_IDLE_TIMEOUT = 100
NODE_RATE_WINDOW = 10
NODE_RATE_MESSAGES = 600
NODE_RATE_BYTES = 24 * 1024 * 1024

P2P_MAX_ACCEPTED_CONNECTIONS = 64
P2P_MAX_HANDSHAKES = 16
P2P_IP_WINDOW = 60
P2P_IP_LIMIT = 24

UPDATE_CHECK_INTERVAL = 6 * 60 * 60
UPDATE_MAX_SIZE = 6 * 1024 * 1024
UPDATE_MANIFEST_MAX_SIZE = 64 * 1024

DEFAULT_UPDATE_MANIFEST_URL = os.environ.get(
    "NIOS_UPDATE_MANIFEST_URL",
    ""
)

DEFAULT_UPDATE_PUBLIC_KEY_B64 = os.environ.get(
    "NIOS_UPDATE_PUBLIC_KEY_B64",
    ""
)

C_BLUE = "\033[94m"
C_GREEN = "\033[92m"
C_RED = "\033[91m"
C_YELLOW = "\033[93m"
C_CYAN = "\033[96m"
C_MAGENTA = "\033[95m"
C_WHITE = "\033[97m"
C_BOLD = "\033[1m"
C_RESET = "\033[0m"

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


def get_data_dir():
    if os.name == "nt":
        root = Path(
            os.environ.get(
                "LOCALAPPDATA",
                Path.home()
            )
        ) / "Nios"
    elif sys.platform == "darwin":
        root = (
            Path.home() /
            "Library" /
            "Application Support" /
            "Nios"
        )
    else:
        xdg = os.environ.get(
            "XDG_DATA_HOME"
        )
        root = (
            Path(xdg) / "nios"
            if xdg
            else
            Path.home() /
            ".local" /
            "share" /
            "nios"
        )

    root.mkdir(
        parents=True,
        exist_ok=True
    )

    if os.name != "nt":
        try:
            os.chmod(
                root,
                0o700
            )
        except OSError:
            pass

    return root


DATA_DIR = get_data_dir()
DOWNLOADS = DATA_DIR / "downloads"
DOWNLOADS.mkdir(
    parents=True,
    exist_ok=True
)

if os.name != "nt":
    try:
        os.chmod(
            DOWNLOADS,
            0o700
        )
    except OSError:
        pass

CONFIG_PATH = DATA_DIR / "config.json"
IDENTITY_PATH = DATA_DIR / "identity.bin"
NODE_KEY_PATH = DATA_DIR / "node_server.bin"


def clear_screen():
    os.system(
        "cls"
        if os.name == "nt"
        else "clear"
    )


def canonical(obj):
    return json.dumps(
        obj,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":")
    ).encode()


def b64e(data):
    return base64.b64encode(
        data
    ).decode()


def b64d(text):
    if isinstance(
        text,
        str
    ):
        text = text.encode()

    return base64.b64decode(
        text,
        validate=True
    )


def peer_id_from_pub(pub):
    return (
        hashlib.sha256(
            pub
        )
        .digest()[:16]
        .hex()
        .upper()
    )


def hkdf(
    salt,
    material,
    info,
    length=32
):
    return HKDF(
        algorithm=SHA256(),
        length=length,
        salt=salt,
        info=info
    ).derive(
        material
    )


def kdf_rk(
    root_key,
    dh_output
):
    output = hkdf(
        root_key,
        dh_output,
        b"Nios-DoubleRatchet-RK-v3",
        64
    )

    return (
        output[:32],
        output[32:]
    )


def kdf_ck(
    chain_key
):
    next_chain = hmac.new(
        chain_key,
        b"\x01",
        hashlib.sha256
    ).digest()

    message_key = hmac.new(
        chain_key,
        b"\x02",
        hashlib.sha256
    ).digest()

    return (
        next_chain,
        message_key
    )


def random_aead_encrypt(
    key,
    plaintext,
    aad=None
):
    nonce = os.urandom(
        12
    )

    return (
        nonce +
        AESGCM(
            key
        ).encrypt(
            nonce,
            plaintext,
            aad
        )
    )


def random_aead_decrypt(
    key,
    ciphertext,
    aad=None
):
    if len(
        ciphertext
    ) < 28:
        raise ValueError(
            "ciphertext too short"
        )

    return AESGCM(
        key
    ).decrypt(
        ciphertext[:12],
        ciphertext[12:],
        aad
    )


def sequence_nonce(
    sequence
):
    return (
        b"\x00\x00\x00\x00" +
        int(
            sequence
        ).to_bytes(
            8,
            "big"
        )
    )


def terminal_safe(
    text
):
    result = []

    for char in str(
        text
    ):
        code = ord(
            char
        )

        if char in (
            "\n",
            "\t"
        ):
            result.append(
                char
            )
        elif (
            code < 0x20 or
            0x7F <= code <= 0x9F
        ):
            result.append(
                "�"
            )
        else:
            result.append(
                char
            )

    return "".join(
        result
    )


def safe_regular_file(
    path
):
    path = Path(
        path
    )

    if not path.exists():
        return False

    if path.is_symlink():
        raise RuntimeError(
            "Refusing symlink secret file"
        )

    st = path.stat()

    if not stat.S_ISREG(
        st.st_mode
    ):
        raise RuntimeError(
            "Secret path is not a regular file"
        )

    return True


def secure_write_file(
    path,
    data
):
    path = Path(
        path
    )

    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    if (
        path.exists() and
        path.is_symlink()
    ):
        raise RuntimeError(
            "Refusing symlink path"
        )

    temp_path = (
        path.parent /
        (
            path.name +
            "." +
            secrets.token_hex(
                8
            ) +
            ".tmp"
        )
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
        temp_path,
        flags,
        0o600
    )

    try:
        with os.fdopen(
            fd,
            "wb",
            closefd=True
        ) as file_obj:
            file_obj.write(
                data
            )

            file_obj.flush()

            os.fsync(
                file_obj.fileno()
            )

        os.replace(
            temp_path,
            path
        )

        if os.name != "nt":
            os.chmod(
                path,
                0o600
            )

    finally:
        try:
            if temp_path.exists():
                temp_path.unlink()
        except OSError:
            pass


def atomic_write_json(
    path,
    obj
):
    secure_write_file(
        path,
        json.dumps(
            obj,
            ensure_ascii=False,
            indent=2
        ).encode()
    )


def load_json(
    path,
    default
):
    try:
        path = Path(
            path
        )

        if not path.exists():
            return default

        if path.is_symlink():
            return default

        with open(
            path,
            "r",
            encoding="utf-8"
        ) as file_obj:
            obj = json.load(
                file_obj
            )

        if isinstance(
            obj,
            type(
                default
            )
        ):
            return obj

        return default

    except Exception:
        return default


if os.name == "nt":
    import ctypes
    from ctypes import wintypes

    class DATA_BLOB(
        ctypes.Structure
    ):
        _fields_ = [
            (
                "cbData",
                wintypes.DWORD
            ),
            (
                "pbData",
                ctypes.POINTER(
                    ctypes.c_ubyte
                )
            )
        ]

    def dpapi_protect(
        data
    ):
        source_buffer = (
            ctypes.c_ubyte *
            len(
                data
            )
        ).from_buffer_copy(
            data
        )

        source_blob = DATA_BLOB(
            len(
                data
            ),
            ctypes.cast(
                source_buffer,
                ctypes.POINTER(
                    ctypes.c_ubyte
                )
            )
        )

        output_blob = DATA_BLOB()

        success = (
            ctypes.windll
            .crypt32
            .CryptProtectData(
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
        )

        if not success:
            raise RuntimeError(
                "CryptProtectData failed"
            )

        try:
            return ctypes.string_at(
                output_blob.pbData,
                output_blob.cbData
            )

        finally:
            (
                ctypes.windll
                .kernel32
                .LocalFree(
                    output_blob.pbData
                )
            )

    def dpapi_unprotect(
        data
    ):
        source_buffer = (
            ctypes.c_ubyte *
            len(
                data
            )
        ).from_buffer_copy(
            data
        )

        source_blob = DATA_BLOB(
            len(
                data
            ),
            ctypes.cast(
                source_buffer,
                ctypes.POINTER(
                    ctypes.c_ubyte
                )
            )
        )

        output_blob = DATA_BLOB()

        success = (
            ctypes.windll
            .crypt32
            .CryptUnprotectData(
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
        )

        if not success:
            raise RuntimeError(
                "CryptUnprotectData failed"
            )

        try:
            return ctypes.string_at(
                output_blob.pbData,
                output_blob.cbData
            )

        finally:
            (
                ctypes.windll
                .kernel32
                .LocalFree(
                    output_blob.pbData
                )
            )

else:
    def dpapi_protect(
        data
    ):
        return data

    def dpapi_unprotect(
        data
    ):
        return data


def save_secret(
    path,
    raw
):
    secure_write_file(
        path,
        dpapi_protect(
            raw
        )
    )


def load_secret(
    path
):
    if not safe_regular_file(
        path
    ):
        return None

    return dpapi_unprotect(
        Path(
            path
        ).read_bytes()
    )


def safe_filename(
    name
):
    raw = os.path.basename(
        str(
            name
        ).replace(
            "\\",
            "/"
        )
    )

    raw = re.sub(
        r"[^a-zA-Z0-9А-Яа-я_\-. ()]",
        "_",
        raw
    )

    return (
        raw[:180]
        or
        "file.bin"
    )


def unique_download_path(
    name
):
    name = safe_filename(
        name
    )

    path = (
        DOWNLOADS /
        name
    )

    if not path.exists():
        return path

    stem = path.stem
    suffix = path.suffix

    for index in range(
        1,
        10000
    ):
        candidate = (
            DOWNLOADS /
            f"{stem}_{index}{suffix}"
        )

        if not candidate.exists():
            return candidate

    return (
        DOWNLOADS /
        (
            f"{stem}_"
            f"{uuid.uuid4().hex[:8]}"
            f"{suffix}"
        )
    )


def sas_word_list(
    key
):
    raw = hkdf(
        None,
        key,
        b"Nios-Stable-SAS-Words-v3",
        8
    )

    return [
        WORDLIST[
            value & 63
        ]
        for value in raw
    ]


def sas_words(
    key
):
    return " | ".join(
        sas_word_list(
            key
        )
    )


def format_fingerprint(
    pub
):
    value = (
        hashlib.sha256(
            pub
        )
        .hexdigest()
        .upper()
    )

    return " ".join(
        value[
            index:index + 4
        ]
        for index in range(
            0,
            len(
                value
            ),
            4
        )
    )


def sign_obj(
    private_key,
    obj
):
    return b64e(
        private_key.sign(
            canonical(
                obj
            )
        )
    )


def verify_obj(
    public_bytes,
    obj,
    signature_b64
):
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


def now_ok(
    timestamp,
    ttl=HANDSHAKE_TTL
):
    try:
        return (
            abs(
                time.time() -
                float(
                    timestamp
                )
            )
            <= ttl
        )

    except Exception:
        return False


class ReplayCache:
    def __init__(
        self
    ):
        self.items = OrderedDict()

    def add(
        self,
        key,
        ttl=HANDSHAKE_TTL
    ):
        now = time.time()

        old = self.items.get(
            key
        )

        if (
            old is not None and
            now - old < ttl
        ):
            self.items.move_to_end(
                key
            )

            return False

        self.items[
            key
        ] = now

        self.items.move_to_end(
            key
        )

        cutoff = (
            now -
            max(
                ttl * 2,
                600
            )
        )

        while self.items:
            first_key = next(
                iter(
                    self.items
                )
            )

            first_time = self.items[
                first_key
            ]

            if first_time >= cutoff:
                break

            self.items.popitem(
                last=False
            )

        while (
            len(
                self.items
            ) >
            MAX_REPLAY_ITEMS
        ):
            self.items.popitem(
                last=False
            )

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

    def allow(
        self,
        size
    ):
        now = time.monotonic()

        while (
            self.events and
            now -
            self.events[
                0
            ][
                0
            ] >
            self.window
        ):
            _, old_size = (
                self.events.popleft()
            )

            self.total_bytes -= (
                old_size
            )

        if (
            len(
                self.events
            ) >=
            self.max_messages or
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

        self.total_bytes += (
            size
        )

        return True


async def read_exact(
    reader,
    size
):
    return await reader.readexactly(
        size
    )


async def write_frame(
    writer,
    obj,
    max_size=MAX_FRAME
):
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


async def read_frame(
    reader,
    max_size=MAX_FRAME
):
    raw_length = (
        await read_exact(
            reader,
            4
        )
    )

    size = int.from_bytes(
        raw_length,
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

    obj = json.loads(
        raw.decode()
    )

    if not isinstance(
        obj,
        dict
    ):
        raise ValueError(
            "frame must contain object"
        )

    return obj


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
        return (
            await asyncio.open_connection(
                host,
                int(
                    port
                )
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

    username = (
        proxy.get(
            "username"
        )
        or
        ""
    )

    password = (
        proxy.get(
            "password"
        )
        or
        ""
    )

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
        username_bytes = (
            username.encode()
        )

        password_bytes = (
            password.encode()
        )

        if (
            len(
                username_bytes
            ) > 255 or
            len(
                password_bytes
            ) > 255
        ):
            raise ValueError(
                "SOCKS5 credentials too long"
            )

        writer.write(
            bytes([
                1,
                len(
                    username_bytes
                )
            ]) +
            username_bytes +
            bytes([
                len(
                    password_bytes
                )
            ]) +
            password_bytes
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
            address_type = 1
            address = ip.packed

        else:
            address_type = 4
            address = ip.packed

    except ValueError:
        host_bytes = host.encode(
            "idna"
        )

        if len(
            host_bytes
        ) > 255:
            raise ValueError(
                "hostname too long"
            )

        address_type = 3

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
            address_type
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
        length = (
            await read_exact(
                reader,
                1
            )
        )[0]

        await read_exact(
            reader,
            length
        )

    elif head[3] == 4:
        await read_exact(
            reader,
            16
        )

    else:
        raise ConnectionError(
            "invalid SOCKS5 address"
        )

    await read_exact(
        reader,
        2
    )

    return (
        reader,
        writer
    )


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
        self.closed = False

    def make_aad(
        self,
        label,
        sequence
    ):
        return (
            b"Nios-Node-Transport-v3|" +
            label +
            b"|" +
            int(
                sequence
            ).to_bytes(
                8,
                "big"
            )
        )

    async def send(
        self,
        obj
    ):
        if self.closed:
            raise ConnectionError(
                "transport closed"
            )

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
            if self.closed:
                raise ConnectionError(
                    "transport closed"
                )

            sequence = (
                self.send_sequence
            )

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

            self.send_sequence += 1

            try:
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

            except BaseException:
                self.closed = True
                self.writer.close()
                raise

    async def recv(
        self
    ):
        if self.closed:
            raise ConnectionError(
                "transport closed"
            )

        raw_length = (
            await read_exact(
                self.reader,
                4
            )
        )

        size = int.from_bytes(
            raw_length,
            "big"
        )

        if (
            size < 24 or
            size >
            MAX_FRAME + 64
        ):
            self.closed = True

            raise ValueError(
                "invalid secure frame"
            )

        frame = await read_exact(
            self.reader,
            size
        )

        self.last_rx_size = (
            size
        )

        sequence = int.from_bytes(
            frame[:8],
            "big"
        )

        if (
            sequence !=
            self.recv_sequence
        ):
            self.closed = True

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

        try:
            raw = AESGCM(
                self.recv_key
            ).decrypt(
                nonce,
                frame[8:],
                aad
            )

        except BaseException:
            self.closed = True
            raise

        self.recv_sequence += 1

        if len(
            raw
        ) > MAX_FRAME:
            self.closed = True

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
                "secure frame must be object"
            )

        return obj

    async def close(
        self
    ):
        self.closed = True

        self.writer.close()

        try:
            await self.writer.wait_closed()
        except Exception:
            pass


async def node_client_handshake(
    reader,
    writer,
    node_public
):
    private_key = (
        x25519
        .X25519PrivateKey
        .generate()
    )

    client_public = (
        private_key
        .public_key()
        .public_bytes(
            Encoding.Raw,
            PublicFormat.Raw
        )
    )

    writer.write(
        client_public
    )

    await writer.drain()

    response = await read_exact(
        reader,
        60
    )

    static_node_key = (
        x25519
        .X25519PublicKey
        .from_public_bytes(
            node_public
        )
    )

    shared_static = (
        private_key.exchange(
            static_node_key
        )
    )

    handshake_key = hkdf(
        None,
        shared_static,
        b"Nios-Node-Handshake-v3"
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
            "invalid node ephemeral key"
        )

    ephemeral_node_key = (
        x25519
        .X25519PublicKey
        .from_public_bytes(
            ephemeral_public
        )
    )

    shared_ephemeral = (
        private_key.exchange(
            ephemeral_node_key
        )
    )

    material = hkdf(
        None,
        shared_static +
        shared_ephemeral,
        b"Nios-Node-Directional-v3",
        64
    )

    binding = hashlib.sha256(
        client_public +
        node_public +
        ephemeral_public
    ).hexdigest()

    return (
        SecureStream(
            reader,
            writer,
            material[:32],
            material[32:],
            b"C2S",
            b"S2C"
        ),
        binding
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

    node_public = (
        static_private
        .public_key()
        .public_bytes(
            Encoding.Raw,
            PublicFormat.Raw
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
        b"Nios-Node-Handshake-v3"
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
        b"Nios-Node-Directional-v3",
        64
    )

    binding = hashlib.sha256(
        client_public +
        node_public +
        ephemeral_public
    ).hexdigest()

    return (
        SecureStream(
            reader,
            writer,
            material[32:],
            material[:32],
            b"S2C",
            b"C2S"
        ),
        binding
    )


def version_tuple(
    value
):
    try:
        return tuple(
            int(
                part
            )
            for part in
            str(
                value
            ).strip().split(
                "."
            )
        )

    except Exception:
        return (
            0,
        )


def fetch_https(
    url,
    max_size,
    timeout=10
):
    parsed = urllib.parse.urlparse(
        url
    )

    if parsed.scheme != "https":
        raise ValueError(
            "update URL must use HTTPS"
        )

    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": (
                f"Nios/{APP_VERSION}"
            )
        }
    )

    with urllib.request.urlopen(
        request,
        timeout=timeout
    ) as response:
        content_length = (
            response.headers.get(
                "Content-Length"
            )
        )

        if (
            content_length and
            int(
                content_length
            ) >
            max_size
        ):
            raise ValueError(
                "download too large"
            )

        data = response.read(
            max_size + 1
        )

    if len(
        data
    ) > max_size:
        raise ValueError(
            "download too large"
        )

    return data


def verify_update_manifest(
    manifest,
    public_key_b64
):
    if not isinstance(
        manifest,
        dict
    ):
        raise ValueError(
            "manifest must be object"
        )

    signed = {
        "product": manifest.get(
            "product"
        ),
        "manifest": manifest.get(
            "manifest"
        ),
        "version": manifest.get(
            "version"
        ),
        "url": manifest.get(
            "url"
        ),
        "sha256": str(
            manifest.get(
                "sha256",
                ""
            )
        ).lower()
    }

    if (
        signed[
            "product"
        ] != "nios-node" or
        signed[
            "manifest"
        ] != 1
    ):
        raise ValueError(
            "invalid update manifest"
        )

    if not isinstance(
        signed[
            "version"
        ],
        str
    ):
        raise ValueError(
            "invalid version"
        )

    if not isinstance(
        signed[
            "url"
        ],
        str
    ):
        raise ValueError(
            "invalid update URL"
        )

    if not re.fullmatch(
        r"[0-9a-f]{64}",
        signed[
            "sha256"
        ]
    ):
        raise ValueError(
            "invalid update hash"
        )

    signature = b64d(
        manifest.get(
            "signature",
            ""
        )
    )

    public_raw = b64d(
        public_key_b64
    )

    if len(
        public_raw
    ) != 32:
        raise ValueError(
            "invalid update public key"
        )

    (
        ed25519
        .Ed25519PublicKey
        .from_public_bytes(
            public_raw
        )
        .verify(
            signature,
            canonical(
                signed
            )
        )
    )

    return signed


def perform_self_update(
    manifest_url,
    public_key_b64
):
    if getattr(
        sys,
        "frozen",
        False
    ):
        raise RuntimeError(
            "self-update unavailable in frozen build"
        )

    script_path = Path(
        __file__
    ).resolve()

    manifest_raw = fetch_https(
        manifest_url,
        UPDATE_MANIFEST_MAX_SIZE
    )

    manifest = json.loads(
        manifest_raw.decode()
    )

    signed = verify_update_manifest(
        manifest,
        public_key_b64
    )

    if (
        version_tuple(
            signed[
                "version"
            ]
        ) <=
        version_tuple(
            APP_VERSION
        )
    ):
        return False

    code = fetch_https(
        signed[
            "url"
        ],
        UPDATE_MAX_SIZE
    )

    actual_hash = hashlib.sha256(
        code
    ).hexdigest()

    if not hmac.compare_digest(
        actual_hash,
        signed[
            "sha256"
        ]
    ):
        raise RuntimeError(
            "update hash mismatch"
        )

    compile(
        code,
        str(
            script_path
        ),
        "exec"
    )

    staged = (
        script_path.parent /
        (
            script_path.name +
            "." +
            secrets.token_hex(
                8
            ) +
            ".update"
        )
    )

    secure_write_file(
        staged,
        code
    )

    backup = (
        script_path.with_suffix(
            script_path.suffix +
            ".old"
        )
    )

    if backup.exists():
        backup.unlink()

    os.replace(
        script_path,
        backup
    )

    try:
        os.replace(
            staged,
            script_path
        )

    except BaseException:
        os.replace(
            backup,
            script_path
        )

        raise

    return True


class NodeServer:
    def __init__(
        self,
        key_path=NODE_KEY_PATH,
        update_manifest_url="",
        update_public_key_b64="",
        restart_on_update=False
    ):
        self.key_path = Path(
            key_path
        )

        self.static_private = (
            self.load_key()
        )

        self.clients = {}
        self.server = None
        self.port = 7234

        self.handshake_sem = asyncio.Semaphore(
            NODE_MAX_HANDSHAKES
        )

        self.accepted_connections = 0

        self.ip_connections = {}

        self.route_grants = {}

        self.update_manifest_url = (
            update_manifest_url
            or
            DEFAULT_UPDATE_MANIFEST_URL
        )

        self.update_public_key_b64 = (
            update_public_key_b64
            or
            DEFAULT_UPDATE_PUBLIC_KEY_B64
        )

        self.restart_on_update = (
            restart_on_update
        )

        self.update_task = None

    def load_key(
        self
    ):
        raw = load_secret(
            self.key_path
        )

        if raw:
            if len(
                raw
            ) != 32:
                raise RuntimeError(
                    "invalid node key"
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

    def public_key_b64(
        self
    ):
        return b64e(
            self.static_private
            .public_key()
            .public_bytes(
                Encoding.Raw,
                PublicFormat.Raw
            )
        )

    def cleanup_grants(
        self
    ):
        now = time.time()

        for key, grant in list(
            self.route_grants.items()
        ):
            if grant[
                "expires"
            ] < now:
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

        self.port = int(
            port
        )

        self.server = (
            await asyncio.start_server(
                self.handle_client,
                host,
                self.port
            )
        )

        if (
            self.update_manifest_url and
            self.update_public_key_b64
        ):
            self.update_task = (
                asyncio.create_task(
                    self.update_loop()
                )
            )

        return self.server

    async def stop(
        self
    ):
        current = (
            asyncio.current_task()
        )

        if (
            self.update_task and
            self.update_task is not current
        ):
            self.update_task.cancel()

            try:
                await self.update_task
            except BaseException:
                pass

            self.update_task = None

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

    async def update_loop(
        self
    ):
        try:
            await asyncio.sleep(
                5
            )

            while True:
                try:
                    updated = await asyncio.to_thread(
                        perform_self_update,
                        self.update_manifest_url,
                        self.update_public_key_b64
                    )

                    if updated:
                        print(
                            "[+] Nios node update installed.",
                            flush=True
                        )

                        if self.restart_on_update:
                            manifest_b64 = b64e(
                                self.update_manifest_url.encode()
                            )

                            key_b64 = b64e(
                                self.update_public_key_b64.encode()
                            )

                            os.execv(
                                sys.executable,
                                [
                                    sys.executable,
                                    str(
                                        Path(
                                            __file__
                                        ).resolve()
                                    ),
                                    "--node",
                                    str(
                                        self.port
                                    ),
                                    "--update-manifest-b64",
                                    manifest_b64,
                                    "--update-key-b64",
                                    key_b64
                                ]
                            )

                        else:
                            print(
                                "[+] Restart application to use update.",
                                flush=True
                            )

                except Exception as exc:
                    print(
                        f"[!] Update check failed: {exc}",
                        flush=True
                    )

                await asyncio.sleep(
                    UPDATE_CHECK_INTERVAL
                )

        except asyncio.CancelledError:
            return

    async def handle_client(
        self,
        reader,
        writer
    ):
        if (
            self.accepted_connections >=
            NODE_MAX_ACCEPTED_CONNECTIONS
        ):
            writer.close()
            return

        self.accepted_connections += 1

        remote = (
            writer.get_extra_info(
                "peername"
            )
            or
            (
                "",
                0
            )
        )

        remote_ip = str(
            remote[
                0
            ]
        )

        peer_id = None
        stream = None
        ip_counted = False

        try:
            current_ip = (
                self.ip_connections.get(
                    remote_ip,
                    0
                )
            )

            if (
                current_ip >=
                NODE_MAX_CONNECTIONS_PER_IP
            ):
                raise ConnectionError(
                    "per-IP connection limit"
                )

            self.ip_connections[
                remote_ip
            ] = (
                current_ip + 1
            )

            ip_counted = True

            async with self.handshake_sem:
                stream, binding = (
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

                if (
                    init.get(
                        "action"
                    ) != "auth_init" or
                    init.get(
                        "v"
                    ) != PROTOCOL_VERSION
                ):
                    raise ConnectionError(
                        "invalid auth_init"
                    )

                public_b64 = str(
                    init.get(
                        "pub",
                        ""
                    )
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

                node_b64 = (
                    self.public_key_b64()
                )

                if not hmac.compare_digest(
                    str(
                        init.get(
                            "node",
                            ""
                        )
                    ),
                    node_b64
                ):
                    raise ConnectionError(
                        "node binding mismatch"
                    )

                if not hmac.compare_digest(
                    str(
                        init.get(
                            "transport",
                            ""
                        )
                    ),
                    binding
                ):
                    raise ConnectionError(
                        "transport binding mismatch"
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

                if (
                    response.get(
                        "action"
                    ) != "auth_resp"
                ):
                    raise ConnectionError(
                        "invalid auth_resp"
                    )

                signed = {
                    "type": "node_auth",
                    "v": PROTOCOL_VERSION,
                    "peer_id": peer_id,
                    "challenge": challenge,
                    "p2p_port": p2p_port,
                    "node": node_b64,
                    "transport": binding
                }

                verify_obj(
                    public,
                    signed,
                    response.get(
                        "sig",
                        ""
                    )
                )

            if (
                peer_id not in self.clients and
                len(
                    self.clients
                ) >= NODE_MAX_CLIENTS
            ):
                raise ConnectionError(
                    "node client limit reached"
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
                f"[+] {peer_id} connected from {remote_ip}",
                flush=True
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
                        "rate limit"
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

                    if not (
                        32 <=
                        len(
                            token
                        ) <=
                        128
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

                    grant = (
                        self.route_grants.get(
                            (
                                target,
                                peer_id
                            )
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
                        grant[
                            "expires"
                        ] >= time.time() and
                        hmac.compare_digest(
                            grant[
                                "token"
                            ],
                            token
                        )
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

        except (
            asyncio.TimeoutError,
            asyncio.IncompleteReadError
        ):
            pass

        except Exception as exc:
            print(
                f"[!] Node client {peer_id or '?'}: {exc}",
                flush=True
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
                        key[
                            0
                        ] == peer_id or
                        key[
                            1
                        ] == peer_id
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

            if ip_counted:
                count = (
                    self.ip_connections.get(
                        remote_ip,
                        0
                    )
                )

                if count <= 1:
                    self.ip_connections.pop(
                        remote_ip,
                        None
                    )
                else:
                    self.ip_connections[
                        remote_ip
                    ] = count - 1

            self.accepted_connections = max(
                0,
                self.accepted_connections - 1
            )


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
        self.skipped = (
            skipped
            or
            {}
        )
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
        private_key = (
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
                private_key.exchange(
                    peer_key
                )
            )
        )

        return cls(
            root_key,
            private_key,
            peer_ratchet_public,
            sending_chain,
            None,
            0,
            0,
            0,
            {},
            sid
        )

    def copy(
        self
    ):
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

    def public_key(
        self
    ):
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
                "invalid ratchet packet"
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

        if (
            header.get(
                "v"
            ) != PROTOCOL_VERSION
        ):
            raise OldSession()

        if (
            header.get(
                "sid"
            ) != self.sid
        ):
            raise OldSession()

        try:
            peer_dh = b64d(
                header.get(
                    "dh",
                    ""
                )
            )

        except Exception as exc:
            raise ValueError(
                "bad ratchet key"
            ) from exc

        if len(
            peer_dh
        ) != 32:
            raise ValueError(
                "invalid ratchet key"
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
                "invalid counters"
            )

        cipher_value = packet.get(
            "cipher"
        )

        if not isinstance(
            cipher_value,
            str
        ):
            raise ValueError(
                "missing ciphertext"
            )

        try:
            ciphertext = b64d(
                cipher_value
            )

        except Exception as exc:
            raise ValueError(
                "invalid ciphertext"
            ) from exc

        skipped_id = (
            f"{header['dh']}:{n}"
        )

        if (
            skipped_id
            in self.skipped
        ):
            message_key = (
                self.skipped[
                    skipped_id
                ]
            )

            try:
                raw = random_aead_decrypt(
                    message_key,
                    ciphertext,
                    canonical(
                        header
                    )
                )

            except InvalidTag as exc:
                raise InvalidCiphertext() from exc

            self.skipped.pop(
                skipped_id,
                None
            )

            body = json.loads(
                raw.decode()
            )

            if not isinstance(
                body,
                dict
            ):
                raise ValueError(
                    "invalid plaintext"
                )

            return body

        temporary = self.copy()

        if (
            temporary.dhr_public ==
            peer_dh
        ):
            if (
                n <
                temporary.nr
            ):
                raise DuplicateMessage()

        else:
            temporary.skip_message_keys(
                pn
            )

            temporary.dh_ratchet(
                peer_dh
            )

        if (
            n <
            temporary.nr
        ):
            raise DuplicateMessage()

        temporary.skip_message_keys(
            n
        )

        if temporary.ckr is None:
            raise RatchetStateError(
                "receiving chain unavailable"
            )

        temporary.ckr, message_key = (
            kdf_ck(
                temporary.ckr
            )
        )

        temporary.nr += 1

        try:
            raw = random_aead_decrypt(
                message_key,
                ciphertext,
                canonical(
                    header
                )
            )

        except InvalidTag as exc:
            raise InvalidCiphertext() from exc

        body = json.loads(
            raw.decode()
        )

        if not isinstance(
            body,
            dict
        ):
            raise ValueError(
                "invalid plaintext"
            )

        self.root_key = (
            temporary.root_key
        )

        self.dhs_private = (
            temporary.dhs_private
        )

        self.dhr_public = (
            temporary.dhr_public
        )

        self.cks = (
            temporary.cks
        )

        self.ckr = (
            temporary.ckr
        )

        self.ns = (
            temporary.ns
        )

        self.nr = (
            temporary.nr
        )

        self.pn = (
            temporary.pn
        )

        self.skipped = (
            temporary.skipped
        )

        return body


class Identity:
    def __init__(
        self,
        ephemeral=False
    ):
        self.ephemeral = (
            ephemeral
        )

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

        self.peer_id = (
            peer_id_from_pub(
                self.public
            )
        )

    def load_or_create(
        self
    ):
        raw = load_secret(
            IDENTITY_PATH
        )

        if raw:
            if len(
                raw
            ) != 32:
                raise RuntimeError(
                    "invalid identity key"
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
        peer
    ):
        self.reader = reader
        self.writer = writer
        self.peer = peer
        self.send_lock = asyncio.Lock()

    async def send(
        self,
        body
    ):
        async with self.send_lock:
            await write_frame(
                self.writer,
                {
                    "type": "env",
                    "body": body
                },
                MAX_RELAY_BODY
            )

    async def close(
        self
    ):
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

        self.p2p_accepted_connections = 0
        self.p2p_ip_attempts = {}

        self.direct = {}

        self.pending_routes = {}
        self.pending_p2p_requests = {}
        self.issued_p2p_tokens = {}

        self.chats = {}
        self.history = {}
        self.history_bytes = {}
        self.history_bytes_total = 0

        self.verified = (
            self.cfg.get(
                "verified",
                {}
            )
        )

        self.pending_file_offers = {}
        self.incoming_files = {}
        self.outgoing_files = {}
        self.incoming_reserved = 0

        self.replay = ReplayCache()

        self.active_peer = None

        self.embedded_node = None

        self.proxy_runtime_password = ""

        self.prompt_session = (
            PromptSession()
            if PromptSession
            else None
        )

    def prompt(
        self,
        text="> "
    ):
        if not self.prompt_session:
            return input(
                text
            ).strip()

        with patch_stdout():
            return (
                self.prompt_session
                .prompt(
                    text
                )
                .strip()
            )

    def notify(
        self,
        text,
        color=C_YELLOW
    ):
        print(
            f"{color}"
            f"{terminal_safe(text)}"
            f"{C_RESET}",
            flush=True
        )

    def notify_message(
        self,
        peer,
        text
    ):
        shown = terminal_safe(
            text
        )

        if (
            self.active_peer ==
            peer
        ):
            self.notify(
                f"[Peer]: {shown}",
                C_CYAN
            )

        else:
            self.notify(
                f"[!] New message from "
                f"{peer}: {shown}",
                C_YELLOW
            )

    def save_cfg(
        self
    ):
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

    def proxy_config(
        self
    ):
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
        ] = (
            self.proxy_runtime_password
        )

        return proxy

    def verified_key_ok(
        self,
        peer,
        public_b64
    ):
        expected = (
            self.verified.get(
                peer
            )
        )

        return (
            expected is None or
            expected ==
            public_b64
        )

    def chat_capacity_ok(
        self,
        peer
    ):
        with state_lock:
            if peer in self.chats:
                return True

            if (
                len(
                    self.chats
                ) >= MAX_CHATS
            ):
                return False

            if peer in self.verified:
                return True

            unverified = sum(
                1
                for chat_peer in
                self.chats
                if chat_peer
                not in self.verified
            )

            return (
                unverified <
                MAX_UNVERIFIED_CHATS
            )

    def evict_oldest_global_history(
        self
    ):
        oldest_peer = None
        oldest_time = None

        for peer, messages in (
            self.history.items()
        ):
            if not messages:
                continue

            message_time = messages[
                0
            ].get(
                "time",
                0
            )

            if (
                oldest_time is None or
                message_time <
                oldest_time
            ):
                oldest_time = (
                    message_time
                )

                oldest_peer = (
                    peer
                )

        if oldest_peer is None:
            return False

        messages = self.history[
            oldest_peer
        ]

        old = messages.pop(
            0
        )

        size = int(
            old.get(
                "_size",
                0
            )
        )

        self.history_bytes[
            oldest_peer
        ] = max(
            0,
            self.history_bytes.get(
                oldest_peer,
                0
            ) -
            size
        )

        self.history_bytes_total = max(
            0,
            self.history_bytes_total -
            size
        )

        return True

    def add_history(
        self,
        peer,
        sender,
        content,
        is_file=False
    ):
        text = str(
            content
        )

        raw = text.encode(
            "utf-8",
            "replace"
        )

        if len(
            raw
        ) > MAX_TEXT:
            raw = raw[
                :MAX_TEXT
            ]

            text = raw.decode(
                "utf-8",
                "ignore"
            )

        size = len(
            text.encode(
                "utf-8",
                "replace"
            )
        )

        if (
            size >
            MAX_HISTORY_BYTES_PER_PEER or
            size >
            MAX_HISTORY_BYTES_TOTAL
        ):
            return

        with state_lock:
            messages = (
                self.history.setdefault(
                    peer,
                    []
                )
            )

            peer_bytes = (
                self.history_bytes.get(
                    peer,
                    0
                )
            )

            while (
                messages and
                (
                    len(
                        messages
                    ) >=
                    MAX_HISTORY_MESSAGES_PER_PEER or
                    peer_bytes +
                    size >
                    MAX_HISTORY_BYTES_PER_PEER
                )
            ):
                old = messages.pop(
                    0
                )

                old_size = int(
                    old.get(
                        "_size",
                        0
                    )
                )

                peer_bytes = max(
                    0,
                    peer_bytes -
                    old_size
                )

                self.history_bytes_total = max(
                    0,
                    self.history_bytes_total -
                    old_size
                )

            while (
                self.history_bytes_total +
                size >
                MAX_HISTORY_BYTES_TOTAL
            ):
                if not self.evict_oldest_global_history():
                    return

            messages.append({
                "from": sender,
                "content": text,
                "is_file": is_file,
                "time": int(
                    time.time()
                ),
                "_size": size
            })

            self.history_bytes[
                peer
            ] = (
                peer_bytes +
                size
            )

            self.history_bytes_total += (
                size
            )

    def p2p_ip_allowed(
        self,
        ip
    ):
        now = time.monotonic()

        bucket = (
            self.p2p_ip_attempts
            .setdefault(
                ip,
                deque()
            )
        )

        while (
            bucket and
            now -
            bucket[
                0
            ] >
            P2P_IP_WINDOW
        ):
            bucket.popleft()

        if (
            len(
                bucket
            ) >= P2P_IP_LIMIT
        ):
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
            sock.getsockname()[
                1
            ]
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
            self.verified = (
                self.cfg.get(
                    "verified",
                    {}
                )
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
                "invalid node key"
            )

        stream, binding = (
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
            "v": PROTOCOL_VERSION,
            "peer_id": self.identity.peer_id,
            "pub": b64e(
                self.identity.public
            ),
            "p2p_port": self.p2p_port,
            "node": node_key_b64,
            "transport": binding
        })

        challenge = (
            await asyncio.wait_for(
                stream.recv(),
                timeout=8
            )
        )

        if (
            challenge.get(
                "type"
            ) != "challenge"
        ):
            raise ConnectionError(
                "node challenge missing"
            )

        signed = {
            "type": "node_auth",
            "v": PROTOCOL_VERSION,
            "peer_id": self.identity.peer_id,
            "challenge": challenge[
                "challenge"
            ],
            "p2p_port": self.p2p_port,
            "node": node_key_b64,
            "transport": binding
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

        if (
            system.get(
                "type"
            ) != "system"
        ):
            raise ConnectionError(
                "node auth failed"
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

                await self.node_stream.send({
                    "action": "ping",
                    "t": time.time()
                })

        except asyncio.CancelledError:
            return

        except Exception:
            return

    async def disconnect(
        self
    ):
        current = (
            asyncio.current_task()
        )

        for name in (
            "node_reader_task",
            "node_heartbeat_task",
            "file_cleanup_task"
        ):
            task = getattr(
                self,
                name
            )

            if task:
                task.cancel()

                if task is not current:
                    try:
                        await task
                    except BaseException:
                        pass

                setattr(
                    self,
                    name,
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
            self.history_bytes.clear()
            self.history_bytes_total = 0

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
                        f"Node connection lost: {exc}",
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
                            f"Dropped invalid packet from "
                            f"{peer}: {exc}",
                            C_RED
                        )

                elif typ == "route_info":
                    request_id = str(
                        message.get(
                            "req_id",
                            ""
                        )
                    )

                    future = (
                        self.pending_routes.pop(
                            request_id,
                            None
                        )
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
                        f"Peer {message.get('to')} is offline.",
                        C_YELLOW
                    )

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

            except BaseException:
                self.direct.pop(
                    peer,
                    None
                )

                try:
                    await direct.close()
                except Exception:
                    pass

                raise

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

        if not self.chat_capacity_ok(
            peer
        ):
            raise RuntimeError(
                "chat limit reached"
            )

        with state_lock:
            current = self.chats.get(
                peer
            )

            if (
                current and
                current.get(
                    "status"
                ) in (
                    "secured",
                    "connecting"
                )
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

        outbound = dict(
            hello
        )

        outbound[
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
            outbound,
            allow_direct=False
        )

    async def handle_hello(
        self,
        peer,
        envelope
    ):
        if not self.identity:
            return

        if not self.chat_capacity_ok(
            peer
        ):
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
                    "peer_identity": public_b64,
                    "reason": "verified identity changed"
                }

            self.notify(
                f"Verified identity changed for {peer}.",
                C_RED
            )

            return

        with state_lock:
            existing = (
                self.chats.get(
                    peer
                )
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
                if (
                    self.identity.peer_id <
                    peer
                ):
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

        transcript = hashlib.sha256(
            canonical(
                base
            ) +
            canonical(
                welcome
            ) +
            public +
            self.identity.public
        ).digest()

        shared_secret = hkdf(
            None,
            shared,
            b"Nios-E2E-Init-v3" +
            transcript
        )

        sid = hashlib.sha256(
            b"Nios-SID-v3" +
            transcript
        ).hexdigest()[:24]

        sas_key = hkdf(
            None,
            shared_secret,
            b"Nios-SAS-v3" +
            transcript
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
            f"Secure session created with {peer}.",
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
            ) !=
            state[
                "hello"
            ][
                "nonce"
            ] or
            envelope.get(
                "init_eph"
            ) !=
            state[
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
                f"Verified identity changed for {peer}.",
                C_RED
            )

            return

        shared = (
            state[
                "init_eph"
            ].exchange(
                x25519
                .X25519PublicKey
                .from_public_bytes(
                    response_ephemeral
                )
            )
        )

        transcript = hashlib.sha256(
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
            b"Nios-E2E-Init-v3" +
            transcript
        )

        sid = hashlib.sha256(
            b"Nios-SID-v3" +
            transcript
        ).hexdigest()[:24]

        sas_key = hkdf(
            None,
            shared_secret,
            b"Nios-SAS-v3" +
            transcript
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
            f"Double Ratchet established with {peer}.",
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
                    "chat not secured"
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
            allow_direct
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

        except (
            DuplicateMessage,
            OldSession
        ):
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

                count = state[
                    "bad_packets"
                ]

            if count in (
                3,
                10,
                25
            ):
                self.notify(
                    f"Invalid encrypted packets "
                    f"from {peer}: {count}",
                    C_YELLOW
                )

            return

        except RatchetStateError as exc:
            self.notify(
                f"Ratchet state error from "
                f"{peer}: {exc}",
                C_YELLOW
            )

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
                f"Ratchet synchronized with {peer}.",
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
                    "In-band key check matched. Manual SAS is still authoritative."
                )

                self.notify(
                    f"Encryption check matched with {peer}.",
                    C_GREEN
                )
            else:
                self.notify(
                    f"Encryption check mismatch with {peer}.",
                    C_RED
                )

        elif op == "p2p_request":
            self.pending_p2p_requests[
                peer
            ] = time.time()

            self.notify(
                f"{peer} requests P2P. "
                f"Use /p2p accept or /p2p deny.",
                C_MAGENTA
            )

        elif op == "p2p_deny":
            self.notify(
                f"{peer} denied P2P.",
                C_YELLOW
            )

        elif op == "p2p_grant":
            token = str(
                payload.get(
                    "token",
                    ""
                )
            )

            if not (
                32 <=
                len(
                    token
                ) <=
                128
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

            state = (
                self.outgoing_files.get(
                    (
                        peer,
                        file_id
                    )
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
                f"{peer} rejected file {file_id}.",
                C_YELLOW
            )

    async def request_p2p(
        self,
        peer
    ):
        if peer in self.direct:
            self.notify(
                "P2P already active.",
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

        token = (
            secrets.token_urlsafe(
                32
            )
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

        future = (
            self.loop.create_future()
        )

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

            if host and port:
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
                "P2P route unavailable, using node.",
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
                f"P2P connected with {peer}.",
                C_GREEN
            )
        else:
            self.notify(
                "P2P failed, using node.",
                C_YELLOW
            )

    async def p2p_auth_outgoing(
        self,
        peer,
        reader,
        writer,
        token
    ):
        nonce1 = (
            secrets.token_hex(
                24
            )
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

        response2 = (
            await asyncio.wait_for(
                read_frame(
                    reader,
                    32 * 1024
                ),
                timeout=5
            )
        )

        if (
            response2.get(
                "type"
            ) != "p2p_auth2"
        ):
            raise ConnectionError(
                "invalid auth2"
            )

        peer_public = b64d(
            response2.get(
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
            response2.get(
                "from"
            ) != peer or
            response2.get(
                "to"
            ) != self.identity.peer_id or
            response2.get(
                "nonce1"
            ) != nonce1 or
            not now_ok(
                response2.get(
                    "ts"
                )
            )
        ):
            raise ConnectionError(
                "auth2 mismatch"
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
            response2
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
            response2.get(
                "nonce2",
                ""
            )
        )

        transcript = hashlib.sha256(
            canonical(
                auth1
            ) +
            canonical(
                auth2
            )
        ).hexdigest()

        auth3 = {
            "type": "p2p_auth3",
            "v": PROTOCOL_VERSION,
            "from": self.identity.peer_id,
            "to": peer,
            "nonce1": nonce1,
            "nonce2": nonce2,
            "transcript": transcript,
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

        response4 = (
            await asyncio.wait_for(
                read_frame(
                    reader,
                    32 * 1024
                ),
                timeout=5
            )
        )

        if (
            response4.get(
                "type"
            ) != "p2p_auth4" or
            response4.get(
                "from"
            ) != peer or
            response4.get(
                "to"
            ) != self.identity.peer_id or
            response4.get(
                "nonce1"
            ) != nonce1 or
            response4.get(
                "nonce2"
            ) != nonce2 or
            response4.get(
                "transcript"
            ) != transcript or
            not now_ok(
                response4.get(
                    "ts"
                )
            )
        ):
            raise ConnectionError(
                "auth4 mismatch"
            )

        auth4 = dict(
            response4
        )

        signature4 = auth4.pop(
            "sig",
            ""
        )

        verify_obj(
            peer_public,
            auth4,
            signature4
        )

    async def handle_p2p_incoming(
        self,
        reader,
        writer
    ):
        if (
            self.p2p_accepted_connections >=
            P2P_MAX_ACCEPTED_CONNECTIONS
        ):
            writer.close()
            return

        self.p2p_accepted_connections += 1

        remote = (
            writer.get_extra_info(
                "peername"
            )
            or
            (
                "",
                0
            )
        )

        remote_ip = str(
            remote[
                0
            ]
        )

        peer = None
        authenticated = False

        try:
            if not self.p2p_ip_allowed(
                remote_ip
            ):
                return

            async with self.p2p_sem:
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

                if (
                    message.get(
                        "type"
                    ) != "p2p_auth1"
                ):
                    raise ConnectionError(
                        "auth1 required"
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

                grant = (
                    self.issued_p2p_tokens.get(
                        peer
                    )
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
                        "invalid P2P identity"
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

                if not self.replay.add((
                    "p2p1",
                    peer,
                    auth1.get(
                        "nonce1"
                    )
                )):
                    raise ConnectionError(
                        "replayed auth1"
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

                transcript = hashlib.sha256(
                    canonical(
                        auth1
                    ) +
                    canonical(
                        auth2
                    )
                ).hexdigest()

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
                    response3.get(
                        "transcript"
                    ) != transcript or
                    not now_ok(
                        response3.get(
                            "ts"
                        )
                    )
                ):
                    raise ConnectionError(
                        "invalid auth3"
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

                if not self.replay.add((
                    "p2p3",
                    peer,
                    nonce2
                )):
                    raise ConnectionError(
                        "replayed auth3"
                    )

                auth4 = {
                    "type": "p2p_auth4",
                    "v": PROTOCOL_VERSION,
                    "from": self.identity.peer_id,
                    "to": peer,
                    "nonce1": auth1[
                        "nonce1"
                    ],
                    "nonce2": nonce2,
                    "transcript": transcript,
                    "ts": int(
                        time.time()
                    )
                }

                outbound4 = dict(
                    auth4
                )

                outbound4[
                    "sig"
                ] = sign_obj(
                    self.identity.private,
                    auth4
                )

                await write_frame(
                    writer,
                    outbound4,
                    32 * 1024
                )

                self.issued_p2p_tokens.pop(
                    peer,
                    None
                )

                authenticated = True

            if authenticated:
                await self.register_direct(
                    peer,
                    reader,
                    writer
                )

        except Exception:
            if not authenticated:
                writer.close()

                try:
                    await writer.wait_closed()
                except Exception:
                    pass

        finally:
            self.p2p_accepted_connections = max(
                0,
                self.p2p_accepted_connections - 1
            )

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
                timeout=12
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

            return (
                peer in self.direct
            )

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
            f"P2P connected: {peer}",
            C_GREEN
        )

        try:
            while True:
                frame = (
                    await read_frame(
                        reader,
                        MAX_RELAY_BODY
                    )
                )

                if (
                    frame.get(
                        "type"
                    ) != "env"
                ):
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
            if (
                self.direct.get(
                    peer
                ) is direct
            ):
                self.direct.pop(
                    peer,
                    None
                )

            await direct.close()

            if self.node_stream:
                self.notify(
                    f"P2P with {peer} closed. "
                    f"Using node again.",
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
                    "chat not secured"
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
                "verify peer first"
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

        size = (
            path.stat().st_size
        )

        if (
            size >
            MAX_FILE_SIZE
        ):
            raise ValueError(
                "file too large"
            )

        active_for_peer = sum(
            1
            for (
                chat_peer,
                _
            ) in self.outgoing_files
            if chat_peer == peer
        )

        if (
            active_for_peer >=
            MAX_ACTIVE_FILES_PER_PEER
        ):
            raise RuntimeError(
                "too many outgoing files"
            )

        hasher = (
            hashlib.sha256()
        )

        with open(
            path,
            "rb"
        ) as file_obj:
            while True:
                chunk = file_obj.read(
                    1024 * 1024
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
            f"File offer sent. ID: {file_id}",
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
                chat_peer,
                _
            ) in self.pending_file_offers
            if chat_peer == peer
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

        if not re.fullmatch(
            r"[0-9a-fA-F]{16}",
            file_id
        ):
            return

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
        ).lower()

        if not re.fullmatch(
            r"[0-9a-f]{64}",
            sha256_value
        ):
            return

        if (
            size < 0 or
            size >
            MAX_FILE_SIZE
        ):
            return

        expected_chunks = (
            size +
            FILE_CHUNK -
            1
        ) // FILE_CHUNK

        if (
            chunks !=
            expected_chunks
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
            f"{peer} offers {name} "
            f"({size} bytes), ID {file_id}. "
            f"Use /accept {file_id}.",
            C_MAGENTA
        )

    async def accept_file(
        self,
        peer,
        file_id
    ):
        if not re.fullmatch(
            r"[0-9a-fA-F]{16}",
            file_id
        ):
            raise ValueError(
                "invalid file ID"
            )

        offer = (
            self.pending_file_offers.get(
                (
                    peer,
                    file_id
                )
            )
        )

        if not offer:
            raise RuntimeError(
                "file offer not found"
            )

        active_total = (
            len(
                self.incoming_files
            )
        )

        active_peer = sum(
            1
            for (
                chat_peer,
                _
            ) in self.incoming_files
            if chat_peer == peer
        )

        if (
            active_total >=
            MAX_ACTIVE_FILES_TOTAL
        ):
            raise RuntimeError(
                "too many incoming files"
            )

        if (
            active_peer >=
            MAX_ACTIVE_FILES_PER_PEER
        ):
            raise RuntimeError(
                "too many files from peer"
            )

        if (
            self.incoming_reserved +
            offer[
                "size"
            ] >
            MAX_INCOMING_RESERVED
        ):
            raise RuntimeError(
                "incoming quota exceeded"
            )

        free_space = (
            shutil.disk_usage(
                DOWNLOADS
            ).free
        )

        if (
            free_space <
            offer[
                "size"
            ] +
            FILE_FREE_SPACE_MARGIN
        ):
            raise RuntimeError(
                "not enough disk space"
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

        flags = (
            os.O_WRONLY |
            os.O_CREAT |
            os.O_EXCL
        )

        fd = os.open(
            part_path,
            flags,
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

    async def reject_file(
        self,
        peer,
        file_id
    ):
        offer = (
            self.pending_file_offers.pop(
                (
                    peer,
                    file_id
                ),
                None
            )
        )

        if not offer:
            raise RuntimeError(
                "offer not found"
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
        state = (
            self.outgoing_files.get(
                (
                    peer,
                    file_id
                )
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

        try:
            path = state[
                "path"
            ]

            with open(
                path,
                "rb"
            ) as file_obj:
                index = 0

                while True:
                    chunk = file_obj.read(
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

                    percent = int(
                        index *
                        100 /
                        total
                    )

                    self.notify(
                        f"{state['name']}: "
                        f"{percent}%",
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

        if not re.fullmatch(
            r"[0-9a-fA-F]{16}",
            file_id
        ):
            return

        state = (
            self.incoming_files.get(
                (
                    peer,
                    file_id
                )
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

        if (
            index !=
            state[
                "index"
            ]
        ):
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

        if not data:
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
        ) as file_obj:
            file_obj.write(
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

        if not re.fullmatch(
            r"[0-9a-fA-F]{16}",
            file_id
        ):
            return

        state = (
            self.incoming_files.pop(
                (
                    peer,
                    file_id
                ),
                None
            )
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
                "File integrity check failed.",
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
            f"File saved: "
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
        state = (
            self.incoming_files.pop(
                (
                    peer,
                    file_id
                ),
                None
            )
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
                    if (
                        grant[
                            "expires"
                        ] < now
                    ):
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
        port=7234,
        update_manifest_url="",
        update_public_key_b64=""
    ):
        if self.embedded_node:
            return (
                self.embedded_node
                .public_key_b64()
            )

        node = NodeServer(
            update_manifest_url=update_manifest_url,
            update_public_key_b64=update_public_key_b64,
            restart_on_update=False
        )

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
        port=7234,
        update_manifest_url="",
        update_public_key_b64=""
    ):
        if getattr(
            sys,
            "frozen",
            False
        ):
            raise RuntimeError(
                "run source .py to export installers"
            )

        if bool(
            update_manifest_url
        ) != bool(
            update_public_key_b64
        ):
            raise ValueError(
                "manifest URL and update key must both be set"
            )

        if update_manifest_url:
            parsed = urllib.parse.urlparse(
                update_manifest_url
            )

            if (
                parsed.scheme !=
                "https"
            ):
                raise ValueError(
                    "update manifest must use HTTPS"
                )

            if len(
                b64d(
                    update_public_key_b64
                )
            ) != 32:
                raise ValueError(
                    "invalid update public key"
                )

        source = (
            Path(
                __file__
            )
            .resolve()
            .read_bytes()
        )

        encoded = b64e(
            source
        )

        manifest_arg = (
            b64e(
                update_manifest_url.encode()
            )
            if update_manifest_url
            else ""
        )

        key_arg = (
            b64e(
                update_public_key_b64.encode()
            )
            if update_public_key_b64
            else ""
        )

        bat_chunks = [
            encoded[
                index:index + 6800
            ]
            for index in range(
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
            "if exist \"%NIOS_ROOT%\\nios_node.b64\" del /f /q \"%NIOS_ROOT%\\nios_node.b64\""
        ]

        for chunk in bat_chunks:
            win_lines.append(
                f">>\"%NIOS_ROOT%\\nios_node.b64\" echo {chunk}"
            )

        win_lines += [
            "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"$b=[IO.File]::ReadAllText($env:LOCALAPPDATA+'\\NiosNode\\nios_node.b64').Replace([Environment]::NewLine,'');[IO.File]::WriteAllBytes($env:LOCALAPPDATA+'\\NiosNode\\nios_node.py',[Convert]::FromBase64String($b))\"",
            "if errorlevel 1 (",
            "  echo Failed to restore Nios source.",
            "  pause",
            "  exit /b 1",
            ")",
            "del /f /q \"%NIOS_ROOT%\\nios_node.b64\"",
            "where py.exe >nul 2>&1",
            "if errorlevel 1 (",
            "  echo Python Launcher was not found.",
            "  echo Install Python 3.11 or newer and run again.",
            "  pause",
            "  exit /b 1",
            ")",
            "if not exist \"%NIOS_VENV%\\Scripts\\python.exe\" (",
            "  py.exe -3 -m venv \"%NIOS_VENV%\"",
            "  if errorlevel 1 (",
            "    echo Failed to create virtual environment.",
            "    pause",
            "    exit /b 1",
            "  )",
            ")",
            f"\"%NIOS_VENV%\\Scripts\\python.exe\" -m pip install \"{CRYPTO_REQUIREMENT}\"",
            "if errorlevel 1 (",
            "  echo Dependency installation failed.",
            "  pause",
            "  exit /b 1",
            ")",
            "powershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"$p=$env:NIOS_PORT; Start-Process -FilePath ($env:SystemRoot+'\\System32\\WindowsPowerShell\\v1.0\\powershell.exe') -Verb RunAs -Wait -ArgumentList @('-NoProfile','-Command',\\\"if (-not (Get-NetFirewallRule -DisplayName 'Nios Node TCP' -ErrorAction SilentlyContinue)) { New-NetFirewallRule -DisplayName 'Nios Node TCP' -Direction Inbound -Action Allow -Protocol TCP -LocalPort $p }\\\")\""
        ]

        launch = (
            "\"%NIOS_VENV%\\Scripts\\python.exe\" "
            "\"%NIOS_SCRIPT%\" "
            "--node %NIOS_PORT%"
        )

        if manifest_arg:
            launch += (
                f" --update-manifest-b64 "
                f"\"{manifest_arg}\" "
                f"--update-key-b64 "
                f"\"{key_arg}\""
            )

        win_lines += [
            "echo.",
            "echo Nios Node ready.",
            "echo Port: %NIOS_PORT%",
            "echo.",
            launch,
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
                index:index + 76
            ]
            for index in range(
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
            '  echo "Python 3.11+ is required."',
            '  exit 1',
            'fi',
            'if [ ! -x "$NIOS_VENV/bin/python" ]; then',
            '  python3 -m venv "$NIOS_VENV"',
            'fi',
            f'"$NIOS_VENV/bin/python" -m pip install "{CRYPTO_REQUIREMENT}"',
            'if command -v ufw >/dev/null 2>&1; then',
            '  sudo ufw allow "$NIOS_PORT/tcp" || true',
            'elif command -v firewall-cmd >/dev/null 2>&1; then',
            '  sudo firewall-cmd --permanent --add-port="$NIOS_PORT/tcp" || true',
            '  sudo firewall-cmd --reload || true',
            'fi'
        ]

        launch_linux = (
            '"$NIOS_VENV/bin/python" '
            '"$NIOS_SCRIPT" '
            '--node "$NIOS_PORT"'
        )

        if manifest_arg:
            launch_linux += (
                f" --update-manifest-b64 "
                f"'{manifest_arg}' "
                f"--update-key-b64 "
                f"'{key_arg}'"
            )

        linux_lines += [
            'echo ""',
            'echo "Nios Node ready."',
            'echo "Port: $NIOS_PORT"',
            launch_linux
        ]

        win_path = (
            Path.cwd() /
            "deploy_node_win.bat"
        )

        linux_path = (
            Path.cwd() /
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
        f"{'yes' if peer in app.verified else 'no'} | "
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

        content = terminal_safe(
            message[
                "content"
            ]
        )

        if message[
            "is_file"
        ]:
            print(
                f"{color}[{label}]:"
                f"{C_RESET} "
                f"{C_YELLOW}"
                f"[FILE: {content}]"
                f"{C_RESET}"
            )
        else:
            print(
                f"{color}[{label}]:"
                f"{C_RESET} "
                f"{content}"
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
            app.notify(
                "Chat is not secured.",
                C_RED
            )

            return

        words = sas_word_list(
            state[
                "sas_key"
            ]
        )

        peer_identity = (
            state[
                "peer_identity"
            ]
        )

    print(
        f"\n{C_YELLOW}"
        f"Compare SAS through an "
        f"independent channel:"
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

    expected = (
        words[
            -2
        ] +
        " " +
        words[
            -1
        ]
    )

    typed = app.prompt(
        "Type final two words: "
    ).lower()

    if not hmac.compare_digest(
        typed,
        expected.lower()
    ):
        app.notify(
            "Verification cancelled.",
            C_RED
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

    app.notify(
        "Peer verified.",
        C_GREEN
    )


def show_file_offers(
    app,
    peer
):
    offers = [
        offer
        for (
            offer_peer,
            _
        ), offer
        in app.pending_file_offers.items()
        if offer_peer == peer
    ]

    if not offers:
        print(
            "No pending file offers."
        )

        return

    for offer in offers:
        print(
            f"{offer['id']} | "
            f"{terminal_safe(offer['name'])} | "
            f"{offer['size']} bytes"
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

            text = app.prompt(
                "\n> "
            )

            if text in (
                "/b",
                "/back"
            ):
                return

            if not text:
                continue

            with state_lock:
                state = (
                    app.chats.get(
                        peer,
                        {}
                    )
                )

                status = state.get(
                    "status"
                )

            if status == "compromised":
                app.notify(
                    "Chat blocked because "
                    "verified identity changed.",
                    C_RED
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
                    app.notify(
                        str(
                            exc
                        ),
                        C_RED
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
                    app.notify(
                        str(
                            exc
                        ),
                        C_RED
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
                    app.notify(
                        str(
                            exc
                        ),
                        C_RED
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
                    app.notify(
                        str(
                            exc
                        ),
                        C_RED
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
                    app.notify(
                        str(
                            exc
                        ),
                        C_RED
                    )

                continue

            if text == "/files":
                show_file_offers(
                    app,
                    peer
                )

                app.prompt(
                    "Enter..."
                )

                continue

            if text.startswith(
                "/accept "
            ):
                file_id = (
                    text.split(
                        " ",
                        1
                    )[
                        1
                    ].strip()
                )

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
                    app.notify(
                        str(
                            exc
                        ),
                        C_RED
                    )

                continue

            if text.startswith(
                "/reject "
            ):
                file_id = (
                    text.split(
                        " ",
                        1
                    )[
                        1
                    ].strip()
                )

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
                    app.notify(
                        str(
                            exc
                        ),
                        C_RED
                    )

                continue

            if text.startswith(
                "/f "
            ):
                file_path = (
                    text[
                        3:
                    ].strip()
                )

                try:
                    run_coro(
                        loop,
                        app.offer_file(
                            peer,
                            file_path
                        )
                    )

                except Exception as exc:
                    app.notify(
                        str(
                            exc
                        ),
                        C_RED
                    )

                continue

            if status != "secured":
                app.notify(
                    "Secure session is not ready.",
                    C_YELLOW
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
                app.notify(
                    str(
                        exc
                    ),
                    C_RED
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
            f"P2P port: "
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

        choice = app.prompt(
            "\n> "
        )

        if choice == "1":
            peer = app.prompt(
                "PeerID: "
            ).upper()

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
                app.notify(
                    str(
                        exc
                    ),
                    C_RED
                )

                app.prompt(
                    "Enter..."
                )

        elif choice == "2":
            with state_lock:
                peers = list(
                    app.chats.keys()
                )

            if not peers:
                app.notify(
                    "No active chats.",
                    C_YELLOW
                )

                app.prompt(
                    "Enter..."
                )

                continue

            clear_screen()

            for index, peer in enumerate(
                peers
            ):
                with state_lock:
                    state = (
                        app.chats.get(
                            peer,
                            {}
                        )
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

            selection = app.prompt(
                "\nNumber or b: "
            )

            if (
                selection.isdigit() and
                int(
                    selection
                ) <
                len(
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
                "Node transport:"
            )
            print(
                " - pinned X25519 node identity"
            )
            print(
                " - transcript-bound Ed25519 auth"
            )
            print(
                " - independent C2S/S2C AES-GCM keys"
            )
            print(
                " - monotonic nonce counters"
            )

            print()
            print(
                "E2E:"
            )
            print(
                " - Ed25519 peer identities"
            )
            print(
                " - ephemeral X25519 bootstrap"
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
                " - requires established E2E"
            )
            print(
                " - requires explicit consent"
            )
            print(
                " - route protected by one-time token"
            )
            print(
                " - signed auth1/auth2/auth3/auth4"
            )

            print()
            print(
                "Files:"
            )
            print(
                " - verified contacts only"
            )
            print(
                " - explicit accept"
            )
            print(
                " - quotas and timeout"
            )
            print(
                " - SHA-256 integrity"
            )

            print()
            print(
                f"{C_YELLOW}"
                f"Protocol is custom and unaudited."
                f"{C_RESET}"
            )

            app.prompt(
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

    current = (
        app.cfg.get(
            "proxy",
            {}
        )
    )

    print(
        "SOCKS5 hides your direct "
        "connection IP from the node."
    )

    print(
        "The proxy can still see your "
        "source IP and destination."
    )

    print(
        "This is not anonymity.\n"
    )

    answer = input(
        f"Enable SOCKS5? "
        f"[{'y' if current.get('enabled') else 'n'}] "
        f"(y/n): "
    ).strip().lower()

    if answer not in (
        "y",
        "n"
    ):
        answer = (
            "y"
            if current.get(
                "enabled"
            )
            else
            "n"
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

    port_value = input(
        f"Proxy port "
        f"[{current.get('port', 1080)}]: "
    ).strip()

    port = (
        int(
            port_value
        )
        if port_value
        else
        int(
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
        "(memory only): "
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


def get_cli_value(
    name
):
    try:
        index = sys.argv.index(
            name
        )

        return sys.argv[
            index + 1
        ]

    except Exception:
        return None


async def standalone_node(
    port,
    update_manifest_url="",
    update_public_key_b64=""
):
    node = NodeServer(
        update_manifest_url=update_manifest_url,
        update_public_key_b64=update_public_key_b64,
        restart_on_update=True
    )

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

    if (
        update_manifest_url and
        update_public_key_b64
    ):
        print(
            f"GITHUB UPDATE: enabled"
        )

    print(
        "Press Ctrl+C to stop."
    )

    try:
        await asyncio.Event().wait()

    finally:
        await node.stop()


def main():
    if "--node" in sys.argv:
        node_index = sys.argv.index(
            "--node"
        )

        try:
            port = int(
                sys.argv[
                    node_index + 1
                ]
            )
        except Exception:
            port = 7234

        manifest_b64 = get_cli_value(
            "--update-manifest-b64"
        )

        key_b64 = get_cli_value(
            "--update-key-b64"
        )

        update_manifest_url = ""
        update_public_key_b64 = ""

        if manifest_b64:
            update_manifest_url = (
                b64d(
                    manifest_b64
                ).decode()
            )

        if key_b64:
            update_public_key_b64 = (
                b64d(
                    key_b64
                ).decode()
            )

        try:
            asyncio.run(
                standalone_node(
                    port,
                    update_manifest_url,
                    update_public_key_b64
                )
            )

        except KeyboardInterrupt:
            pass

        return

    if PromptSession is None:
        print(
            "Missing prompt_toolkit."
        )

        print(
            'Install: pip install "prompt_toolkit>=3,<4"'
        )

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
            f"Version: {APP_VERSION}"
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
            "5. SOCKS5 settings"
        )
        print(
            "6. Exit"
        )

        choice = input(
            "\n> "
        ).strip()

        if choice in (
            "1",
            "2"
        ):
            ephemeral = (
                choice == "2"
            )

            saved_host = (
                app.cfg.get(
                    "host",
                    ""
                )
            )

            saved_port = (
                app.cfg.get(
                    "port",
                    7234
                )
            )

            saved_key = (
                app.cfg.get(
                    "node_key",
                    ""
                )
            )

            host = input(
                f"Host [{saved_host}]: "
            ).strip() or saved_host

            port_value = input(
                f"Port [{saved_port}]: "
            ).strip()

            port = (
                int(
                    port_value
                )
                if port_value
                else
                int(
                    saved_port
                )
            )

            shown_key = (
                saved_key[:14] +
                "..."
                if saved_key
                else
                ""
            )

            node_key = input(
                f"Node key [{shown_key}]: "
            ).strip() or saved_key

            if (
                not host or
                not node_key
            ):
                print(
                    "Host and node key required."
                )

                input(
                    "Enter..."
                )

                continue

            proxy = (
                app.cfg.get(
                    "proxy",
                    {}
                )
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
                    "SOCKS5 password: "
                )

            try:
                run_coro(
                    loop,
                    app.connect_node(
                        host,
                        port,
                        node_key,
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
                    f"Connection failed: {exc}"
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
            port_value = input(
                "Embedded node port [7234]: "
            ).strip()

            port = (
                int(
                    port_value
                )
                if port_value
                else
                7234
            )

            manifest_url = input(
                "GitHub manifest URL "
                "[blank = updates off]: "
            ).strip()

            update_key = ""

            if manifest_url:
                update_key = input(
                    "Update Ed25519 public key: "
                ).strip()

            try:
                node_key = run_coro(
                    loop,
                    app.start_embedded_node(
                        port,
                        manifest_url,
                        update_key
                    ),
                    10
                )

                print(
                    f"Embedded node started."
                )

                print(
                    f"Port: {port}"
                )

                print(
                    f"Node key: {node_key}"
                )

            except Exception as exc:
                print(
                    str(
                        exc
                    )
                )

            input(
                "Enter..."
            )

        elif choice == "4":
            port_value = input(
                "Node port [7234]: "
            ).strip()

            port = (
                int(
                    port_value
                )
                if port_value
                else
                7234
            )

            manifest_url = input(
                "GitHub manifest URL "
                "[blank = updates off]: "
            ).strip()

            update_key = ""

            if manifest_url:
                update_key = input(
                    "Update Ed25519 public key: "
                ).strip()

            try:
                win_path, linux_path = (
                    app.export_node_installers(
                        port,
                        manifest_url,
                        update_key
                    )
                )

                print(
                    f"Windows: {win_path}"
                )

                print(
                    f"Linux:   {linux_path}"
                )

            except Exception as exc:
                print(
                    f"Export failed: {exc}"
                )

            input(
                "Enter..."
            )

        elif choice == "5":
            try:
                proxy_menu(
                    app
                )

            except Exception as exc:
                print(
                    str(
                        exc
                    )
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
