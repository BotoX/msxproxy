"""
Pure-Python MIT Kerberos FILE: credential cache (ccache v3/v4) reader and filter.

Parses big-endian ccache files (versions 0x0503 and 0x0504) to inspect cached
service ticket expiration times and strip `refresh_time` config entries without
requiring the `krb5` C extension.
"""
from collections.abc import Iterator
from pathlib import Path
import struct

CCACHE_V3 = 0x0503
CCACHE_V4 = 0x0504
_REFRESH_TIME_CONF = "krb5_ccache_conf_data/refresh_time@X-CACHECONF:"
_REFRESH_TIME_PREFIX = "krb5_ccache_conf_data/refresh_time/"


def _is_refresh_time_config(server: str) -> bool:
    return server == _REFRESH_TIME_CONF or (
        server.startswith(_REFRESH_TIME_PREFIX) and server.endswith("@X-CACHECONF:")
    )


class _Cursor:
    __slots__ = ("data", "pos", "end")

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0
        self.end = len(data)

    def eof(self) -> bool:
        return self.pos >= self.end

    def _advance(self, n: int) -> int:
        if n < 0 or self.pos + n > self.end:
            raise ValueError("Truncated or corrupt Kerberos ccache")
        start = self.pos
        self.pos += n
        return start

    def u8(self) -> int:
        i = self._advance(1)
        return self.data[i]

    def u16(self) -> int:
        i = self._advance(2)
        return struct.unpack_from(">H", self.data, i)[0]

    def u32(self) -> int:
        i = self._advance(4)
        return struct.unpack_from(">I", self.data, i)[0]

    def skip(self, n: int) -> None:
        self._advance(n)

    def counted_bytes(self) -> bytes:
        length = self.u32()
        i = self._advance(length)
        return self.data[i : i + length]

    def read_principal(self) -> str:
        _name_type = self.u32()
        num_components = self.u32()
        realm = self.counted_bytes().decode("utf-8", errors="replace")
        components = [
            self.counted_bytes().decode("utf-8", errors="replace")
            for _ in range(num_components)
        ]
        return f"{'/'.join(components)}@{realm}"


def _parse_ccache(data: bytes) -> tuple[int, list[tuple[int, int, str, str, int]]]:
    """
    Parse a MIT Kerberos FILE: ccache (v3/v4) and return `(header_end, records)`
    where each record is `(start_offset, end_offset, client, server, endtime)`.
    """
    cur = _Cursor(data)
    version = cur.u16()
    if version not in (CCACHE_V3, CCACHE_V4):
        raise ValueError(f"Unsupported ccache version: 0x{version:04x}")

    if version == CCACHE_V4:
        header_len = cur.u16()
        cur.skip(header_len)

    # Default principal
    cur.read_principal()
    header_end = cur.pos

    records: list[tuple[int, int, str, str, int]] = []
    while not cur.eof():
        rec_start = cur.pos
        client = cur.read_principal()
        server = cur.read_principal()

        # Keyblock: uint16 keytype, [uint16 etype in v3], counted_octet_string (uint32 len) keyvalue
        _keytype = cur.u16()
        if version == CCACHE_V3:
            _etype = cur.u16()
        cur.counted_bytes()

        # Times: authtime, starttime, endtime, renew_till (4 x uint32)
        _authtime = cur.u32()
        _starttime = cur.u32()
        endtime = cur.u32()
        _renew_till = cur.u32()

        # is_skey (uint8) + ticket_flags (uint32)
        cur.u8()
        cur.u32()

        # Addresses
        num_addr = cur.u32()
        for _ in range(num_addr):
            cur.u16()
            cur.counted_bytes()

        # Authdata
        num_ad = cur.u32()
        for _ in range(num_ad):
            cur.u16()
            cur.counted_bytes()

        # ticket + second_ticket
        cur.counted_bytes()
        cur.counted_bytes()

        records.append((rec_start, cur.pos, client, server, endtime))

    return header_end, records


def iter_ccache_tickets(data: bytes) -> Iterator[tuple[str, str, int]]:
    """
    Yield `(client_principal, server_principal, endtime)` for each credential
    record in a MIT Kerberos FILE: ccache (version 3 or 4).
    """
    _, records = _parse_ccache(data)
    for _start, _end, client, server, endtime in records:
        yield client, server, endtime


def strip_refresh_time(data: bytes) -> tuple[bytes, bool]:
    """
    Remove MIT Kerberos `refresh_time` X-CACHECONF config entries from a raw
    ccache byte buffer while preserving all other records verbatim.

    Impersonated S4U2Self/S4U2Proxy user ccaches must not carry `refresh_time`,
    otherwise `libkrb5` repeatedly attempts `krb5_get_init_creds_keytab()` for
    the end user once `now >= refresh_time`.
    """
    header_end, records = _parse_ccache(data)
    removed = False
    chunks = [data[:header_end]]
    for start, end, _client, server, _endtime in records:
        if _is_refresh_time_config(server):
            removed = True
            continue
        chunks.append(data[start:end])
    if not removed:
        return data, False
    return b"".join(chunks), True


def get_ticket_endtime(ccache_path: str | Path, spn: str) -> int | None:
    """
    Return the latest `endtime` (Unix timestamp) for a cached ticket matching
    `spn` in `ccache_path`, or None if the file/ticket does not exist.
    """
    try:
        data = Path(ccache_path).read_bytes()
    except FileNotFoundError:
        return None

    return max(
        (endtime for _client, server, endtime in iter_ccache_tickets(data) if server == spn),
        default=None,
    )
