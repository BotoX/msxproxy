# kerberos.py

import asyncio
from contextlib import suppress
import hashlib
import logging
import os
from pathlib import Path
import re
import tempfile
import time
import unicodedata

from filelock import AsyncUnixFileLock
import gssapi

from .ccache import get_ticket_endtime, strip_refresh_time
from . import config
from .config import (
    KRB5_CLIENT_KTNAME,
    KRB5_PRINCIPAL,
    KRB5_CCACHE_DIR
)

logger = logging.getLogger(__name__)

SLOW_OP_THRESHOLD = 2.0  # seconds; log phase breakdown when Kerberos context creation is slow


_filename_ascii_strip_re = re.compile(r"[^A-Za-z0-9_.-]")
def secure_filename(filename: str) -> str:
    filename = unicodedata.normalize("NFKD", filename)
    filename = filename.encode("ascii", "ignore").decode("ascii")
    for sep in os.sep, os.path.altsep:
        if sep:
            filename = filename.replace(sep, " ")
    filename = str(_filename_ascii_strip_re.sub("", "_".join(filename.split()))).strip("._")
    return filename


class KerberosProxy:
    def __init__(self, keytab: str, proxy_principal: str, ccache_dir: str, min_lifetime=300):
        self.keytab = keytab
        self.proxy_principal = gssapi.Name(proxy_principal, gssapi.NameType.kerberos_principal)
        self.ccache_dir = ccache_dir
        self.min_lifetime = min_lifetime

        os.makedirs(self.ccache_dir, exist_ok=True, mode=0o700)
        self.proxy_creds = None

    def reload_from_config(self) -> None:
        """Re-read Kerberos settings from s4u2api.config and clear cached proxy credentials."""
        new_keytab = config.KRB5_CLIENT_KTNAME
        new_principal = gssapi.Name(config.KRB5_PRINCIPAL, gssapi.NameType.kerberos_principal)
        new_ccache_dir = config.KRB5_CCACHE_DIR
        os.makedirs(new_ccache_dir, exist_ok=True, mode=0o700)
        self.keytab = new_keytab
        self.proxy_principal = new_principal
        self.ccache_dir = new_ccache_dir
        self.proxy_creds = None

    def prune_ccaches(self, max_age_seconds: int = 86400) -> int:
        """Remove stale per-user ccache and lock files older than max_age_seconds."""
        if not os.path.isdir(self.ccache_dir):
            return 0
        cutoff = time.time() - max_age_seconds
        removed = 0
        with os.scandir(self.ccache_dir) as entries:
            for entry in entries:
                if not entry.is_file(follow_symlinks=False):
                    continue
                if entry.name in ("_primary", "_primary.lock"):
                    continue
                with suppress(OSError):
                    if entry.stat(follow_symlinks=False).st_mtime < cutoff:
                        os.unlink(entry.path)
                        removed += 1
        return removed

    def _proxy_creds_valid(self, creds: gssapi.Credentials | None) -> bool:
        if not creds:
            return False
        try:
            return creds.lifetime > self.min_lifetime
        except (gssapi.exceptions.GSSError, gssapi.raw.exceptions.ExpiredCredentialsError):
            return False

    async def get_proxy_creds(self) -> gssapi.Credentials:
        # Fast path: in-memory proxy creds still valid beyond min_lifetime
        if self._proxy_creds_valid(self.proxy_creds):
            return self.proxy_creds

        ccache_path = f'{self.ccache_dir}/_primary'
        store = {'client_keytab': self.keytab, 'ccache': f'FILE:{ccache_path}'}

        def _acquire() -> gssapi.Credentials:
            try:
                creds = gssapi.Credentials(name=self.proxy_principal, usage='initiate', store=store)
                if creds.lifetime > self.min_lifetime:
                    return creds
            except (gssapi.exceptions.GSSError, gssapi.raw.exceptions.ExpiredCredentialsError):
                pass

            with suppress(FileNotFoundError):
                os.remove(ccache_path)
            return gssapi.Credentials(name=self.proxy_principal, usage='initiate', store=store)

        async with AsyncUnixFileLock(ccache_path + '.lock'):
            if self._proxy_creds_valid(self.proxy_creds):
                return self.proxy_creds
            self.proxy_creds = await asyncio.to_thread(_acquire)
            return self.proxy_creds

    def _krb5_get_creds(
        self, ccache_path: str, user_name: gssapi.Name, spn: str
    ) -> tuple[gssapi.Credentials | None, bool | None]:
        """
        Inspect ccache_path for a valid ticket for spn.
        Returns `(creds, True)` on hit, `(None, None)` if file/SPN is missing,
        or `(None, False)` if the ticket is expiring or unreadable.
        """
        try:
            endtime = get_ticket_endtime(ccache_path, spn)
        except Exception as e:
            logger.warning('Failed to read ccache %s: %s', ccache_path, e)
            return None, False

        if endtime is None:
            return None, None

        if endtime <= (time.time() + self.min_lifetime):
            return None, False

        try:
            gss_creds = gssapi.Credentials(
                name=user_name,
                usage='initiate',
                store={'ccache': f'FILE:{ccache_path}'},
            )
            return gss_creds, True
        except (gssapi.exceptions.GSSError, gssapi.raw.exceptions.ExpiredCredentialsError):
            return None, False

    @staticmethod
    def _init_context(
        creds: gssapi.Credentials, target_name: gssapi.Name
    ) -> tuple[gssapi.SecurityContext, bytes | None]:
        ctx = gssapi.SecurityContext(name=target_name, creds=creds, usage='initiate')
        return ctx, ctx.step()

    def _try_cached_context(
        self, ccache_path: str, user_name: gssapi.Name, target_name: gssapi.Name, spn: str
    ) -> tuple[tuple[gssapi.SecurityContext, bytes | None] | None, bool | None]:
        creds, state = self._krb5_get_creds(ccache_path, user_name, spn)
        if creds and state:
            return self._init_context(creds, target_name), True
        return None, state

    def _load_reusable_user_creds(
        self, ccache_path: str, user_name: gssapi.Name
    ) -> gssapi.Credentials | None:
        """Load existing impersonated user creds if still valid (e.g. missing only this SPN)."""
        if not os.path.exists(ccache_path):
            return None
        try:
            creds = gssapi.Credentials(
                name=user_name,
                usage='initiate',
                store={'ccache': f'FILE:{ccache_path}'},
            )
            if creds.lifetime >= self.min_lifetime:
                return creds
        except (gssapi.exceptions.GSSError, gssapi.raw.exceptions.ExpiredCredentialsError):
            pass
        return None

    def _upn_ccache_path(self, upn: str) -> str:
        user, sep, domain = upn.partition('@')
        if not sep or '@' in domain:
            raise ValueError(f'Invalid UPN: {upn!r}')
        upnhash = hashlib.md5(upn.encode()).hexdigest()[:8]
        domain = domain.split('.', maxsplit=1)[0]
        safe_id = secure_filename(f'{domain}_{user}_{upnhash}')
        return f'{self.ccache_dir}/{safe_id}'

    def _store_ccache_atomic(self, creds: gssapi.Credentials, ccache_path: str) -> None:
        """
        Write credentials to a 0600 temp file in ccache_dir, strip any MIT krb5
        `refresh_time` config entries, and atomically replace ccache_path so
        lock-free readers never observe a truncated/half-written file.
        """
        prefix = f'.{os.path.basename(ccache_path)}.'
        with tempfile.NamedTemporaryFile(
            dir=self.ccache_dir, prefix=prefix, suffix='.tmp', delete=False
        ) as tmp:
            tmp_path = Path(tmp.name)

        try:
            creds.store(
                usage='initiate',
                store={'ccache': f'FILE:{tmp_path}'},
                overwrite=True,
            )
            try:
                cleaned, changed = strip_refresh_time(tmp_path.read_bytes())
                if changed:
                    tmp_path.write_bytes(cleaned)
            except Exception as e:
                logger.warning('Failed to strip refresh_time from %s: %s', ccache_path, e)
            os.replace(tmp_path, ccache_path)
        except BaseException:
            with suppress(OSError):
                os.unlink(tmp_path)
            raise

    @staticmethod
    def _log_if_slow(upn: str, spn: str, t_start: float, **phases: float | bool) -> None:
        total = time.monotonic() - t_start
        if total >= SLOW_OP_THRESHOLD:
            details = ', '.join(
                f'{k}={v}' if isinstance(v, bool) else f'{k}={v:.2f}s'
                for k, v in phases.items()
            )
            logger.warning(
                'Slow Kerberos context for %s (%s): total=%.2fs (%s)',
                upn, spn, total, details,
            )

    async def create_context(self, upn: str, spn: str) -> tuple[gssapi.SecurityContext, bytes | None]:
        target_name = gssapi.Name(spn, gssapi.NameType.kerberos_principal)
        user_name = gssapi.Name(upn, gssapi.NameType.kerberos_principal)
        ccache_path = self._upn_ccache_path(upn)

        # Fast path (lock-free): _store_ccache_atomic guarantees readers only ever
        # see a complete inode, and valid cached tickets require no KDC network I/O.
        # Single thread hop keeps libkrb5 / DNS calls completely off the event loop.
        t_start = time.monotonic()
        cached, _ = await asyncio.to_thread(
            self._try_cached_context, ccache_path, user_name, target_name, spn
        )
        if cached:
            self._log_if_slow(upn, spn, t_start, fast_path=True)
            return cached

        # Not found in cache (or expired/expiring) -> acquire lock
        t_lock_start = time.monotonic()
        async with AsyncUnixFileLock(ccache_path + '.lock'):
            t_lock = time.monotonic() - t_lock_start

            # Double check after acquiring lock
            t0 = time.monotonic()
            cached, spn_state = await asyncio.to_thread(
                self._try_cached_context, ccache_path, user_name, target_name, spn
            )
            if cached:
                self._log_if_slow(
                    upn, spn, t_start,
                    lock=t_lock, cached_after_lock=time.monotonic() - t0,
                )
                return cached

            # Reuse existing user ccache only when this SPN is missing (spn_state is None),
            # not when this SPN ticket is expiring (spn_state is False).
            creds = None
            if spn_state is None:
                creds = await asyncio.to_thread(
                    self._load_reusable_user_creds, ccache_path, user_name
                )

            t_proxy = 0.0
            t_s4u2self = 0.0
            if creds is None:
                t0 = time.monotonic()
                proxy_creds = await self.get_proxy_creds()
                t_proxy = time.monotonic() - t0

                t0 = time.monotonic()
                creds = await asyncio.to_thread(proxy_creds.impersonate, user_name)
                t_s4u2self = time.monotonic() - t0

            # Get fresh service ticket from the KDC
            t0 = time.monotonic()
            ctx, token = await asyncio.to_thread(self._init_context, creds, target_name)
            t_s4u2proxy = time.monotonic() - t0

            t0 = time.monotonic()
            await asyncio.to_thread(self._store_ccache_atomic, creds, ccache_path)
            t_store = time.monotonic() - t0

            self._log_if_slow(
                upn, spn, t_start,
                lock=t_lock, proxy=t_proxy, s4u2self=t_s4u2self, s4u2proxy=t_s4u2proxy, store=t_store,
            )
            return ctx, token


kerb_proxy = KerberosProxy(
    KRB5_CLIENT_KTNAME,
    KRB5_PRINCIPAL,
    KRB5_CCACHE_DIR
)
