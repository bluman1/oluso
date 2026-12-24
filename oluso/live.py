"""Load a policy and rule pack from files, and pick up changes to either without a restart."""
from __future__ import annotations

import logging
import os
import time
from typing import Callable, Iterable, Mapping, Optional, Tuple

from .engine import Engine
from .policy import PolicyError, load_policy
from .rulepack import DEFAULT_PACK, RulepackError, load_rulepack

log = logging.getLogger("oluso")


class Watcher:
    """Checks the files' modification times at most every check_every seconds. A file that fails its checks
    is skipped and the running version stays, so a bad edit can't switch protection off."""

    def __init__(self, engine: Engine, policy_path: str, rulepack_path: Optional[str] = None,
                 check_every: float = 30, clock: Callable[[], float] = time.time):
        self.engine = engine
        self.policy_path = policy_path
        self.rulepack_path = rulepack_path or DEFAULT_PACK
        self.check_every = check_every
        self.clock = clock
        self.last_check = clock()
        self.mtimes = {path: self._mtime(path) for path in (policy_path, *self._pack_files())}
        self.last_error: Optional[str] = None

    def _pack_files(self) -> Tuple[str, ...]:
        """The rule pack's own file and every pack it extends, so an edit to a base pack reloads too."""
        return tuple(dict.fromkeys((self.rulepack_path, *getattr(self.engine.rulepack, "sources", ()))))

    @staticmethod
    def _mtime(path: str) -> float:
        try:
            return os.path.getmtime(path)
        except OSError:
            return 0.0

    def maybe_reload(self) -> bool:
        now = self.clock()
        if now - self.last_check < self.check_every:
            return False
        self.last_check = now
        changed = False
        for paths, path, loader, kind in ((self._pack_files(), self.rulepack_path, load_rulepack, "rulepack"),
                                          ((self.policy_path,), self.policy_path, load_policy, "policy")):
            mtimes = {p: self._mtime(p) for p in paths}
            if all(m == self.mtimes.get(p) for p, m in mtimes.items()):
                continue
            self.mtimes.update(mtimes)
            try:
                loaded = loader(path)
                self.engine.swap(**{kind: loaded})
            except (RulepackError, PolicyError) as exc:
                self.last_error = str(exc)
                log.error("oluso: kept the running %s; the new file failed its checks: %s", kind, exc)
                continue
            self.last_error = None
            changed = True
            log.warning("oluso: loaded %s %s", kind, getattr(loaded, "label", getattr(loaded, "version", "")))
        return changed


def build_engine(policy_path: str, rulepack_path: Optional[str] = None, store=None, sink=None,
                 clock: Callable[[], float] = time.time, check_every: float = 30,
                 target_salt: bytes = b"", challenge_secret: Optional[bytes] = None,
                 provider_secrets: Optional[Mapping[str, str]] = None,
                 providers: Iterable = ()) -> Tuple[Engine, Watcher]:
    """An engine and its file watcher. Without rulepack_path, the default pack that ships with Oluso."""
    engine = Engine(load_policy(policy_path), load_rulepack(rulepack_path), store=store, sink=sink, clock=clock,
                    target_salt=target_salt, challenge_secret=challenge_secret, provider_secrets=provider_secrets,
                    providers=providers)
    return engine, Watcher(engine, policy_path, rulepack_path, check_every=check_every, clock=clock)
