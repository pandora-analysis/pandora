#!/usr/bin/env python3

from __future__ import annotations

import hashlib
import json
import logging
import os

from functools import lru_cache, wraps
from pathlib import Path
from typing import Any
from collections.abc import Callable

from flask import abort, Request
import flask_login  # type: ignore
from redis import Redis
from werkzeug.security import generate_password_hash

from pandora.default import get_homedir, get_config, PandoraException
from pandora.pandora import Pandora
from pandora.role import RoleName
from pandora.task import Task


# Method to make sizes in bytes human readable
# Source: https://stackoverflow.com/questions/1094841/reusable-library-to-get-human-readable-version-of-file-size
def sizeof_fmt(num: int | float | None, suffix: str='B') -> str:
    if num is None:
        return '0'
    for unit in ['', 'Ki', 'Mi', 'Gi', 'Ti', 'Pi', 'Ei', 'Zi']:
        if abs(num) < 1024.0:
            return f"{num:3.1f}{unit}{suffix}"
        num /= 1024.0
    return ("{:.1f}{}{}".format(num, 'Yi', suffix)).strip()


def src_request_ip(request: Request) -> str | None:
    if real_ip := request.headers.get('X-Forwarded-For'):
        return real_ip
    if real_ip := request.headers.get('X-Real-IP'):
        return real_ip
    return request.remote_addr


class LoginRateLimiter():
    '''Limit the failed login attempts per client IP. The counters are stored in the cache.'''

    def __init__(self, redis: Redis) -> None:  # type: ignore[type-arg]
        self.redis = redis
        self.config = get_config('generic', 'login_rate_limit')

    def _key(self, request: Request) -> str:
        return f'failed_logins:{src_request_ip(request)}'

    def blocked_for(self, request: Request) -> int:
        '''Number of seconds before the client can try to log in again, 0 if it is not blocked.'''
        if not self.config['enabled']:
            return 0
        key = self._key(request)
        failures = self.redis.get(key)
        if failures is None or int(failures) < self.config['max_failed_attempts']:
            return 0
        return max(self.redis.ttl(key), 1)

    def failed(self, request: Request) -> None:
        '''Count a failed attempt. The counter expires when there was no failed attempt for the duration of the window.'''
        if not self.config['enabled']:
            return
        key = self._key(request)
        pipeline = self.redis.pipeline()
        pipeline.incr(key)
        pipeline.expire(key, self.config['window'])
        failures, _ = pipeline.execute()
        if failures == self.config['max_failed_attempts']:
            logging.warning(f'Too many failed login attempts from {src_request_ip(request)}, blocked for {self.config["window"]}s.')

    def succeeded(self, request: Request) -> None:
        '''Forget the failed attempts of the client after a successful login.'''
        if self.config['enabled']:
            self.redis.delete(self._key(request))


@lru_cache(64)
def get_secret_key() -> bytes:
    secret_file_path: Path = get_homedir() / 'secret_key'
    if not secret_file_path.exists() or secret_file_path.stat().st_size < 64:
        if not secret_file_path.exists() or secret_file_path.stat().st_size < 64:
            with secret_file_path.open('wb') as f:
                f.write(os.urandom(64))
    with secret_file_path.open('rb') as f:
        return f.read()


def update_user_role(pandora: Pandora, task: Task, seed: str | None=None) -> None:
    if flask_login.current_user.is_admin:
        flask_login.current_user.role = pandora.get_role(role_name=RoleName.admin)
    elif task.user and task.user.get_id() == flask_login.current_user.get_id():
        flask_login.current_user.role = pandora.get_role(role_name=RoleName.owner)
    elif seed is not None and pandora.is_seed_valid(task, seed):
        flask_login.current_user.role = pandora.get_role(role_name=RoleName.reader)
    else:
        flask_login.current_user.role = pandora.get_role(role_name=RoleName.other)


def admin_required(func) -> Callable[..., Any]:  # type: ignore[no-untyped-def]
    @wraps(func)
    def wrapper(*args, **kwargs):  # type: ignore[no-untyped-def]
        if not flask_login.current_user.is_admin:
            return abort(403)
        return func(*args, **kwargs)

    return wrapper


@lru_cache(64)
def get_users() -> dict[str, str | list[str]]:
    return get_config('generic', 'users')


@lru_cache(64)
def build_users_table() -> dict[str, dict[str, str]]:
    users_table: dict[str, dict[str, str]] = {}
    for username, authstuff in get_users().items():
        if isinstance(authstuff, str):
            # just a password, make a key
            if not authstuff:
                raise PandoraException(f'Password for {username} is empty, not allowed.')
            users_table[username] = {}
            users_table[username]['password'] = generate_password_hash(authstuff)
            users_table[username]['authkey'] = hashlib.pbkdf2_hmac('sha256', get_secret_key(),
                                                                   authstuff.encode(),
                                                                   100000).hex()

        elif isinstance(authstuff, list) and len(authstuff) == 2:
            if not authstuff[0]:
                raise PandoraException(f'Password for {username} is empty, not allowed.')
            if isinstance(authstuff[0], str) and isinstance(authstuff[1], str) and len(authstuff[1]) == 64:
                users_table[username] = {}
                users_table[username]['password'] = generate_password_hash(authstuff[0])
                users_table[username]['authkey'] = authstuff[1]
        else:
            raise PandoraException('User setup invalid. Must be "username": "password" or "username": ["password", "token 64 chars (sha256)"]')
    return users_table


@lru_cache(64)
def build_keys_table() -> dict[str, str]:
    keys_table = {}
    for username, authstuff in build_users_table().items():
        if 'authkey' in authstuff:
            keys_table[authstuff['authkey']] = username
    return keys_table


def load_user_from_request(request: Request) -> str | None:
    '''Returns the username if the auth key matches'''
    api_key = request.headers.get('Authorization')
    if not api_key:
        return None
    api_key = api_key.strip()
    keys_table = build_keys_table()
    if api_key in keys_table:
        return keys_table[api_key]
    return None


@lru_cache(64)
def sri_load() -> dict[str, dict[str, str]]:
    with (get_homedir() / 'website' / 'web' / 'sri.txt').open() as f:
        return json.load(f)
