"""Carrier-neutral, deterministic payload units shared by preparation and serving.

This is an ML representation, not a replayable or semantically equivalent HTTP
request. Original HTTP remains in processed_v4/data_minimal for audit.
"""

import hashlib
import json
import re
from email import policy
from email.parser import Parser
from urllib.parse import unquote

NORMALIZATION_VERSION = 'payload_units_v1'
NORMALIZED_COLUMNS = ('payload_units',)
SAFE_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_.\[\]-]{0,63}\Z')
# Exact, content-free client identifiers. Never erase arbitrary UA substrings.
KNOWN_CLIENTS = frozenset({
    'WAMM-Manual-Test/1.0',
    'Mozilla/5.0 (X11; Linux x86_64; rv:70.0) Gecko/20100101 Firefox/70.0',
    'Mozilla/5.0 (X11; Linux x86_64; rv:73.0) Gecko/20100101 Firefox/73.0',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:139.0) Gecko/20100101 Firefox/139.0',
    'Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36',
})
KNOWN_ACCEPT = frozenset({'*/*', 'application/json', 'text/html',
    'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'})
KNOWN_MEDIA = frozenset({'application/json', 'application/x-www-form-urlencoded',
    'text/plain', 'text/xml', 'application/xml', 'multipart/form-data',
    'application/octet-stream', 'multipart/mixed'})


class JsonObject(list):
    """Preserve duplicate JSON keys without confusing objects with arrays."""


def dump_units(units):
    return json.dumps(sorted(set(units)), ensure_ascii=False, separators=(',', ':'))


def load_units(serialized):
    units = json.loads(serialized)
    if (not isinstance(units, list) or any(not isinstance(v, str) or not v for v in units)
            or units != sorted(set(units)) or serialized != dump_units(units)):
        raise ValueError('Payload units must be a canonical sorted list of nonempty strings')
    return units


def units_hash(serialized):
    load_units(serialized)
    return hashlib.sha256(serialized.encode('utf-8')).hexdigest()


def normalize_fields(fields):
    units, notes = set(), set()

    def emit(value, form=False):
        if not isinstance(value, str):
            value = json.dumps(value, ensure_ascii=False, allow_nan=False)
        value = value.replace('\r\n', '\n').replace('\r', '\n')
        if not value:
            return
        units.add(value.lower())
        # Decode transport once, retaining the raw view, including malformed bytes.
        try:
            decoded = unquote(value.replace('+', ' ') if form else value, errors='strict')
            if decoded:
                units.add(decoded.lower())
        except UnicodeDecodeError:
            notes.add('invalid_utf8_percent_view_retained_raw')

    def name_if_payload(name):
        if name and not SAFE_NAME.fullmatch(name):
            emit(name)

    def form_values(text):
        for item in text.split('&'):
            if not item:
                continue
            name, _, value = item.partition('=')
            name_if_payload(name)
            emit(value, form=True)

    path = fields['path']
    emit(path)  # Keep full traversal, absolute paths, slashes and encoded separators.
    for part in path.split('/'):
        emit(part)
    form_values(fields['query'])
    headers = []
    for line in fields['header_payload'].split('\n'):
        name, colon, value = line.partition(':')
        if colon:
            headers.append((name.lower(), value.strip(' \t')))
        elif line:
            emit(line)
            notes.add('unparsed_header_retained')
    content_type = next((value for name, value in headers if name == 'content-type'), '')
    media = content_type.partition(';')[0].strip().lower()

    body = fields['body']
    if body and media == 'application/x-www-form-urlencoded':
        form_values(body)
    elif body and (media == 'application/json' or media.endswith('+json')):
        def leaves(value, depth=0):
            if depth > 64:
                raise ValueError('JSON depth limit')
            if isinstance(value, JsonObject):
                for key, child in value:
                    name_if_payload(key)
                    leaves(child, depth + 1)
            elif isinstance(value, list):
                for child in value:
                    leaves(child, depth + 1)
            else:
                emit(value)
        try:
            def reject_constant(value):
                raise ValueError(value)
            leaves(json.loads(body, object_pairs_hook=JsonObject, parse_constant=reject_constant))
        except (ValueError, RecursionError):
            emit(body)
            notes.add('json_fallback_full_body')
    elif body and media.startswith('multipart/'):
        try:
            message = Parser(policy=policy.default).parsestr('Content-Type: ' + content_type + '\nMIME-Version: 1.0\n\n' + body)
            if not message.is_multipart() or message.defects:
                raise ValueError('Unparsed multipart')
            for part in message.walk():
                if part.is_multipart():
                    continue
                name_if_payload(part.get_param('name', header='content-disposition') or '')
                emit(part.get_filename() or '')
                payload = part.get_payload(decode=True)
                if payload is None:
                    emit(part.get_payload())
                else:
                    emit(payload.decode(part.get_content_charset() or 'utf-8', errors='strict'))
        except (ValueError, UnicodeError, LookupError, TypeError):
            emit(body)
            notes.add('multipart_fallback_full_body')
    elif body:
        emit(body)  # Preserve XML/text/binary-looking text; do not silently strip tags.

    for name, value in headers:
        name_if_payload(name)
        if name == 'content-type':
            if media not in KNOWN_MEDIA and not media.endswith('+json'):
                emit(value)
        elif name == 'user-agent' and value in KNOWN_CLIENTS:
            notes.add('known_client_metadata_omitted')
        elif name == 'accept' and value in KNOWN_ACCEPT:
            notes.add('known_accept_metadata_omitted')
        elif name == 'cookie':
            # Keep the complete cookie as well: splitting ; is ambiguous in quoted values.
            emit(value)
            for item in value.split(';'):
                key, sep, child = item.strip().partition('=')
                name_if_payload(key)
                if sep:
                    emit(child)  # Cookie + is literal, not form-space.
        else:
            emit(value)
    serialized = dump_units(units)
    return {'payload_units': serialized}, sorted(notes)
