"""Payload-centred numeric HTTP features with additional semantic detail (v3).

Security note: these are indicative patterns, NOT attack labels or verdicts.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from pathlib import Path
from urllib.parse import unquote, unquote_plus

from http_tabular_features import parse_request

FEATURE_VERSION = 'wamm_recall_context_v3'
FIELDS = ('path', 'query', 'body', 'cookie', 'headers')
METHODS = ('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE', 'CONNECT')

SIGNATURES = {
    'sql_keyword': r'\b(?:select|union|insert|update|delete|drop|from|where|having|sleep|benchmark|waitfor|information_schema)\b',
    'sql_boolean': r'\b(?:or|and)\b\s+(?:[\w\x27\x22]+\s*=\s*[\w\x27\x22]+|true\b|false\b)',
    'sql_union_select': r'\bunion\s+(?:all\s+)?select\b',
    'sql_comment': r'(?:--|/\*|\*/|#)',
    'script_tag': r'<\s*/?\s*script\b',
    'html_tag': r'<\s*/?\s*[a-z][a-z0-9:-]*(?:\s|/?>)',
    'event_handler': r'\bon[a-z]{3,}\s*=',
    'javascript_scheme': r'\bjavascript\s*:',
    'js_function': r'\b(?:alert|prompt|confirm|eval|atob)\s*\(',
    'traversal': r'\.\.[/\\]',
    'sensitive_path': r'(?:/etc/(?:passwd|shadow|hostname)|/proc/self|boot\.ini|win\.ini|web\.config|\.htaccess)',
    'shell_operator': r'(?:&&|\|\||[;|`]|\$\(|\$\{)',
    'shell_command': r'\b(?:whoami|uname|cat|wget|curl|bash|sh|cmd|powershell|ping|nslookup|id|echo)\b',
    'template_delimiter': r'(?:\{\{|\}\}|\{%|%\}|\$\{|<%|%>)',
    'code_function': r'\b(?:system|exec|popen|passthru|shell_exec|phpinfo|assert)\s*\(',
    'url_scheme': r'\b(?:https?|ftp|file|gopher|dict)://',
    'private_address': r'(?:\b(?:127\.(?:\d{1,3}\.){2}\d{1,3}|10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b|\blocalhost\b|\[::1\])',
    'encoded_crlf': r'%0[ad]',
}
REGEX = {name: re.compile(pattern, flags=re.IGNORECASE) for name, pattern in SIGNATURES.items()}
SIGNATURE_KEYS = tuple(SIGNATURES)

HEADER_EXCLUDED = {
    'host', 'content-length', 'content-type', 'cookie', 'accept',
    'accept-encoding', 'accept-language', 'connection', 'keep-alive',
    'date', 'cache-control', 'pragma', 'priority', 'transfer-encoding',
    'referer', 'origin',
}


def _cookie_payload(headers):
    values = []
    for name, value in headers:
        if name.lower() != 'cookie':
            continue
        for pair in value.split(';'):
            _, sep, val = pair.strip().partition('=')
            if sep:
                values.append(val)
    return '\n'.join(values)


def _header_payload(headers):
    values = []
    for name, value in headers:
        name = name.lower()
        if name in HEADER_EXCLUDED or name.startswith(('sec-fetch-', 'sec-ch-')):
            continue
        if name == 'user-agent':
            special = (REGEX['script_tag'].search(value) or
                       REGEX['event_handler'].search(value) or
                       REGEX['traversal'].search(value) or
                       REGEX['shell_operator'].search(value) or
                       REGEX['sql_union_select'].search(value) or
                       REGEX['template_delimiter'].search(value))
            if not special:
                continue
        values.append(value)
    return '\n'.join(values)


def _decode(raw, field, media):
    if field == 'query' or (field == 'body' and media == 'form'):
        return unquote_plus(raw, errors='replace')
    return unquote(raw, errors='replace')


def _features_for_field(text, field, media):
    decoded = _decode(text, field, media)
    # Handle double URL-encoding (e.g. %253C -> %3C -> <) without losing 1-pass signals.
    decoded2 = _decode(decoded, field, media) if '%' in decoded else decoded
    unique_views = tuple(dict.fromkeys((decoded, decoded2)))
    sigs = {
        name: min(max(len(pattern.findall(view)) for view in unique_views), 3)
        for name, pattern in REGEX.items()
    }
    sigs['encoded_crlf'] = min(len(REGEX['encoded_crlf'].findall(text)), 3)
    strong = sigs['shell_operator'] * int(sigs['shell_command'] > 0)
    if field in ('cookie', 'headers'):
        if not sigs['shell_command']:
            sigs['shell_operator'] = 0
        if field == 'cookie':
            for noisy in ('sql_keyword', 'sql_comment', 'html_tag', 'shell_command',
                          'template_delimiter', 'url_scheme', 'private_address'):
                sigs[noisy] = 0
        counts = {'shell_operator_and_command': min(strong, 3)}
    else:
        counts = {
            'present': int(bool(text)),
            'decode_changed': int(text != decoded),
            'pct_triplets': min(len(re.findall(r'%[0-9A-Fa-f]{2}', text)), 8),
            'double_encoded_marker': min(len(re.findall(r'%[0-9A-Fa-f]{2}', decoded)), 8),
            'shell_operator_and_command': min(strong, 3),
            'length_log': min(len(decoded), 20000) ** 0.5,
            'quote_count': min(decoded.count("'") + decoded.count('"'), 8),
            'angle_count': min(decoded.count('<') + decoded.count('>'), 8),
            'dots_count': min(decoded.count('.'), 8),
            'slash_count': min(decoded.count('/') + decoded.count('\\'), 8),
        }
    counts.update(sigs)
    return counts


def _extract_components(method, media, fields):
    features = {'method_' + m.lower(): int(method == m) for m in METHODS}
    features['method_other'] = int(method not in METHODS)
    features.update({
        'is_form_body': int(media == 'form'),
        'is_json_body': int(media == 'json'),
        'is_multipart_body': int(media == 'multipart'),
        'is_xml_body': int(media == 'xml'),
        'has_query': int(bool(fields['query'])),
        'has_body': int(bool(fields['body'])),
        'path_depth': min(sum(bool(p) for p in fields['path'].split('/')), 12),
        'query_parameter_count': min(len(re.findall(r'(?:^|[&;])[^=&;]+=', fields['query'])), 20),
    })
    all_sigs = {name: 0 for name in SIGNATURE_KEYS}
    for field in FIELDS:
        part = _features_for_field(fields[field], field, media)
        for key, value in part.items():
            features[f'{field}_{key}'] = value
        for name in SIGNATURE_KEYS:
            all_sigs[name] += part[name]
    for name in SIGNATURE_KEYS:
        features['any_' + name] = min(all_sigs[name], 5)
    features['any_shell_operator_and_command'] = min(
        sum(features[f'{f}_shell_operator_and_command'] for f in FIELDS), 5
    )
    features['any_sql_boolean_or_union'] = min(
        all_sigs['sql_boolean'] + all_sigs['sql_union_select'], 5
    )
    features['any_xss_strong'] = min(
        all_sigs['script_tag'] + all_sigs['event_handler'] + all_sigs['javascript_scheme'], 5
    )
    features['any_ssrf_url_and_private'] = int(
        all_sigs['url_scheme'] > 0 and all_sigs['private_address'] > 0
    )
    # Preserve count differences that the legacy cap of 3 erased. Include JSON
    # string escapes in an additional view; retain raw/URL views as evidence.
    semantic = {
        'xss_tag': r'<\s*(?:script|svg|img|iframe|object|embed)\b',
        'js_dom': r'\b(?:document|window|location)\s*[.\[]',
        'sql_function': r'\b(?:extractvalue|updatexml|concat|char|cast|convert|substring|sleep|benchmark)\s*\(',
        'sql_system_table': r'\b(?:information_schema|pg_catalog|sysobjects|sqlite_master)\b',
        'template_expression': r'\{\{[^{}]{1,256}\}\}|\$\{[^{}]{1,256}\}',
        'xml_entity': r'<!\s*(?:doctype|entity)\b',
        'php_tag': r'<\?(?:php|=)',
    }
    for field in FIELDS:
        raw = fields[field]
        decoded = _decode(raw, field, media)
        views = [raw, decoded, _decode(decoded, field, media)]
        if field == 'body' and media == 'json':
            try:
                views.append(json.dumps(json.loads(raw), ensure_ascii=False))
            except (ValueError, RecursionError):
                pass
        views = tuple(dict.fromkeys(views))
        for name, pattern in REGEX.items():
            # Match the legacy policy for noisy cookie indicators.
            if field == 'cookie' and name in ('sql_keyword', 'sql_comment', 'html_tag', 'shell_command', 'template_delimiter', 'url_scheme', 'private_address'):
                continue
            features[f'{field}_detail_{name}'] = math.log1p(max(len(pattern.findall(v)) for v in views))
        for name, pattern in semantic.items():
            features[f'{field}_detail_{name}'] = math.log1p(max(len(re.findall(pattern, v, re.I)) for v in views))
    return features


def extract_features(raw):
    """Extract the feature dictionary from a complete HTTP request."""
    parsed = parse_request(raw)
    fields = {
        'path': parsed['fields']['path'],
        'query': parsed['fields']['query'],
        'body': parsed['fields']['body'],
        'cookie': _cookie_payload(parsed['headers']),
        'headers': _header_payload(parsed['headers']),
    }
    return _extract_components(parsed['method'], parsed['media_group'], fields), parsed


def feature_columns():
    sample = 'GET / HTTP/1.1\r\nHost: localhost\r\n\r\n'
    return list(extract_features(sample)[0])


FEATURE_COLUMNS = feature_columns()


def helper_hashes():
    here = Path(__file__).resolve().parent
    files = [
        here / 'features.py',
        here / 'http_tabular_features.py',
        here / 'http_preprocessing.py',
        here / 'normalize_http_payloads.py',
    ]
    absent = [str(p) for p in files if not p.is_file()]
    if absent:
        raise FileNotFoundError('Missing required helper modules: ' + ', '.join(absent))
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
