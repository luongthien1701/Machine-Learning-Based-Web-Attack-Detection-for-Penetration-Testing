"""Request-only numeric HTTP features for RF/XGB; no fitting or label rules.

Raw and decoded views stay separate. Counts are hints, never attack verdicts.
"""
import math
import re
from collections import Counter
from functools import lru_cache
from urllib.parse import unquote, unquote_plus, urlsplit

from http_preprocessing import derive_view
from normalize_http_payloads import KNOWN_ACCEPT, KNOWN_CLIENTS

FEATURE_VERSION = 'http_tabular_v2'
PERCENT = re.compile(r'%[0-9a-fA-F]{2}')
PARAMETER_NAME = re.compile(r'(?:^|[&;])([^=&;]+)=')
PATTERNS = {
    'sql_keyword': r'\b(?:select|union|insert|update|delete|drop|from|where|having|sleep|benchmark|waitfor|information_schema)\b',
    'sql_boolean': r'\b(?:or|and)\s+(?:[\w\x27\x22]+\s*=|true\b|false\b)',
    'sql_comment': r'/\*|\*/|--',
    'script_tag': r'<\s*(?:/\s*)?script\b',
    'html_tag': r'<\s*(?:/\s*)?[a-z][a-z0-9:-]*(?:\s|/?>)',
    'event_handler': r'\bon[a-z]{3,}\s*=',
    'js_scheme': r'(?:javascript|vbscript)\s*:',
    'js_function': r'\b(?:alert|prompt|confirm|eval|atob|document\.cookie)\b',
    'traversal': r'\.\.[/\\]',
    'sensitive_path': r'(?:/etc/(?:passwd|shadow)|boot\.ini|win\.ini|/proc/self|web\.config|\.htaccess)',
    'shell_operator': r'&&|\|\||[;|`]|\$\(',
    'shell_command': r'\b(?:id|whoami|uname|cat|wget|curl|bash|sh|cmd|powershell|ping|nslookup)\b',
    'template_delimiter': r'\{\{|\}\}|\{%|%\}|\$\{|<%|%>',
    'code_function': r'\b(?:system|exec|popen|passthru|shell_exec|phpinfo|assert)\s*\(',
    'url_scheme': r'\b(?:https?|ftp|file|gopher|dict)://',
    'private_address': r'(?<!\d)(?:127(?:\.\d{1,3}){3}|10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|169\.254(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})(?!\d)|\blocalhost\b|\[::1\]',
    'encoded_crlf': r'%0[ad]',
}
# Fold once instead of making every regex scan case-insensitively. These four
# Unicode characters are the extra matches of Python's IGNORECASE ASCII ranges.
SIGNATURE_FOLD = str.maketrans({'\u0130': 'i', '\u0131': 'i', '\u017f': 's', '\u212a': 'k'})
PATTERNS = {name: re.compile(pattern) for name, pattern in PATTERNS.items()}
SYMBOLS = {'single_quote': "'", 'double_quote': '"', 'semicolon': ';',
           'pipe': '|', 'ampersand': '&', 'backtick': '`', 'dollar': '$',
           'less_than': '<', 'greater_than': '>', 'slash': '/', 'backslash': '\\',
           'dot': '.', 'equals': '=', 'percent': '%', 'left_paren': '(',
           'left_brace': '{', 'colon': ':'}
METHODS = ('GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE', 'CONNECT')
MEDIA = ('json', 'form', 'multipart', 'xml', 'text', 'other', 'missing')


def _text_features(text):
    counts = Counter(text)
    size = len(text)
    non_ascii = sum(n for char, n in counts.items() if ord(char) > 127)
    digits = sum(n for char, n in counts.items() if char.isdigit())
    spaces = sum(n for char, n in counts.items() if char.isspace())
    alphas = sum(n for char, n in counts.items() if char.isalpha())
    result = {'length': size, 'unique_chars': len(counts),
              'digit_ratio': digits / max(1, size), 'space_ratio': spaces / max(1, size),
              'non_ascii_ratio': non_ascii / max(1, size),
              'symbol_ratio': (size - digits - spaces - alphas) / max(1, size),
              'entropy': -sum((n / size) * math.log2(n / size) for n in counts.values()) if size else 0,
              'percent_triplets': len(PERCENT.findall(text)),
              'control_chars': sum(n for char, n in counts.items() if ord(char) < 32 or ord(char) == 127)}
    result.update({name + '_count': counts[char] for name, char in SYMBOLS.items()})
    folded = text.translate(SIGNATURE_FOLD).lower()
    result.update({name + '_count': sum(1 for _ in pattern.finditer(folded))
                   for name, pattern in PATTERNS.items()})
    return result


# Bound both text length and cache size. Repeated paths/empty fields are common.
_cached_text_features = lru_cache(maxsize=128)(_text_features)


def text_features(text):
    return _cached_text_features(text) if len(text) <= 65536 else _text_features(text)


def parse_request(raw, view=None):
    """Use the existing recovery policy; expose review status to caller."""
    view = derive_view(raw) if view is None else view
    if view['review']:
        raise ValueError('Request requires review: ' + ','.join(view['review']))
    head, _, body = view['analysis_request'].partition('\n\n')
    first, _, header_text = head.partition('\n')
    method, target, protocol = first.split()
    path_query = target
    if target.lower().startswith(('http://', 'https://')):
        try:
            parsed = urlsplit(target)
            path_query = (parsed.path or '/') + ('?' + parsed.query if parsed.query else '')
        except ValueError:
            pass
    path, _, query = path_query.partition('?')
    headers = []
    for line in header_text.split('\n'):
        name, sep, value = line.partition(':')
        if sep:
            headers.append((name.lower(), value.strip(' \t')))
    media = next((v.partition(';')[0].strip().lower() for k, v in headers if k == 'content-type'), '')
    if not media:
        media_group = 'missing'
    elif media == 'application/json' or media.endswith('+json'):
        media_group = 'json'
    elif media == 'application/x-www-form-urlencoded':
        media_group = 'form'
    elif media.startswith('multipart/'):
        media_group = 'multipart'
    elif media in ('application/xml', 'text/xml') or media.endswith('+xml'):
        media_group = 'xml'
    elif media.startswith('text/'):
        media_group = 'text'
    else:
        media_group = 'other'
    # Keep field identity. Omit environment identifiers and common client boilerplate.
    # Unusual UA/Accept values remain inspectable for injection signals.
    excluded = {'host', 'content-length', 'connection', 'keep-alive', 'proxy-connection',
                'accept-encoding', 'accept-language', 'date', 'cache-control', 'pragma',
                'te', 'trailer', 'transfer-encoding', 'upgrade', 'priority'}
    kept = []
    cookies = []
    for name, value in headers:
        if name == 'cookie':
            cookies.append(value)
        elif (name not in excluded and not name.startswith(('sec-fetch-', 'sec-ch-'))
              and not (name == 'user-agent' and value in KNOWN_CLIENTS)
              and not (name == 'accept' and value in KNOWN_ACCEPT)
              and name != 'content-type'):
            kept.append(name + ': ' + value)
    fields = {'path': path, 'query': query, 'body': body,
              'cookie': '\n'.join(cookies), 'headers': '\n'.join(kept)}
    return {'method': method.upper(), 'protocol': protocol, 'media_group': media_group,
            'fields': fields, 'view': view, 'headers': headers}


def extract_features(raw, view=None):
    parsed = parse_request(raw, view)
    fields, method = parsed['fields'], parsed['method']
    features = {'method_' + m.lower(): int(method == m) for m in METHODS}
    features['method_other'] = int(method not in METHODS)
    features.update({'media_' + group: int(parsed['media_group'] == group) for group in MEDIA})
    # No host/IP/time/client identity, labels, IDs, response or source-only flags.
    features['path_depth'] = sum(bool(segment) for segment in fields['path'].split('/'))
    query_names = PARAMETER_NAME.findall(fields['query'])
    features['query_parameter_count'] = len(query_names)
    features['query_duplicate_parameter_count'] = len(query_names) - len(set(query_names))
    features['form_parameter_count'] = len(PARAMETER_NAME.findall(fields['body'])) if parsed['media_group'] == 'form' else 0
    features['cookie_pair_count'] = sum('=' in item for item in fields['cookie'].split(';'))
    features['body_present'] = int(bool(fields['body']))
    for name, raw_text in fields.items():
        decoder = unquote_plus if (name == 'query' or (name == 'body' and parsed['media_group'] == 'form')) else unquote
        decoded = decoder(raw_text, errors='replace')
        features[name + '_decode_changed'] = int(raw_text != decoded)
        raw_features = text_features(raw_text)
        decoded_features = raw_features if raw_text == decoded else text_features(decoded)
        for variant, values in (('raw', raw_features), ('decoded', decoded_features)):
            features.update({f'{name}_{variant}_{key}': value for key, value in values.items()})
    return features, parsed
