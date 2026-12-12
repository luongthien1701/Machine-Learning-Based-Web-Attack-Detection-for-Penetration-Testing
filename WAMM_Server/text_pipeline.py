"""Frozen text policy shared by preparation and HTTP inference. No label rules."""
import json
import re
from urllib.parse import unquote, unquote_plus, urlsplit

from features import REGEX
from http_tabular_features import parse_request
from normalize_http_payloads import KNOWN_CLIENTS

TEXT_VERSION = 'http_masked_shared_field_ngrams_v3'
MAX_FIELD = 4096
OPAQUE = re.compile(r'\b(?:[a-f0-9]{32,}|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}|[A-Za-z0-9_-]{48,})\b', re.I)
CALLBACK = re.compile(r'\b[a-z0-9.-]+\.(?:oastify\.com|burpcollaborator\.net|interact\.sh|oast\.live)\b', re.I)
URL = re.compile(r'\bhttps?://([^/\s<>"\x27]+)', re.I)


def mask(text):
    for client in KNOWN_CLIENTS:
        text=text.replace(client.lower(),'<client>')
    def host(match):
        value = match.group(1)
        if REGEX['private_address'].search(value):
            return match.group(0)
        return match.group(0).split('://',1)[0] + '://<external_host>'
    text = CALLBACK.sub('<callback_host>', text)
    text = URL.sub(host, text)
    return OPAQUE.sub('<opaque_token>', text)


def strong(text):
    return (any(REGEX[k].search(text) for k in ('script_tag','event_handler','javascript_scheme',
            'sql_boolean','sql_union_select','traversal','code_function'))
            or re.search(r'\{\{|\{%|\$\{|<%',text)
            or ('<' in text and ('"' in text or "'" in text))
            or CALLBACK.search(text)
            or (REGEX['sql_keyword'].search(text) and '(' in text)
            or (REGEX['shell_operator'].search(text) and REGEX['shell_command'].search(text)))


def text_document(raw):
    parsed = parse_request(raw)
    units = []
    for field in ('path','query','body'):
        original = parsed['fields'][field]
        decoder = unquote_plus if field=='query' or (field=='body' and parsed['media_group']=='form') else unquote
        one = decoder(original, errors='replace')
        views = [original, one, decoder(one, errors='replace')]
        if field=='body' and parsed['media_group']=='json':
            try:
                views.append(json.dumps(json.loads(original),ensure_ascii=False))
            except (ValueError,RecursionError):
                pass
        for value in dict.fromkeys(views):
            if value:
                value = mask(value.lower())
                if len(value)>MAX_FIELD:
                    value=value[:MAX_FIELD//2]+' <truncated> '+value[-MAX_FIELD//2:]
                units.append([field,value])
    # Ordinary UA, cookies, bearer tokens and origins never enter text vocabulary.
    # Retain only fields with observable injection-like syntax, not a label verdict.
    for name,value in parsed['headers']:
        if name in ('host','content-length','content-type') or name.startswith(('sec-','x-request-id')):
            continue
        candidates = [value]
        if name == 'cookie':
            candidates = []
            for pair in value.split(';'):
                key,sep,child = pair.strip().partition('=')
                if sep:
                    # Drop ordinary cookie names/session neighbours. Preserve a
                    # syntactically malicious name as well as malicious values.
                    candidates.append(pair if strong(key) else child)
        for candidate in candidates:
            decoded = unquote(unquote(candidate,errors='replace'),errors='replace')
            if not strong(decoded):
                continue
            value = mask(decoded.lower())
            if len(value)>MAX_FIELD:
                value=value[:MAX_FIELD//2]+' <truncated> '+value[-MAX_FIELD//2:]
            units.append(['header_'+name.lower(),value])
    return json.dumps(units,ensure_ascii=False,separators=(',',':'))


def field_ngrams(document):
    for field,text in json.loads(document):
        text = re.sub(r'\s+', ' ',text)
        for size in (3,4,5):
            for start in range(max(0,len(text)-size+1)):
                gram=text[start:start+size]
                yield 'any::'+gram
                yield field+'::'+gram
