"""Shared HTTP analysis policy used by dataset preparation and serving.

Only derived analysis text is normalized. Source request strings are preserved.
"""

import json
import re
from collections import defaultdict

REQUEST_LINE_REGEX = re.compile("^([!#$%&'*+.^_`|~0-9A-Za-z-]+)\\s+(\\S+)\\s+(HTTP/\\d(?:\\.\\d)?)$", re.IGNORECASE)
HEADER_NAME = re.compile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


def reject_constant(value):
    raise ValueError('Non-standard JSON constant: ' + value)


JSON_DECODER = json.JSONDecoder(parse_constant=reject_constant)


def read_headers(lines):
    headers = []
    for line in lines:
        if not line:
            continue
        name, colon, value = line.partition(':')
        if not colon or not HEADER_NAME.fullmatch(name):
            raise ValueError('Invalid header line')
        headers.append((name.lower(), value.strip(' \t')))
    return headers


def derive_view(raw):
    """Recover only one complete JSON container surrounded by valid headers.

    The returned HTTP-like text is for analysis, never a replay-ready packet.
    Content-Length is canonicalized to UTF-8 analysis-body length for all clean
    views, removing stale capture lengths without changing the source request.
    """
    normalized = raw.replace('\r\n', '\n').replace('\r', '\n')
    head, separator, original_body = normalized.partition('\n\n')
    lines = head.split('\n')
    match = REQUEST_LINE_REGEX.fullmatch(lines[0].strip())
    flags = []
    review = []
    result = {'analysis_request': normalized, 'flags': flags, 'review': review,
              'recovered': False, 'source_body_length': len(original_body),
              'body_length': len(original_body), 'source_json_start_line': '',
              'source_json_end_line': ''}
    if not match:
        review.append('invalid_request_line')
        return result
    if not separator:
        flags.append('source_missing_header_body_separator')

    invalid = []
    for index, line in enumerate(lines[1:], 1):
        try:
            read_headers([line])
        except ValueError:
            invalid.append(index)
    body = original_body
    header_lines = lines[1:]
    if invalid:
        start = invalid[0]
        candidate = '\n'.join(lines[start:])
        if not candidate.startswith(('{', '[')):
            review.append('unresolved_header_structure')
            return result
        if original_body.strip():
            review.append('embedded_json_and_explicit_body')
            return result
        try:
            value, end = JSON_DECODER.raw_decode(candidate)
            if not isinstance(value, (dict, list)):
                raise ValueError('Not a JSON container')
            tail = candidate[end:]
            if tail and not tail.startswith('\n'):
                raise ValueError('JSON does not end at a line boundary')
            after = tail.split('\n')
            header_lines = lines[1:start] + after
            headers = read_headers(header_lines)
        except (ValueError, RecursionError):
            review.append('embedded_json_not_uniquely_recoverable')
            return result
        body = candidate[:end]
        result['recovered'] = True
        result['source_json_start_line'] = start + 1
        result['source_json_end_line'] = start + 1 + body.count('\n')
        flags.append('json_container_extracted_from_header_region')
    else:
        headers = read_headers(header_lines)

    by_name = defaultdict(list)
    for name, value in headers:
        by_name[name].append(value)
    media_values = by_name.get('content-type', [])
    if len(media_values) > 1:
        review.append('multiple_content_type_headers')
    media = media_values[0].split(';', 1)[0].strip().lower() if media_values else ''
    if result['recovered'] and not (not media or media == 'text/plain' or
                                   media == 'application/json' or media.endswith('+json')):
        review.append('recovered_json_media_type_mismatch')
    lengths = by_name.get('content-length', [])
    if len(lengths) > 1 or any(not re.fullmatch(r'[0-9]+', v) or len(v) > 12 for v in lengths):
        review.append('ambiguous_content_length')
    if 'transfer-encoding' in by_name:
        review.append('transfer_encoding_not_supported')
    observed_bytes = len(body.encode('utf-8'))
    if lengths and not any(r in review for r in ('ambiguous_content_length',)):
        declared = int(lengths[0])
        if declared != observed_bytes:
            flags.append('source_content_length_differs_from_analysis_bytes')
        if declared > 0 and not body:
            review.append('declared_body_missing')
    if not separator and match.group(1).upper() not in ('GET', 'HEAD', 'OPTIONS', 'TRACE'):
        review.append('missing_separator_on_potential_body_method')

    if not any(r in review for r in ('ambiguous_content_length', 'transfer_encoding_not_supported')):
        headers = [(name, value) for name, value in headers if name != 'content-length']
        headers.append(('content-length', str(observed_bytes)))
        flags.append('analysis_content_length_canonicalized')
    headers.sort(key=lambda pair: pair[0])
    result['analysis_request'] = (lines[0].strip() + '\n' +
                                  '\n'.join(f'{k}: {v}' for k, v in headers) + '\n\n' + body)
    result['body_length'] = len(body)
    return result
