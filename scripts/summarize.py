#!/usr/bin/env python3
"""Extract printed OpenVM span durations separately from measured CLI wall times."""
import argparse
import json
from pathlib import Path
import re

ANSI = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')
# These are inclusive printed spans. Nested durations overlap.
SPANS = ('execute_e1', 'execute_metered_cost', 'execute_metered', 'app_prove',
         'verify_app_proof', 'verify', 'verify_segments')


def spans(text):
    result = []
    for line in ANSI.sub('', text).splitlines():
        match = re.search(r'\b(' + '|'.join(SPANS) + r')\s+\[\s*(\d+(?:\.\d+)?)\s*(ns|µs|us|ms|s)\b', line)
        if match:
            name, value, unit = match.groups()
            seconds = float(value) * {'ns': 1e-9, 'µs': 1e-6, 'us': 1e-6, 'ms': 1e-3, 's': 1}[unit]
            result.append({'span': name, 'printed_duration': value + unit, 'seconds': seconds})
    return result


def summarize(folder):
    measurements = json.loads((folder / 'measurements.json').read_text())
    rows = {}
    for record in measurements['records']:
        if record.get('phase') not in ('pure', 'meter', 'prove', 'verify'):
            continue
        key = (record['mode'], record['batch'])
        row = rows.setdefault(key, {'mode': key[0], 'batch': key[1]})
        phase = record['phase']
        row[phase] = {key: value for key, value in record.items()
                      if key not in ('timing_log_lines', 'command', 'mode', 'batch', 'step', 'phase')}
        raw = (folder / record['log']).read_text()
        row[phase]['internal_spans'] = spans(raw)
        if phase == 'prove':
            row[phase]['segments'] = len(re.findall(r'\bprove_segment\s+\[', ANSI.sub('', raw)))
    result = {'schema': 1, 'note': 'Measured single samples. Internal spans are printed/rounded and inclusive; CLI wall includes IO and loading. No cycle measurements.',
              'rows': list(rows.values())}
    (folder / 'summary.json').write_text(json.dumps(result, indent=2) + '\n')
    for row in result['rows']:
        print(json.dumps(row))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folders', type=Path, nargs='+')
    args = parser.parse_args()
    for folder in args.folders:
        summarize(folder)
