import json
import logging
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

import boto3
import requests
from botocore.exceptions import ClientError, ConnectionError as BotoConnectionError
from chalice import Chalice, CognitoUserPoolAuthorizer, Cron, ForbiddenError, BadRequestError, Response

from chalicelib.prefix_list_service import (
    LIFETIME_DAYS, china_synced_at, covers, diff_entries, get_all_entries, get_ec2_client, get_ip_info,
    get_prefix_list_id, list_version, mark_china_synced, read_list,
    add_cidr_to_prefix_list, add_ip_to_prefix_list, remove_cidr_from_prefix_list, remove_expired,
    set_pin, sync_entries, update_entry,
)
from chalicelib.sg_sync_service import list_managed_sgs, reconcile_sg_rules

app = Chalice(app_name='port-guardian')
# API Gateway decides on base64 decoding from the request's first Accept type, and
# browsers lead with image/avif or image/webp, so PNG icons need the wildcard.
app.api.binary_types.append('image/*')
# Chalice defaults to ERROR; the client_ip observations below are INFO.
app.log.setLevel(logging.INFO)

# Required: setup.py writes these from config.yaml; a missing one fails the deploy.
COGNITO_USER_POOL_ARN = (
    f"arn:aws:cognito-idp:{os.environ['COGNITO_REGION']}:"
    f"{os.environ['PRIMARY_ACCOUNT_ID']}:"
    f"userpool/{os.environ['COGNITO_USER_POOL_ID']}"
)

authorizer = CognitoUserPoolAuthorizer(
    'PortGuardianAuth', provider_arns=[COGNITO_USER_POOL_ARN]
)


def _caller_groups():
    """Cognito groups of the signed-in caller.

    The REST API Cognito authorizer flattens the token's array claim into a string
    ('admin', or '[admin, ops]' for several), so accept a list or any such string.
    """
    claims = ((app.current_request.context or {}).get('authorizer') or {}).get('claims') or {}
    raw = claims.get('cognito:groups') or ''
    if isinstance(raw, list):
        return set(raw)
    return {g for g in re.split(r'[\s,\[\]]+', raw) if g}


def _can_write():
    return os.environ['ADMIN_GROUP'] in _caller_groups()


def _require_admin():
    """Whitelist and SG changes are limited to the admin group; reads are open to any user."""
    if not _can_write():
        raise ForbiddenError(f"changes require membership of the '{os.environ['ADMIN_GROUP']}' group")


def _lifetime(body):
    """lifetime_days from a request body, validated; 0 means no expiry."""
    try:
        days = int(body.get('lifetime_days', 0))
    except (TypeError, ValueError):
        days = None
    if days not in LIFETIME_DAYS:
        raise BadRequestError(f'lifetime_days must be one of {list(LIFETIME_DAYS)}')
    return days

_HTML_TEMPLATE = None


def _get_html():
    global _HTML_TEMPLATE
    if _HTML_TEMPLATE is None:
        _HTML_TEMPLATE = (Path(__file__).parent / 'chalicelib' / 'index.html').read_text()
    return _HTML_TEMPLATE


def _get_source_ip():
    return app.current_request.context.get('identity', {}).get('sourceIp', 'unknown')


def _get_targets():
    """Return list of (account_id, region) tuples from env vars.

    Primary and secondary share TARGET_REGIONS; the China account (optional) has
    its own CHINA_REGIONS, since global and China regions don't overlap.
    """
    primary = os.environ.get('PRIMARY_ACCOUNT_ID', '')
    secondary = os.environ.get('SECONDARY_ACCOUNT_ID', '')
    regions = os.environ.get('TARGET_REGIONS', '').split(',')
    targets = []
    for r in regions:
        r = r.strip()
        if r:
            targets.append((primary, r))
            targets.append((secondary, r))
    china = os.environ.get('CHINA_ACCOUNT_ID', '')
    for r in os.environ.get('CHINA_REGIONS', '').split(','):
        if china and r.strip():
            targets.append((china, r.strip()))
    return targets


# ---------------------------------------------------------------------------
# Primary list — the single source of truth for whitelist contents
# ---------------------------------------------------------------------------
# Writes happen on the primary list only, then every replica is made identical to
# it. Replaying each change on six lists independently let partial failures (and
# per-list FIFO choices) drift them apart; converging on one list repairs any
# earlier drift on the next write instead of compounding it.

def _primary_target():
    """The primary account's list in the region this Lambda runs in."""
    target = (os.environ['PRIMARY_ACCOUNT_ID'], os.environ['AWS_REGION'])
    if target not in _get_targets():
        raise RuntimeError(f'primary target {target} is not among TARGET_REGIONS')
    return target


def _open_list(account_id, region):
    ec2 = get_ec2_client(account_id, region)
    pl_id = get_prefix_list_id(ec2)
    if not pl_id:
        raise RuntimeError('prefix list not found')
    return ec2, pl_id


def _is_china(target):
    return target[0] == os.environ.get('CHINA_ACCOUNT_ID')


def _sync_replicas(desired, dry_run=False, ip=None):
    """Make every non-primary list match desired; one result dict per replica.

    China lists are only read here (dry run); writes to them are queued to china_sync.
    With ip, flags replicas where the sync would remove the caller's own access.
    """
    primary = _primary_target()
    replicas = [t for t in _get_targets() if t != primary and (dry_run or not _is_china(t))]
    china = [] if dry_run else [t for t in _get_targets() if _is_china(t)]

    def _one(target):
        account_id, region = target
        result = {'account': account_id, 'region': region}
        try:
            diff, before = sync_entries(*_open_list(account_id, region), desired, dry_run=dry_run)
        except Exception as e:
            app.log.error(f'Sync failed for {account_id}/{region}: {e}')
            return {**result, 'status': f'error: {e}'}
        changed = any(diff.values())
        # Description-only differences change nothing about access; they get tidied
        # by any sync but don't make a list "out of sync".
        access = bool(diff['add'] or diff['remove'])
        status = ('in sync' if not changed else 'synced' if not dry_run
                  else 'out of sync' if access else 'descriptions differ')
        result.update(status=status, **diff)
        # What each added or removed CIDR is, so the change can be judged before confirming.
        want = {e['Cidr']: e.get('Description', '') for e in desired}
        have = {e['Cidr']: e.get('Description', '') for e in before}
        result['descriptions'] = {**{c: have[c] for c in diff['remove']}, **{c: want[c] for c in diff['add']}}
        if ip and covers(before, ip) and not covers(desired, ip):
            result['loses_current_ip'] = True
        return result

    with ThreadPoolExecutor(max_workers=max(1, len(replicas))) as pool:
        try:
            results = list(pool.map(_one, replicas, timeout=15))
        except TimeoutError:
            results = [{'account': a, 'region': r, 'status': 'error: timeout'} for a, r in replicas]
    if china:
        try:
            _queue_china_sync()
            status = 'queued'
        except Exception as e:
            app.log.error(f'Queueing China sync failed: {e}')
            status = f'error: {e}'
        results += [{'account': a, 'region': r, 'status': status} for a, r in china]
    return results


def _write_through(mutate):
    """Run mutate(ec2, pl_id) -> (status, entries) on the primary, then sync replicas.

    If the primary write fails nothing else is touched, so a failed write can never
    leave the lists diverged; replica failures are reported per target.
    """
    account_id, region = _primary_target()
    head = {'account': account_id, 'region': region, 'primary': True}
    try:
        status, entries = mutate(*_open_list(account_id, region))
    except Exception as e:
        app.log.error(f'Primary write failed for {account_id}/{region}: {e}')
        skipped = [{'account': a, 'region': r, 'status': 'skipped: primary write failed'}
                   for a, r in _get_targets() if (a, r) != (account_id, region)]
        return [{**head, 'status': f'error: {e}'}] + skipped
    return [{**head, 'status': status}] + _sync_replicas(entries)


# ---------------------------------------------------------------------------
# GET / — HTML page
# ---------------------------------------------------------------------------

@app.route('/', methods=['GET'])
def index():
    html = _get_html()
    cognito_region = os.environ['COGNITO_REGION']
    html = (
        html
        .replace('{{COGNITO_ENDPOINT}}', f'https://cognito-idp.{cognito_region}.amazonaws.com/')
        .replace('{{COGNITO_CLIENT_ID}}', os.environ['COGNITO_CLIENT_ID'])
        .replace('{{VERSION}}', os.environ.get('APP_VERSION', 'dev'))
    )
    return Response(body=html, status_code=200, headers={'Content-Type': 'text/html'})


# ---------------------------------------------------------------------------
# PWA assets — public: install checks and the service worker fetch them unauthenticated
# ---------------------------------------------------------------------------

_PWA_DIR = Path(__file__).parent / 'chalicelib' / 'pwa'
_PWA_ASSETS = {
    # file: (content type, cache-control)
    'manifest.webmanifest': ('application/manifest+json', 'no-cache'),
    # no-cache so a new worker is picked up on the next load
    'sw.js': ('text/javascript', 'no-cache'),
    'icon.svg': ('image/svg+xml', 'max-age=86400'),
    'icon-192.png': ('image/png', 'max-age=86400'),
    'icon-512.png': ('image/png', 'max-age=86400'),
    'icon-maskable-512.png': ('image/png', 'max-age=86400'),
    'apple-touch-icon.png': ('image/png', 'max-age=86400'),
}


def _pwa_view(filename):
    content_type, cache_control = _PWA_ASSETS[filename]
    body = (_PWA_DIR / filename).read_bytes()

    def view():
        return Response(
            body=body if content_type == 'image/png' else body.decode('utf-8'),
            status_code=200,
            headers={'Content-Type': content_type, 'Cache-Control': cache_control},
        )
    return view


for _filename in _PWA_ASSETS:
    app.route(f'/{_filename}', methods=['GET'],
              name='pwa_' + re.sub(r'\W', '_', _filename))(_pwa_view(_filename))


# ---------------------------------------------------------------------------
# GET /ip — fast public IP lookup
# ---------------------------------------------------------------------------

@app.route('/ip', methods=['GET'])
def ip():
    return {'ip': _get_source_ip()}


# ---------------------------------------------------------------------------
# GET /ipinfo — detailed IP information via RDAP
# ---------------------------------------------------------------------------

@app.route('/ipinfo', methods=['GET'], authorizer=authorizer)
def ipinfo():
    return get_ip_info(_get_source_ip())


# ---------------------------------------------------------------------------
# GET /status
# ---------------------------------------------------------------------------

@app.route('/status', methods=['GET'], authorizer=authorizer)
def status():
    ip = _get_source_ip()
    # The only place the raw client IP is recorded: entry descriptions keep the IP
    # that first created a block, so they say nothing about movement *within* it.
    # /status runs on every page load, so these lines accumulate the series needed
    # to pick max_prefix_len from real data instead of guessing.
    app.log.info(f'client_ip={ip}')
    targets = _get_targets()

    def _check(target):
        account_id, region = target
        try:
            pl, entries = read_list(*_open_list(account_id, region))
        except Exception as e:
            app.log.error(f'Error checking {account_id}/{region}: {e}')
            return {'account': account_id, 'region': region, 'in_prefix_list': False, 'error': str(e)}
        return {'account': account_id, 'region': region, 'in_prefix_list': covers(entries, ip),
                'entries': entries, 'list': pl}

    with ThreadPoolExecutor(max_workers=len(targets)) as pool:
        try:
            regions = list(pool.map(_check, targets, timeout=15))
        except TimeoutError:
            app.log.error('Status check timed out')
            regions = [{'account': a, 'region': r, 'in_prefix_list': False, 'error': 'timeout'} for a, r in targets]

    primary = _primary_target()
    primary_row = next(r for r in regions if (r['account'], r['region']) == primary)
    regions = [_china_from_last_sync(r, primary_row, ip) for r in regions]
    by_target = {(r['account'], r['region']): r for r in regions}
    readable = [r for r in regions if 'error' not in r]
    primary_entries = by_target[primary].get('entries')

    # Every entry from any list, so a replica-only grant stays visible: it still
    # opens ports even though the primary no longer has it.
    entries = {}
    for r in sorted(readable, key=lambda r: (r['account'], r['region']) != primary):
        for e in r['entries']:
            row = entries.setdefault(e['Cidr'], {'cidr': e['Cidr'], 'description': e.get('Description', ''),
                                                 'lists': 0, 'in_primary': False})
            row['lists'] += 1
            row['in_primary'] |= (r['account'], r['region']) == primary

    drift = []
    if primary_entries is not None:
        for r in readable:
            if (r['account'], r['region']) == primary:
                continue
            diff = diff_entries(primary_entries, r['entries'])
            # Drift means a different set of CIDRs, i.e. different access.
            if diff['add'] or diff['remove']:
                drift.append({'account': r['account'], 'region': r['region'], **diff})

    return {
        'current_ip': ip,
        'regions': [{k: v for k, v in r.items() if k not in ('entries', 'list')} for r in regions],
        'entries': sorted(entries.values(), key=lambda e: e['cidr']),
        'list_count': len(readable),
        'primary': {'account': primary[0], 'region': primary[1], 'readable': primary_entries is not None},
        'drift': drift,
        'can_write': _can_write(),
        'lifetimes': list(LIFETIME_DAYS),
        # Entries in the primary list vs the FIFO threshold; the next add past it evicts the oldest unpinned entry.
        'capacity': {'used': None if primary_entries is None else len(primary_entries),
                     'max': int(os.environ.get('MAX_ENTRIES', '20'))},
    }


def _china_from_last_sync(row, primary_row, ip):
    """Fill in a China list this environment couldn't reach from the last China sync.

    About 3 in 10 execution environments can't connect to China at all, for their whole
    life. If the last china_sync recorded the primary's current version, every China list
    equals the primary, so its state is known without reading it.
    """
    if 'error' not in row or not _is_china((row['account'], row['region'])) or 'list' not in primary_row:
        return row
    synced = china_synced_at(primary_row['list'])
    if not synced or synced[0] != primary_row['list']['Version']:
        return row
    entries = primary_row['entries']
    return {'account': row['account'], 'region': row['region'], 'in_prefix_list': covers(entries, ip),
            'entries': entries, 'synced_at': synced[1]}


# ---------------------------------------------------------------------------
# POST /update — add the caller's IP on the primary, then sync replicas
# ---------------------------------------------------------------------------

@app.route('/update', methods=['POST'], authorizer=authorizer)
def update():
    _require_admin()
    ip = _get_source_ip()
    days = _lifetime(app.current_request.json_body or {})
    return {'ip': ip, 'results': _write_through(lambda ec2, pl_id: add_ip_to_prefix_list(ec2, pl_id, ip, days))}


# ---------------------------------------------------------------------------
# POST /sync-entries — make every replica match the primary
# ---------------------------------------------------------------------------

@app.route('/sync-entries', methods=['POST'], authorizer=authorizer)
def sync_entries_route():
    dry_run = bool((app.current_request.json_body or {}).get('dry_run'))
    if not dry_run:
        _require_admin()
    account_id, region = _primary_target()
    primary = {'account': account_id, 'region': region}
    try:
        desired = get_all_entries(*_open_list(account_id, region))
    except Exception as e:
        app.log.error(f'Reading primary {account_id}/{region} failed: {e}')
        return {'primary': primary, 'error': f'cannot read primary list: {e}', 'results': []}
    results = _sync_replicas(desired, dry_run=dry_run, ip=_get_source_ip())
    return {'primary': primary, 'dry_run': dry_run, 'results': results}


# ---------------------------------------------------------------------------
# GET /sgs — managed SG overview; POST /sync-sg — tag-driven reconcile
# ---------------------------------------------------------------------------

TAG_KEY = 'port-guardian'


def _fanout_sg(fn):
    """Run fn(ec2, pl_id, account, region) across all targets; collect per-target results."""
    def _one(target):
        account_id, region = target
        try:
            ec2 = get_ec2_client(account_id, region)
            pl_id = get_prefix_list_id(ec2)
            if not pl_id:
                return {'account': account_id, 'region': region, 'error': 'prefix list not found', 'sgs': []}
            return {'account': account_id, 'region': region, 'sgs': fn(ec2, pl_id)}
        except Exception as e:
            app.log.error(f'SG op failed for {account_id}/{region}: {e}')
            return {'account': account_id, 'region': region, 'error': str(e), 'sgs': []}

    with ThreadPoolExecutor(max_workers=len(_get_targets())) as pool:
        try:
            return list(pool.map(_one, _get_targets(), timeout=25))
        except TimeoutError:
            app.log.error('SG operation timed out')
            return [{'account': a, 'region': r, 'error': 'timeout', 'sgs': []} for a, r in _get_targets()]


@app.route('/sgs', methods=['GET'], authorizer=authorizer)
def sgs():
    return {'targets': _fanout_sg(lambda ec2, pl_id: list_managed_sgs(ec2, pl_id, TAG_KEY))}


@app.route('/sync-sg', methods=['POST'], authorizer=authorizer)
def sync_sg():
    body = app.current_request.json_body or {}
    allow_exit = bool(body.get('allow_exit'))
    dry_run = bool(body.get('dry_run'))
    if not dry_run:
        _require_admin()
    return {'targets': _fanout_sg(
        lambda ec2, pl_id: reconcile_sg_rules(ec2, pl_id, TAG_KEY, allow_exit=allow_exit, dry_run=dry_run)
    )}


# ---------------------------------------------------------------------------
# /entries — add, edit, pin or delete one CIDR on the primary, then sync replicas
# ---------------------------------------------------------------------------

def _cidr_from(body):
    cidr = (body.get('cidr') or '').strip()
    if not cidr:
        raise BadRequestError('cidr required')
    return cidr


@app.route('/entries', methods=['POST'], authorizer=authorizer)
def add_entry():
    """Add an arbitrary CIDR: {cidr, label, lifetime_days, pinned}."""
    _require_admin()
    body = app.current_request.json_body or {}
    cidr, days, pinned = _cidr_from(body), _lifetime(body), bool(body.get('pinned'))
    return {'cidr': cidr, 'results': _write_through(
        lambda ec2, pl_id: add_cidr_to_prefix_list(ec2, pl_id, cidr, body.get('label', ''), days, pinned))}


@app.route('/entries', methods=['DELETE'], authorizer=authorizer)
def delete_entry():
    _require_admin()
    cidr = _cidr_from(app.current_request.json_body or {})
    # A CIDR only on replicas is 'absent' on the primary; the sync still removes it.
    return {'cidr': cidr, 'results': _write_through(
        lambda ec2, pl_id: remove_cidr_from_prefix_list(ec2, pl_id, cidr))}


@app.route('/entries', methods=['PATCH'], authorizer=authorizer)
def patch_entry():
    """{cidr, pinned} toggles the pin; {cidr, label?, expires?} edits the entry.

    expires is a YYYY-MM-DD last valid day (UTC+8), or null for no expiry.
    """
    _require_admin()
    body = app.current_request.json_body or {}
    cidr = _cidr_from(body)
    if 'pinned' in body:
        pinned = bool(body['pinned'])
        return {'cidr': cidr, 'pinned': pinned, 'results': _write_through(
            lambda ec2, pl_id: set_pin(ec2, pl_id, cidr, pinned))}
    changes = {}
    if 'label' in body:
        changes['label'] = body['label'] or ''
    if 'expires' in body:
        try:
            changes['expires'] = date.fromisoformat(body['expires']) if body['expires'] else None
        except (TypeError, ValueError):
            raise BadRequestError('expires must be a YYYY-MM-DD date or null')
    if not changes:
        raise BadRequestError('nothing to change: send pinned, label or expires')
    return {'cidr': cidr, 'results': _write_through(
        lambda ec2, pl_id: update_entry(ec2, pl_id, cidr, **changes))}


# ---------------------------------------------------------------------------
# China sync — lists across the border, written by their own function
# ---------------------------------------------------------------------------
# About 3 in 10 Lambda egress IPs outside China can't connect to China endpoints,
# and an execution environment keeps its IP for life, so retrying in place can't
# help. A run that can't connect re-invokes itself and stays busy meanwhile, which
# makes Lambda start the next attempt in another environment, usually another IP.

CHINA_SYNC_ATTEMPTS = 10
# A failed environment stays busy for the rest of the chain (an attempt takes ~2 s),
# so no later attempt can reuse it; must fit in the 60 s function timeout.
CHINA_SYNC_HOLD_SECONDS = 40
# Another sync changed the list between our read and write; re-reading resolves it.
CHINA_SYNC_CONFLICTS = ('PrefixListVersionMismatch', 'IncorrectState')


def _egress_ip():
    """This environment's public IP, so the logs show each retry landed on a new one."""
    try:
        return requests.get('https://checkip.amazonaws.com', timeout=2).text.strip()
    except requests.RequestException:
        return 'unknown'


def _queue_china_sync(attempt=1):
    boto3.client('lambda').invoke(
        FunctionName=os.environ['CHINA_SYNC_FUNCTION'], InvocationType='Event',
        Payload=json.dumps({'attempt': attempt}),
    )


def _sync_china(attempt):
    """Make every China list match the primary, then record the synced version on the primary.

    Returns False when the primary changed meanwhile: a slower run can then have written
    older contents over a newer run's, so the caller must sync again.
    """
    primary_ec2, primary_pl = _open_list(*_primary_target())
    pl, desired = read_list(primary_ec2, primary_pl)
    for account_id, region in [t for t in _get_targets() if _is_china(t)]:
        diff, _ = sync_entries(*_open_list(account_id, region), desired)
        app.log.info(f'china sync {account_id}/{region} (attempt {attempt}): ' + (
            'in sync' if not any(diff.values()) else ', '.join(f'{k} {len(v)}' for k, v in diff.items() if v)))
    if list_version(primary_ec2, primary_pl) != pl['Version']:
        return False
    try:
        mark_china_synced(primary_ec2, primary_pl, pl['Version'])
    except ClientError as e:
        app.log.error(f'Recording the China sync on the primary failed: {e}')
    return True


@app.lambda_function(name='china_sync')
def china_sync(event, context):
    attempt = event.get('attempt', 1)
    try:
        if _sync_china(attempt):
            return {'status': 'synced', 'attempt': attempt}
        if attempt >= CHINA_SYNC_ATTEMPTS:
            app.log.error(f'china sync gave up after {attempt} attempts: primary kept changing')
            return {'status': 'error: gave up', 'attempt': attempt}
        app.log.info(f'china sync attempt {attempt}: primary changed during the sync, syncing again')
        _queue_china_sync(attempt + 1)
        return {'status': 'requeued', 'attempt': attempt}
    except (BotoConnectionError, ClientError) as e:
        if isinstance(e, ClientError) and e.response['Error']['Code'] not in CHINA_SYNC_CONFLICTS:
            raise
        if attempt >= CHINA_SYNC_ATTEMPTS:
            app.log.error(f'china sync gave up after {attempt} attempts: {e}')
            return {'status': 'error: gave up', 'attempt': attempt}
        app.log.warning(f'china sync attempt {attempt} from {_egress_ip()} failed, retrying in a new environment: {e}')
        _queue_china_sync(attempt + 1)
        time.sleep(CHINA_SYNC_HOLD_SECONDS)
        return {'status': 'retrying', 'attempt': attempt}


# ---------------------------------------------------------------------------
# Daily expiry sweep
# ---------------------------------------------------------------------------

# 00:05 in EXPIRY_TZ (UTC+8): the first run of a new local day removes every entry
# whose last valid day was yesterday. Runs as its own Lambda function.
@app.schedule(Cron(5, 16, '*', '*', '?', '*'), name='sweep_expired')
def sweep_expired(event):
    results = _write_through(remove_expired)
    for r in results:
        level = app.log.error if str(r['status']).startswith(('error', 'skipped')) else app.log.info
        level(f"sweep {r['account']}/{r['region']}: {r['status']}")
    return results
