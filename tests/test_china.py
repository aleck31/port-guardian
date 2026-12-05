"""China partition: key-less credentials, targets and the generated IAM documents."""

import importlib
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import boto3
import pytest
from botocore import UNSIGNED
from botocore.stub import Stubber

from chalicelib import prefix_list_service as pls

ROLE = 'arn:aws-cn:iam::999999999999:role/port-guardian-whitelist'


@pytest.fixture
def china_env(monkeypatch):
    monkeypatch.setenv('AWS_REGION', 'ap-southeast-1')
    monkeypatch.setenv('CHINA_ROLE_ARN', ROLE)
    monkeypatch.setattr(pls, '_sts_cache', {})


def stub_sts(monkeypatch, calls):
    """Route boto3.client('sts', ...) to stubbed clients and record how each was built."""
    real = boto3.client
    expiry = datetime.now(timezone.utc) + timedelta(hours=1)

    def fake(service, region_name=None, config=None, **kw):
        client = real(service, region_name=region_name, config=config,
                      aws_access_key_id='x', aws_secret_access_key='y', aws_session_token='z')
        if service != 'sts':
            return client
        unsigned = config is not None and config.signature_version is UNSIGNED
        calls.append((region_name, unsigned))
        stub = Stubber(client)
        if region_name.startswith('cn-'):
            stub.add_response('assume_role_with_web_identity', {'Credentials': {
                'AccessKeyId': 'ASIACNEXAMPLEKEY01', 'SecretAccessKey': 's', 'SessionToken': 't', 'Expiration': expiry}},
                {'RoleArn': ROLE, 'RoleSessionName': 'port-guardian', 'WebIdentityToken': 'fake.jwt.token', 'DurationSeconds': 3600})
        else:
            stub.add_response('get_web_identity_token', {'WebIdentityToken': 'fake.jwt.token', 'Expiration': expiry},
                              {'Audience': ['sts.amazonaws.com.cn'], 'SigningAlgorithm': 'RS256', 'DurationSeconds': 300})
        stub.activate()
        return client
    monkeypatch.setattr(pls.boto3, 'client', fake)


def test_exchanges_a_jwt_for_china_credentials_without_signing(china_env, monkeypatch):
    calls = []
    stub_sts(monkeypatch, calls)
    creds = pls._china_credentials('cn-north-1')
    assert creds['AccessKeyId'] == 'ASIACNEXAMPLEKEY01'
    # token from the Lambda's own regional STS, signed; exchange at China STS, unsigned
    assert calls == [('ap-southeast-1', False), ('cn-north-1', True)]


def test_credentials_are_reused_across_china_regions(china_env, monkeypatch):
    calls = []
    stub_sts(monkeypatch, calls)
    pls._china_credentials('cn-north-1')
    pls._china_credentials('cn-northwest-1')
    assert len(calls) == 2


def test_china_targets_have_their_own_regions(monkeypatch):
    for k, v in {'PRIMARY_ACCOUNT_ID': '111', 'SECONDARY_ACCOUNT_ID': '222', 'AWS_REGION': 'ap-southeast-1',
                 'TARGET_REGIONS': 'ap-southeast-1,us-west-2', 'CHINA_ACCOUNT_ID': '999',
                 'CHINA_REGIONS': 'cn-north-1,cn-northwest-1', 'COGNITO_REGION': 'ap-southeast-1',
                 'COGNITO_USER_POOL_ID': 'p', 'COGNITO_CLIENT_ID': 'c', 'ADMIN_GROUP': 'admin'}.items():
        monkeypatch.setenv(k, v)
    targets = importlib.import_module('app')._get_targets()
    assert [t for t in targets if t[0] == '999'] == [('999', 'cn-north-1'), ('999', 'cn-northwest-1')]
    assert len(targets) == 6


@pytest.fixture
def setup_module():
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    return importlib.import_module('setup')


def test_policy_resources_use_the_partition(setup_module):
    arns = [st['Resource'] for st in setup_module.whitelist_policy('aws-cn', '999')['Statement'] if st['Resource'] != '*']
    assert arns and all(a.startswith('arn:aws-cn:ec2:*:999:') for a in arns)


def test_china_trust_accepts_only_our_issuer_audience_and_roles(setup_module):
    roles = ['arn:aws:iam::111:role/b', 'arn:aws:iam::111:role/a']
    st = setup_module.china_trust_policy('arn:aws-cn:iam::999:oidc-provider/iss.example', 'iss.example', roles)['Statement']
    assert len(st) == 1 and st[0]['Action'] == 'sts:AssumeRoleWithWebIdentity'
    assert st[0]['Condition']['StringEquals'] == {
        'iss.example:aud': 'sts.amazonaws.com.cn', 'iss.example:sub': sorted(roles)}
