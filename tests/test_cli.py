import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from nic_api.models import ARecord, SOARecord
from nic_dns import cli


def test_private_storage(tmp_path):
    path = tmp_path / 'state' / 'token.json'
    cli.private_write(path, {'access_token': 'test-only'})
    assert path.stat().st_mode & 0o777 == 0o600
    assert cli.read_json(path)['access_token'] == 'test-only'
    path.chmod(0o644)
    with pytest.raises(ValueError, match='600'):
        cli.read_json(path)


def test_reject_symlink(tmp_path):
    target = tmp_path / 'target.json'
    cli.private_write(target, {})
    link = tmp_path / 'token.json'
    link.symlink_to(target)
    with pytest.raises(ValueError, match='symlink'):
        cli.read_json(link)


@pytest.mark.parametrize('kind,fields', [
    ('A', ['a=192.0.2.1']), ('AAAA', ['aaaa=2001:db8::1']),
    ('CNAME', ['cname=example.com.']), ('MX', ['preference=10', 'exchange=mail.example.com.']),
    ('TXT', ['txt=a=b <xml>']), ('NS', ['ns=ns.example.com.']),
    ('SRV', ['priority=10', 'weight=20', 'port=443', 'target=example.com.']),
    ('PTR', ['ptr=example.com.']), ('DNAME', ['dname=example.com.']),
    ('HINFO', ['hardware=x86', 'os=Linux']), ('RP', ['mbox=admin.example.com.', 'txt=contact.example.com.']),
    ('NAPTR', ['order=100', 'preference=10', 'flags=S', 'service=SIP+D2U', 'regexp=', 'replacement=_sip._udp.example.com.']),
])
def test_model_xml(kind, fields):
    record = cli.make_record(kind, 'www', None if kind == 'NS' else 300, fields)
    assert f'<type>{kind}</type>' in record.to_xml()


def test_record_validation():
    with pytest.raises(ValueError):
        cli.make_record('A', 'www', 300, ['a=2001:db8::1'])
    with pytest.raises(ValueError):
        cli.make_record('A', 'www', -1, ['a=192.0.2.1'])
    with pytest.raises(ValueError):
        cli.make_record('A', 'www', 300, ['a=192.0.2.1', 'a=192.0.2.2'])
    assert cli.make_record('A', 'тест', 300, ['a=192.0.2.1']).name.startswith('xn--')


@pytest.fixture
def api(tmp_path, monkeypatch):
    for name in ('NIC_CLIENT_ID', 'NIC_CLIENT_SECRET', 'NIC_SERVICE', 'NIC_ZONE'):
        monkeypatch.delenv(name, raising=False)
    cli.private_write(tmp_path / 'credentials.json', {'client_id': 'test-id', 'client_secret': 'test-secret'})
    cli.private_write(tmp_path / 'token.json', {'access_token': 'test-token'})
    fake = Mock()
    fake.services.return_value = []
    fake.zones.return_value = [SimpleNamespace(name='example.com', has_changes=False)]
    fake.records.return_value = [ARecord(name='www', id_=123, a='192.0.2.1', ttl=300)]
    fake.add_record.return_value = fake.records.return_value
    monkeypatch.setattr(cli, 'DnsApi', Mock(return_value=fake))
    return fake


def arguments(tmp_path, command):
    return cli.parser().parse_args(['--state-dir', str(tmp_path), '--service', 'svc', '--zone', 'example.com', *command])


def test_pending_blocks_write(tmp_path, api):
    api.zones.return_value[0].has_changes = True
    with pytest.raises(ValueError, match='pending'):
        cli.run(arguments(tmp_path, ['add', 'A', 'www', '--field', 'a=192.0.2.1']))
    api.add_record.assert_not_called()
    cli.run(arguments(tmp_path, ['add', 'A', 'www', '--field', 'a=192.0.2.1', '--allow-pending']))
    api.add_record.assert_called_once()
    api.commit.assert_not_called()


def test_pending_records_are_not_published_snapshots(tmp_path, api):
    api.zones.return_value[0].has_changes = True
    with pytest.raises(ValueError, match='pending'):
        cli.run(arguments(tmp_path, ['records']))
    api.records.assert_not_called()


def test_read_revision_json_does_not_restore_zone(tmp_path, api, capsys):
    api.get_revision.return_value = ('$ORIGIN example.com.\n$TTL 300\n'
        '@ IN SOA ns.example.com. hostmaster.example.com. (1 3600 600 86400 300)\n'
        '@ IN NS ns.example.com.\nwww IN A 192.0.2.1\n')
    cli.run(arguments(tmp_path, ['revision', '7', '--json']))
    payload = json.loads(capsys.readouterr().out)
    assert payload['revision'] == 7
    assert any(row['type'] == 'A' and row['rdata'] == '192.0.2.1' for row in payload['records'])
    api.get_revision.assert_called_once_with(7)
    api.set_revision.assert_not_called()
    api.commit.assert_not_called()


def test_nic_long_txt_export_preserves_all_bytes():
    value = 'x' * 400
    zonefile = ('$ORIGIN example.com.\n$TTL 300\n'
               '@ IN SOA ns.example.com. admin.example.com. (1 3600 600 86400 300)\n'
               '@ IN NS ns.example.com.\nkey IN TXT "' + value + '"\n')
    rows = cli.parse_revision(zonefile, 'example.com')
    record = next(row for row in rows if row['type'] == 'TXT')
    parsed = cli.dns.rdata.from_text('IN', 'TXT', record['rdata'])
    assert b''.join(parsed.strings) == value.encode()
    assert all(len(part) <= 255 for part in parsed.strings)


def test_delete_preview_and_missing_id(tmp_path, api, capsys):
    cli.run(arguments(tmp_path, ['delete', '123', '--dry-run']))
    assert json.loads(capsys.readouterr().out)['id'] == 123
    api.delete_record.assert_not_called()
    with pytest.raises(ValueError, match='not found'):
        cli.run(arguments(tmp_path, ['delete', '456']))
    cli.run(arguments(tmp_path, ['delete', '123']))
    api.delete_record.assert_called_once_with(123)
    api.commit.assert_not_called()


def test_add_preview_offline(tmp_path, monkeypatch):
    factory = Mock(side_effect=AssertionError('network not allowed'))
    monkeypatch.setattr(cli, 'DnsApi', factory)
    cli.run(arguments(tmp_path, ['add', 'TXT', 'www', '--field', 'txt=a=b', '--dry-run']))
    factory.assert_not_called()


def test_token_callback(tmp_path, api):
    cli.run(arguments(tmp_path, ['services']))
    callback = cli.DnsApi.call_args.kwargs['token_updater_clb']
    callback({'access_token': 'replacement-test-only'})
    assert cli.read_json(tmp_path / 'token.json')['access_token'] == 'replacement-test-only'


def test_error_does_not_print_secrets(monkeypatch, capsys):
    monkeypatch.setattr('sys.argv', ['nic-dns', 'services'])
    monkeypatch.setattr(cli, 'run', Mock(side_effect=RuntimeError('SECRET_RESPONSE')))
    assert cli.main() == 1
    assert 'SECRET_RESPONSE' not in capsys.readouterr().err


def test_value_error_response_is_hidden(monkeypatch, capsys):
    monkeypatch.setattr('sys.argv', ['nic-dns', 'services'])
    monkeypatch.setattr(cli, 'run', Mock(side_effect=ValueError('SECRET_RESPONSE')))
    assert cli.main() == 1
    assert 'SECRET_RESPONSE' not in capsys.readouterr().err


def test_commit_requires_yes():
    with pytest.raises(SystemExit):
        cli.parser().parse_args(['commit'])


def test_soa_nested_names():
    record = SOARecord(name='@', serial=1, refresh=3600, retry=600,
                       expire=86400, minimum=300,
                       mname={'name': 'ns.example.com.'},
                       rname={'name': 'admin.example.com.'})
    result = cli.serialize(record)
    assert result['type'] == 'SOA'
    assert result['mname']['name'] == 'ns.example.com.'


def test_login_and_refresh_save_without_output(tmp_path, monkeypatch, capsys):
    from nic_api import DnsApi
    monkeypatch.delenv('NIC_CLIENT_ID', raising=False)
    monkeypatch.delenv('NIC_CLIENT_SECRET', raising=False)
    cli.private_write(tmp_path / 'credentials.json', {'client_id': 'app', 'client_secret': 'test-secret'})
    session = Mock()
    token = {'access_token': 'TEST_ACCESS', 'refresh_token': 'TEST_REFRESH', 'expires_in': 3600}
    session.fetch_token.return_value = token
    session.refresh_token.return_value = token
    monkeypatch.setattr('nic_api.OAuth2Session', Mock(return_value=session))
    monkeypatch.setattr(cli.getpass, 'getpass', lambda prompt: 'TEST_PASSWORD')
    cli.run(arguments(tmp_path, ['login', '--username', 'test/NIC-D']))
    session.fetch_token.assert_called_once_with(
        token_url='https://api.nic.ru/oauth/token', username='test/NIC-D',
        password='TEST_PASSWORD', client_id='app', client_secret='test-secret', offline=3600)
    assert cli.read_json(tmp_path / 'token.json') == token
    cli.run(arguments(tmp_path, ['refresh']))
    assert session.refresh_token.call_args.kwargs['refresh_token'] == 'TEST_REFRESH'
    output = capsys.readouterr().out
    assert 'TEST_ACCESS' not in output and 'TEST_PASSWORD' not in output


def test_commit_is_explicit(tmp_path, api):
    cli.run(arguments(tmp_path, ['commit', '--yes']))
    api.commit.assert_called_once_with()
