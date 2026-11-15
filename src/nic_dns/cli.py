"""Командная строка с явным применением изменений зоны и закрытым хранением учётных данных."""
import argparse
import getpass
import ipaddress
import json
import logging
import os
import re
from pathlib import Path
import sys
import tempfile
import dns.zone
import dns.tokenizer

from nic_api import DnsApi, models

FIELDS = {
    "A": ("a",), "AAAA": ("aaaa",), "CNAME": ("cname",),
    "MX": ("preference", "exchange"), "TXT": ("txt",), "NS": ("ns",),
    "SRV": ("priority", "weight", "port", "target"), "PTR": ("ptr",),
    "DNAME": ("dname",), "HINFO": ("hardware", "os"),
    "NAPTR": ("order", "preference", "flags", "service", "regexp", "replacement"),
    "RP": ("mbox", "txt"),
}


class UserError(ValueError):
    """Локальная диагностика, которую можно показать оператору."""


def private_write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".nic-dns-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def read_json(path):
    path = Path(path)
    if path.is_symlink():
        raise UserError("Secret files must not be symlinks")
    if not path.exists():
        return {}
    if path.stat().st_mode & 0o077:
        raise UserError("Secret file permissions must be 600: " + str(path))
    with path.open(encoding="utf-8") as stream:
        return json.load(stream)


def encode_name(name):
    return name.encode("idna").decode("ascii")


def make_record(kind, name, ttl, fields):
    if ttl is not None and ttl <= 0:
        raise UserError("TTL must be positive")
    values = {}
    for field in fields:
        key, separator, value = field.partition("=")
        if not separator or key not in FIELDS[kind] or key in values:
            raise UserError("Invalid or duplicate field: " + key)
        values[key] = value
    if set(values) != set(FIELDS[kind]):
        raise UserError("Required fields: " + ", ".join(FIELDS[kind]))
    if kind in ("A", "AAAA"):
        address = ipaddress.ip_address(values[FIELDS[kind][0]])
        if address.version != (4 if kind == "A" else 6):
            raise UserError("Address family does not match record type")
    for key in ("cname", "exchange", "ns", "target", "ptr", "dname", "mbox", "replacement"):
        if key in values:
            values[key] = encode_name(values[key])
    kwargs = dict(name=encode_name(name), **values)
    if kind != "NS":
        kwargs["ttl"] = ttl
    elif ttl is not None:
        raise UserError("nic-api NSRecord does not support TTL")
    record = getattr(models, kind + "Record")(**kwargs)
    record.to_xml()
    return record


def serialize(value):
    if isinstance(value, list):
        return [serialize(item) for item in value]
    if hasattr(value, "__dict__"):
        result = {key: serialize(item) for key, item in vars(value).items()}
        if isinstance(value, models.DNSRecord) and type(value) is not models.DNSRecord:
            result["type"] = value.record_type
        return result
    return value


def parse_revision(zonefile, origin):
    def split_long_string(match):
        token = dns.tokenizer.Tokenizer(match.group()).get().unescape_to_bytes()
        if len(token.value) <= 255:
            return match.group()
        return ' '.join('"' + ''.join(f'\\{byte:03d}' for byte in token.value[offset:offset + 255]) + '"'
                        for offset in range(0, len(token.value), 255))
    lines = []
    for line in zonefile.splitlines():
        if re.search(r'\sTXT\s', line, re.I):
            line = re.sub(r'"(?:\\.|[^"\\])*"', split_long_string, line)
        lines.append(line)
    zone = dns.zone.from_text('\n'.join(lines) + '\n', origin=origin, relativize=False)
    return [dict(name=name.to_text().lower(), type=dns.rdatatype.to_text(rdataset.rdtype),
                 ttl=rdataset.ttl, rdata=record.to_text())
            for name, node in zone.nodes.items() for rdataset in node.rdatasets
            for record in rdataset]


def parser():
    p = argparse.ArgumentParser(description="NIC.RU DNS CLI; changes require commit")
    p.add_argument("--state-dir", type=Path, default=Path.home() / ".config/nic-dns-manager")
    p.add_argument("--service", default=os.getenv("NIC_SERVICE"))
    p.add_argument("--zone", default=os.getenv("NIC_ZONE"))
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("configure", help="Prompt for OAuth application credentials")
    login = sub.add_parser("login", help="Obtain token; account password is not saved")
    login.add_argument("--username")
    login.add_argument("--scope", default=".+:/dns-master/.+")
    login.add_argument("--offline", type=int, default=3600)
    for name in ("refresh", "logout", "services", "zones", "status", "revisions", "zonefile"):
        sub.add_parser(name)
    records = sub.add_parser("records")
    records.add_argument("--name")
    records.add_argument("--type", choices=list(FIELDS) + ["SOA"])
    revision = sub.add_parser("revision", help="Read a historical zone revision without restoring it")
    revision.add_argument("number", type=int)
    revision.add_argument("--json", action="store_true", help="Parse the zone file into canonical records")
    add = sub.add_parser("add")
    add.add_argument("type", choices=FIELDS)
    add.add_argument("name")
    add.add_argument("--ttl", type=int)
    add.add_argument("--field", action="append", default=[])
    add.add_argument("--allow-pending", action="store_true")
    add.add_argument("--dry-run", action="store_true")
    delete = sub.add_parser("delete")
    delete.add_argument("id", type=int)
    delete.add_argument("--allow-pending", action="store_true")
    delete.add_argument("--dry-run", action="store_true")
    for name in ("commit", "rollback"):
        command = sub.add_parser(name)
        command.add_argument("--yes", action="store_true", required=True)
    return p


def run(args):
    config_path = args.state_dir / "credentials.json"
    token_path = args.state_dir / "token.json"
    if args.command == "configure":
        client_id = input("client_id: ").strip()
        secret = getpass.getpass("client_secret: ")
        if not client_id or not secret:
            raise UserError("Both application credentials are required")
        private_write(config_path, {"client_id": client_id, "client_secret": secret})
        print("Application credentials saved locally")
        return
    if args.command == "logout":
        token_path.unlink(missing_ok=True)
        print("Local token removed (server token is not revoked)")
        return
    record = None
    if args.command == "add":
        record = make_record(args.type, args.name, args.ttl, args.field)
    if args.command == "delete" and args.id <= 0:
        raise UserError("Record ID must be positive")
    zone_commands = {"status", "records", "add", "delete", "commit", "rollback", "zonefile", "revisions", "revision"}
    if args.command in zone_commands and (not args.service or not args.zone):
        raise UserError("Specify --service and --zone (or NIC_SERVICE / NIC_ZONE)")
    if args.command == "add" and args.dry_run:
        print(json.dumps(serialize(record), ensure_ascii=False, indent=2))
        return
    config = read_json(config_path)
    client_id = os.getenv("NIC_CLIENT_ID") or config.get("client_id")
    secret = os.getenv("NIC_CLIENT_SECRET") or config.get("client_secret")
    if not client_id or not secret:
        raise UserError("Run configure or set NIC_CLIENT_ID and NIC_CLIENT_SECRET")
    token = read_json(token_path)
    if args.command not in ("login",) and not token:
        raise UserError("Run login first")
    api = DnsApi(client_id, secret, token=token or None,
                 token_updater_clb=lambda value: private_write(token_path, value),
                 scope=getattr(args, "scope", ".+:/dns-master/.+"),
                 offline=getattr(args, "offline", 3600))
    api.default_service = args.service
    api.default_zone = encode_name(args.zone) if args.zone else None
    # В nic-api нет параметра тайм-аута; ограничиваем каждый запрос OAuth-сессии.
    original_request = api._session.request
    def bounded_request(*positional, **kwargs):
        kwargs.setdefault("timeout", (10, 60))
        return original_request(*positional, **kwargs)
    api._session.request = bounded_request
    command = args.command
    if command == "login":
        api.get_token(args.username or input("NIC.RU account login: ").strip(), getpass.getpass("Account password: "))
        print("Token obtained and saved locally")
    elif command == "refresh":
        if not token.get("refresh_token"):
            raise UserError("No refresh token; run login with --offline 3600")
        api.refresh_token(token["refresh_token"])
        print("Token refreshed")
    elif command in ("services", "zones", "revisions", "records", "status"):
        if command == "status":
            result = next((z for z in api.zones() if z.name == api.default_zone), None)
            if result is None:
                raise UserError("Zone not found in service")
        else:
            if command == "records":
                zone = next((z for z in api.zones() if z.name == api.default_zone), None)
                if zone is None or zone.has_changes:
                    raise UserError("Published records unavailable: zone missing or has pending changes")
            result = getattr(api, "list_revisions" if command == "revisions" else command)()
        if command == "records":
            result = [r for r in result if (not args.name or r.name == encode_name(args.name))
                      and (not args.type or r.record_type == args.type)]
            zone = next((z for z in api.zones() if z.name == api.default_zone), None)
            if zone is None or zone.has_changes:
                raise UserError("Zone changed during collection; snapshot rejected")
        print(json.dumps(serialize(result), ensure_ascii=False, indent=2))
    elif command == "revision":
        if args.number <= 0:
            raise UserError("Revision number must be positive")
        zonefile = api.get_revision(args.number)
        if args.json:
            records = parse_revision(zonefile, api.default_zone)
            print(json.dumps(dict(zone=api.default_zone, revision=args.number, records=records),
                             ensure_ascii=False, indent=2))
        else:
            print(zonefile, end="")
    elif command == "zonefile":
        print(api.zonefile(), end="")
    elif command in ("commit", "rollback"):
        getattr(api, command)()
        print(command + " completed for " + api.default_zone)
    else:
        zone = next((z for z in api.zones() if z.name == api.default_zone), None)
        if zone is None:
            raise UserError("Zone not found in service")
        if zone.has_changes and not args.allow_pending:
            raise UserError("Zone has pending changes; inspect status or explicitly use --allow-pending")
        if command == "add":
            result = api.add_record(record)
            print(json.dumps(serialize(result), ensure_ascii=False, indent=2))
        else:
            selected = next((r for r in api.records() if r.id == args.id), None)
            if selected is None:
                raise UserError("Record ID not found in selected zone")
            if args.dry_run:
                print(json.dumps(serialize(selected), ensure_ascii=False, indent=2))
                return
            api.delete_record(args.id)
            print("Record deleted from draft")
        print("Pending changes saved; run commit --yes to publish", file=sys.stderr)


def main():
    logging.disable(logging.CRITICAL)
    args = parser().parse_args()
    try:
        run(args)
    except (KeyboardInterrupt, EOFError):
        print("Cancelled", file=sys.stderr)
        return 130
    except Exception as error:
        # Исключения библиотеки могут содержать тела запросов и ответов с учётными данными.
        if isinstance(error, UserError):
            print("Error: " + str(error), file=sys.stderr)
        else:
            print("Operation failed (" + type(error).__name__ + "). Check credentials, scope and network; token contents are hidden.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
