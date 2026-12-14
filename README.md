# DnsHive

DNS toolkit for Active Directory assessments: locate every domain controller
through AD SRV records and abuse unsecured dynamic DNS zones (DUZDU) with
precise, reversible record operations — no LDAP authentication required.

> **Authorized testing only.** Use it only against zones and networks you own
> or are contracted to test.

## Features

- **DC discovery** (`dns find-dcs`): queries the four AD locator SRV records
  (`_ldap._tcp.dc._msdcs`, `_kerberos._tcp.dc._msdcs`,
  `_ldap._tcp.pdc._msdcs`, `_gc._tcp`), resolves A/AAAA addresses, dedupes by
  host/port, and can query a chosen DNS server with `--nameserver` (the system
  resolver otherwise), force TCP with `--tcp` for networks that block UDP/53,
  and emit `--json` for automation.
- **DUZDU** (`dns duzdu`): `check`, `get`, `add`, `delete`, `replace` against a
  zone that allows unauthenticated dynamic updates.
  - Record types: A, AAAA, CNAME, MX, TXT, NS, PTR, SRV.
  - `--ttl` for add/replace (default 300).
  - UDP first, automatic TCP retry on the TC bit, `--tcp` to force it.
  - `check` sends an empty update: `NOERROR` means the zone accepts
    unauthenticated updates; `REFUSED`/`NOTAUTH` means it is protected.
- **TSIG** (RFC 8945): sign updates with `--tsig-key`, `--tsig-secret`
  (base64), and `--tsig-alg` (`hmac-sha256`, `hmac-sha1`, `hmac-md5`);
  BADKEY/BADSIG are reported.
- **Global options**: `dns --nameserver <IP[:port]>` and `dns --domain <zone>`
  fill `--server`/`--zone` for every subcommand.
- **Bounded timeouts**: every SRV/A query has a hard timeout, so a black-holed
  resolver cannot hang the tool.

## Usage

```
dnshive dns find-dcs --domain corp.local [--nameserver 10.0.0.10] [--tcp] [--json]

dnshive dns duzdu check   --server 10.0.0.10 --zone corp.local
dnshive dns duzdu get     --server 10.0.0.10 --zone corp.local --name ws01 --type A
dnshive dns duzdu add     --server 10.0.0.10 --zone corp.local --name ws01 --value 10.0.0.66 --ttl 60
dnshive dns duzdu delete  --server 10.0.0.10 --zone corp.local --name ws01 [--value 10.0.0.66]
dnshive dns duzdu replace --server 10.0.0.10 --zone corp.local --name ws01 --value 10.0.0.99
```

Global-option form:

```powershell
.\dnshive.exe dns --nameserver 10.0.0.10 --domain corp.local duzdu add --name ws01 --value 10.0.0.66
```

TSIG-signed update:

```powershell
.\dnshive.exe dns duzdu add --server 10.0.0.10 --zone corp.local --name ws01 --value 10.0.0.66 `
  --tsig-key key.corp.local --tsig-secret <base64> --tsig-alg hmac-sha256
```

## Build

```powershell
.\build.ps1              # Windows (MSVC)
cargo build --release    # Linux / macOS
```

## Tests

```powershell
.\verify.ps1
```

Runs the unit tests, then exercises real/public DNS where reachable and a local
mock DNS server that covers: A/AAAA/TXT/MX/SRV add-get, UDP→TCP fallback on TC,
forced TCP, TSIG (unsigned → NOTAUTH/BADKEY, wrong secret → NOTAUTH/BADSIG,
correct → NOERROR), DC discovery through SRV with a chosen nameserver (LDAP 389
and Kerberos 88, A-address resolution), JSON output, global
`--nameserver`/`--domain` fallback, and TTL handling.

## Limitations

- No zone transfer (AXFR/IXFR) and no DNSSEC validation.
- No GSS-TSIG (Kerberos-authenticated dynamic updates); TSIG only.
- `find-dcs` reports what DNS knows; a DC can be firewalled from LDAP even when
  its SRV record exists.
- Internet reachability is required for the external checks; the mock checks
  always run.

## License

GPL-3.0-or-later.
