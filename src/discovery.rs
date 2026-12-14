// discovery.rs — DC discovery (SRV) and DNS dynamic-update transport.

use crate::dnsmsg;
use hickory_resolver::config::{
    NameServerConfigGroup, ResolverConfig, ResolverOpts,
};
use hickory_resolver::TokioAsyncResolver;
use std::net::IpAddr;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq)]
pub struct DcInfo {
    pub fqdn: String,
    pub port: u16,
    pub ips: Vec<String>,
}

fn resolver_with(nameserver: Option<&str>, tcp: bool) -> anyhow::Result<TokioAsyncResolver> {
    let mut opts = ResolverOpts::default();
    opts.timeout = Duration::from_secs(4);
    opts.attempts = 2;
    opts.try_tcp_on_error = true;
    let (base, mut sys_opts) = if let Some(ns) = nameserver {
        let (host, port) = split_server(ns);
        let ip: IpAddr = host
            .parse()
            .map_err(|_| anyhow::anyhow!("--nameserver must be an IP address, got '{}'", host))?;
        let group = NameServerConfigGroup::from_ips_clear(&[ip], port, true);
        (ResolverConfig::from_parts(None, Vec::new(), group), opts)
    } else {
        match hickory_resolver::system_conf::read_system_conf() {
            Ok((c, o)) => (c, o),
            Err(_) => (ResolverConfig::default(), ResolverOpts::default()),
        }
    };
    sys_opts.timeout = Duration::from_secs(4);
    sys_opts.attempts = 2;
    sys_opts.try_tcp_on_error = true;
    if !tcp {
        return Ok(TokioAsyncResolver::tokio(base, sys_opts));
    }
    // Force TCP: rebuild the server list with TCP-only entries.
    let mut group = NameServerConfigGroup::new();
    for ns in base.name_servers() {
        group.push(hickory_resolver::config::NameServerConfig {
            socket_addr: ns.socket_addr,
            protocol: hickory_resolver::config::Protocol::Tcp,
            tls_dns_name: None,
            trust_negative_responses: ns.trust_negative_responses,
            bind_addr: None,
        });
    }
    let config = ResolverConfig::from_parts(None, Vec::new(), group);
    Ok(TokioAsyncResolver::tokio(config, sys_opts))
}

/// Microsoft AD DC locator SRV records worth querying.
const DC_SRV_PREFIXES: &[&str] = &[
    "_ldap._tcp.dc._msdcs",
    "_kerberos._tcp.dc._msdcs",
    "_ldap._tcp.pdc._msdcs",
    "_gc._tcp",
];

/// Find domain controllers via the AD SRV records, optionally through a
/// specific DNS server and/or over TCP (for networks that block UDP/53).
pub async fn find_dcs_with(
    domain: &str,
    nameserver: Option<&str>,
    tcp: bool,
) -> anyhow::Result<Vec<DcInfo>> {
    let resolver = resolver_with(nameserver, tcp)?;
    let domain = domain.trim_end_matches('.');
    let mut seen: std::collections::BTreeMap<(String, u16), Vec<String>> =
        std::collections::BTreeMap::new();
    for prefix in DC_SRV_PREFIXES {
        let srv_name = format!("{}.{}", prefix, domain);
        let lookup = match tokio::time::timeout(
            Duration::from_secs(4),
            resolver.srv_lookup(&srv_name),
        )
        .await
        {
            Ok(Ok(l)) => l,
            _ => continue,
        };
        for srv in lookup.iter() {
            let fqdn = srv.target().to_utf8().trim_end_matches('.').to_string();
            seen.entry((fqdn, srv.port())).or_default();
        }
    }
    let mut out = Vec::new();
    for ((fqdn, port), mut ips) in seen {
        if let Ok(Ok(ip_lookup)) = tokio::time::timeout(
            Duration::from_secs(4),
            resolver.lookup_ip(fqdn.as_str()),
        )
        .await
        {
            for ip in ip_lookup.iter() {
                let s = ip.to_string();
                if !ips.contains(&s) {
                    ips.push(s);
                }
            }
        }
        out.push(DcInfo { fqdn, port, ips });
    }
    out.sort_by(|a, b| a.fqdn.cmp(&b.fqdn).then(a.port.cmp(&b.port)));
    Ok(out)
}

pub async fn find_dcs(domain: &str) -> anyhow::Result<Vec<DcInfo>> {
    find_dcs_with(domain, None, false).await
}

fn split_server(server: &str) -> (String, u16) {
    match server.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h.to_string(), p.parse().unwrap()),
        _ => (server.to_string(), 53),
    }
}

pub fn rand_id() -> u16 {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    (n & 0xFFFF) as u16
}

/// One DNS exchange: UDP first (unless forced TCP), retry over TCP on TC.
pub async fn dns_exchange(
    server: &str,
    msg: &[u8],
    force_tcp: bool,
) -> anyhow::Result<(u8, Vec<u8>)> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (host, port) = split_server(server);
    if !force_tcp {
        let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
        sock.connect((host.as_str(), port)).await?;
        sock.send(msg).await?;
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(5), sock.recv(&mut buf)).await??;
        let resp = buf[..n].to_vec();
        if resp.len() >= 4 {
            let flags = u16::from_be_bytes([resp[2], resp[3]]);
            if flags & 0x0200 == 0 {
                return Ok(((flags & 0x000F) as u8, resp));
            }
        }
    }
    let mut stream = tokio::net::TcpStream::connect((host.as_str(), port)).await?;
    let len = (msg.len() as u16).to_be_bytes();
    stream.write_all(&len).await?;
    stream.write_all(msg).await?;
    let mut lb = [0u8; 2];
    stream.read_exact(&mut lb).await?;
    let n = u16::from_be_bytes(lb) as usize;
    let mut resp = vec![0u8; n];
    stream.read_exact(&mut resp).await?;
    let rcode = if resp.len() >= 4 { resp[3] & 0x000F } else { 0 };
    Ok((rcode, resp))
}

/// Typed DNS query used by duzdu get.
pub async fn dns_get_typed(
    server: &str,
    fqdn: &str,
    qtype: u16,
    force_tcp: bool,
) -> anyhow::Result<(Vec<dnsmsg::Rr>, Vec<u8>)> {
    let q = dnsmsg::build_query(rand_id(), fqdn, qtype);
    let (rcode, raw) = dns_exchange(server, &q, force_tcp).await?;
    let msg = dnsmsg::parse_message(&raw)
        .ok_or_else(|| anyhow::anyhow!("cannot parse DNS response"))?;
    if rcode != 0 && msg.answers.is_empty() {
        anyhow::bail!("DNS query failed: rcode {} ({})", rcode, dnsmsg::rcode_name(rcode));
    }
    let answers: Vec<dnsmsg::Rr> = msg
        .answers
        .into_iter()
        .filter(|rr| rr.rtype == qtype)
        .collect();
    Ok((answers, raw))
}