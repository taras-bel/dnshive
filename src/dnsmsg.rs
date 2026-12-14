// dnsmsg.rs — minimal DNS message codec: queries, responses and RFC 2136
// dynamic UPDATE messages.

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_MX: u16 = 15;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;
pub const TYPE_TSIG: u16 = 250;
pub const TYPE_ANY: u16 = 255;
pub const CLASS_IN: u16 = 1;
pub const CLASS_NONE: u16 = 254;
pub const CLASS_ANY: u16 = 255;

pub fn rtype_from_name(s: &str) -> Option<u16> {
    match s.to_uppercase().as_str() {
        "A" => Some(TYPE_A),
        "NS" => Some(TYPE_NS),
        "CNAME" => Some(TYPE_CNAME),
        "SOA" => Some(TYPE_SOA),
        "PTR" => Some(TYPE_PTR),
        "MX" => Some(TYPE_MX),
        "TXT" => Some(TYPE_TXT),
        "AAAA" => Some(TYPE_AAAA),
        "SRV" => Some(TYPE_SRV),
        "ANY" => Some(TYPE_ANY),
        _ => None,
    }
}

pub fn type_name(t: u16) -> &'static str {
    match t {
        TYPE_A => "A",
        TYPE_NS => "NS",
        TYPE_CNAME => "CNAME",
        TYPE_SOA => "SOA",
        TYPE_PTR => "PTR",
        TYPE_MX => "MX",
        TYPE_TXT => "TXT",
        TYPE_AAAA => "AAAA",
        TYPE_SRV => "SRV",
        TYPE_TSIG => "TSIG",
        TYPE_ANY => "ANY",
        _ => "TYPE?",
    }
}

pub fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

pub fn parse_name(msg: &[u8], pos: &mut usize) -> Option<String> {
    let mut labels = Vec::new();
    let mut p = *pos;
    let mut jumped = false;
    let mut guard = 0;
    loop {
        guard += 1;
        if guard > 128 {
            return None;
        }
        let len = *msg.get(p)? as usize;
        if len == 0 {
            p += 1;
            break;
        }
        if len & 0xC0 == 0xC0 {
            let off = (((len & 0x3F) as usize) << 8) | *msg.get(p + 1)? as usize;
            if !jumped {
                *pos = p + 2;
                jumped = true;
            }
            p = off;
            continue;
        }
        let label = msg.get(p + 1..p + 1 + len)?;
        labels.push(String::from_utf8_lossy(label).to_string());
        p += 1 + len;
    }
    if !jumped {
        *pos = p;
    }
    Some(labels.join("."))
}

pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    m.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    m.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    m.extend_from_slice(&encode_name(name));
    m.extend_from_slice(&qtype.to_be_bytes());
    m.extend_from_slice(&CLASS_IN.to_be_bytes());
    m
}

#[derive(Debug, Clone, PartialEq)]
pub struct Rr {
    pub name: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
    /// Offset of rdata inside the source message (for compressed names).
    pub rdata_off: usize,
}

#[derive(Debug, Clone)]
pub struct Message {
    pub id: u16,
    pub flags: u16,
    pub rcode: u8,
    pub answers: Vec<Rr>,
    pub authority: Vec<Rr>,
    pub additional: Vec<Rr>,
}

fn parse_rrs(msg: &[u8], p: &mut usize, count: usize) -> Option<Vec<Rr>> {
    let mut out = Vec::new();
    for _ in 0..count {
        let name = parse_name(msg, p)?;
        if *p + 10 > msg.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([msg[*p], msg[*p + 1]]);
        let class = u16::from_be_bytes([msg[*p + 2], msg[*p + 3]]);
        let ttl = u32::from_be_bytes([msg[*p + 4], msg[*p + 5], msg[*p + 6], msg[*p + 7]]);
        let rdlen = u16::from_be_bytes([msg[*p + 8], msg[*p + 9]]) as usize;
        *p += 10;
        let rdata_off = *p;
        let rdata = msg.get(*p..*p + rdlen)?.to_vec();
        *p += rdlen;
        out.push(Rr { name, rtype, class, ttl, rdata, rdata_off });
    }
    Some(out)
}

pub fn parse_message(msg: &[u8]) -> Option<Message> {
    if msg.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([msg[0], msg[1]]);
    let flags = u16::from_be_bytes([msg[2], msg[3]]);
    let rcode = (flags & 0x000F) as u8;
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let ns = u16::from_be_bytes([msg[8], msg[9]]) as usize;
    let ar = u16::from_be_bytes([msg[10], msg[11]]) as usize;

    let mut p = 12usize;
    for _ in 0..qd {
        parse_name(msg, &mut p)?;
        p += 4;
    }
    let answers = parse_rrs(msg, &mut p, an)?;
    let authority = parse_rrs(msg, &mut p, ns)?;
    let additional = parse_rrs(msg, &mut p, ar)?;
    Some(Message { id, flags, rcode, answers, authority, additional })
}

pub fn a_addr(rdata: &[u8]) -> Option<String> {
    if rdata.len() != 4 {
        return None;
    }
    Some(format!("{}.{}.{}.{}", rdata[0], rdata[1], rdata[2], rdata[3]))
}

/// SRV rdata: priority(2) weight(2) port(2) target(name, uncompressed here).
pub fn srv_target(rdata: &[u8]) -> Option<(u16, u16, u16, String)> {
    if rdata.len() < 7 {
        return None;
    }
    let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
    let weight = u16::from_be_bytes([rdata[2], rdata[3]]);
    let port = u16::from_be_bytes([rdata[4], rdata[5]]);
    let mut labels = Vec::new();
    let mut p = 6usize;
    while p < rdata.len() {
        let len = rdata[p] as usize;
        p += 1;
        if len == 0 {
            break;
        }
        let label = rdata.get(p..p + len)?;
        labels.push(String::from_utf8_lossy(label).to_string());
        p += len;
    }
    Some((priority, weight, port, labels.join(".")))
}

#[derive(Debug, Clone, PartialEq)]
pub struct UpdateRr {
    pub name: String,
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdata: Vec<u8>,
}

pub fn update_add_a(name: &str, ip: &str) -> Option<UpdateRr> {
    let addr: std::net::Ipv4Addr = ip.parse().ok()?;
    Some(UpdateRr { name: name.to_string(), rtype: TYPE_A, class: CLASS_IN, ttl: 300, rdata: addr.octets().to_vec() })
}

/// Delete every RRset at the name (class ANY, type ANY).
pub fn update_delete_name(name: &str) -> UpdateRr {
    UpdateRr { name: name.to_string(), rtype: TYPE_ANY, class: CLASS_ANY, ttl: 0, rdata: vec![] }
}

/// Delete a specific A record (class NONE).
pub fn update_delete_a(name: &str, ip: &str) -> Option<UpdateRr> {
    let addr: std::net::Ipv4Addr = ip.parse().ok()?;
    Some(UpdateRr { name: name.to_string(), rtype: TYPE_A, class: CLASS_NONE, ttl: 0, rdata: addr.octets().to_vec() })
}

/// Build wire rdata for a record value in presentation format:
/// A/AAAA addresses, name types as domain names, MX as "<pref> <host>",
/// SRV as "<prio> <weight> <port> <target>", TXT as raw text.
pub fn build_rdata(rtype: u16, value: &str) -> Option<Vec<u8>> {
    match rtype {
        TYPE_A => {
            let a: std::net::Ipv4Addr = value.trim().parse().ok()?;
            Some(a.octets().to_vec())
        }
        TYPE_AAAA => {
            let a: std::net::Ipv6Addr = value.trim().parse().ok()?;
            Some(a.octets().to_vec())
        }
        TYPE_CNAME | TYPE_NS | TYPE_PTR => Some(encode_name(value.trim())),
        TYPE_MX => {
            let mut it = value.split_whitespace();
            let pref: u16 = it.next()?.parse().ok()?;
            let host = it.next()?;
            let mut out = pref.to_be_bytes().to_vec();
            out.extend_from_slice(&encode_name(host));
            Some(out)
        }
        TYPE_SRV => {
            let mut it = value.split_whitespace();
            let prio: u16 = it.next()?.parse().ok()?;
            let weight: u16 = it.next()?.parse().ok()?;
            let port: u16 = it.next()?.parse().ok()?;
            let target = it.next()?;
            let mut out = Vec::new();
            out.extend_from_slice(&prio.to_be_bytes());
            out.extend_from_slice(&weight.to_be_bytes());
            out.extend_from_slice(&port.to_be_bytes());
            out.extend_from_slice(&encode_name(target));
            Some(out)
        }
        TYPE_TXT => {
            let bytes = value.as_bytes();
            let mut out = Vec::new();
            if bytes.is_empty() {
                out.push(0);
                return Some(out);
            }
            for chunk in bytes.chunks(255) {
                out.push(chunk.len() as u8);
                out.extend_from_slice(chunk);
            }
            Some(out)
        }
        _ => None,
    }
}

pub fn update_add(name: &str, rtype: u16, value: &str, ttl: u32) -> Option<UpdateRr> {
    let rdata = build_rdata(rtype, value)?;
    Some(UpdateRr { name: name.to_string(), rtype, class: CLASS_IN, ttl, rdata })
}

/// Delete one RRset (value None: class ANY, empty) or one specific RR
/// (class NONE with rdata).
pub fn update_delete_rr(name: &str, rtype: u16, value: Option<&str>) -> Option<UpdateRr> {
    match value {
        None => Some(UpdateRr { name: name.to_string(), rtype, class: CLASS_ANY, ttl: 0, rdata: vec![] }),
        Some(v) => {
            let rdata = build_rdata(rtype, v)?;
            Some(UpdateRr { name: name.to_string(), rtype, class: CLASS_NONE, ttl: 0, rdata })
        }
    }
}

/// Format one RR's rdata for display (msg needed for compressed names).
pub fn format_rdata(msg: &[u8], rr: &Rr) -> String {
    match rr.rtype {
        TYPE_A => a_addr(&rr.rdata).unwrap_or_else(|| hex(&rr.rdata)),
        TYPE_AAAA => {
            if rr.rdata.len() == 16 {
                let a = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(rr.rdata.as_slice()).unwrap());
                a.to_string()
            } else {
                hex(&rr.rdata)
            }
        }
        TYPE_CNAME | TYPE_NS | TYPE_PTR => {
            let mut p = rr.rdata_off;
            parse_name(msg, &mut p).unwrap_or_else(|| hex(&rr.rdata))
        }
        TYPE_MX => {
            if rr.rdata.len() < 3 {
                return hex(&rr.rdata);
            }
            let pref = u16::from_be_bytes([rr.rdata[0], rr.rdata[1]]);
            let mut p = rr.rdata_off + 2;
            let host = parse_name(msg, &mut p).unwrap_or_default();
            format!("{} {}", pref, host)
        }
        TYPE_SRV => {
            let mut p = rr.rdata_off;
            if rr.rdata.len() < 6 {
                return hex(&rr.rdata);
            }
            let prio = u16::from_be_bytes([rr.rdata[0], rr.rdata[1]]);
            let weight = u16::from_be_bytes([rr.rdata[2], rr.rdata[3]]);
            let port = u16::from_be_bytes([rr.rdata[4], rr.rdata[5]]);
            p += 6;
            let target = parse_name(msg, &mut p).unwrap_or_default();
            format!("{} {} {} {}", prio, weight, port, target)
        }
        TYPE_TXT => {
            let mut out = String::new();
            let mut i = 0;
            while i < rr.rdata.len() {
                let ln = rr.rdata[i] as usize;
                i += 1;
                let end = (i + ln).min(rr.rdata.len());
                out.push_str(&String::from_utf8_lossy(&rr.rdata[i..end]));
                i = end;
            }
            out
        }
        _ => hex(&rr.rdata),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

/// RFC 2136 UPDATE message: zone in the question, updates in the authority
/// section (opcode 5).
pub fn build_update(id: u16, zone: &str, updates: &[UpdateRr]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&id.to_be_bytes());
    let flags: u16 = 5 << 11; // opcode UPDATE (5)
    m.extend_from_slice(&flags.to_be_bytes());
    m.extend_from_slice(&1u16.to_be_bytes()); // zone count (qdcount)
    m.extend_from_slice(&0u16.to_be_bytes()); // prerequisite count (ancount)
    m.extend_from_slice(&(updates.len() as u16).to_be_bytes()); // update count (nscount)
    m.extend_from_slice(&0u16.to_be_bytes()); // additional count

    m.extend_from_slice(&encode_name(zone));
    m.extend_from_slice(&TYPE_SOA.to_be_bytes());
    m.extend_from_slice(&CLASS_IN.to_be_bytes());

    for u in updates {
        m.extend_from_slice(&encode_name(&u.name));
        m.extend_from_slice(&u.rtype.to_be_bytes());
        m.extend_from_slice(&u.class.to_be_bytes());
        m.extend_from_slice(&u.ttl.to_be_bytes());
        m.extend_from_slice(&(u.rdata.len() as u16).to_be_bytes());
        m.extend_from_slice(&u.rdata);
    }
    m
}

// ---------------------------------------------------------------- TSIG
// RFC 8945 request signing: MAC = HMAC(alg, DNS message || TSIG variables)
// where the message is taken before the TSIG RR is appended and before
// ARCOUNT is incremented.

pub struct TsigKey {
    pub name: String,
    pub secret_b64: String,
    pub alg: String,
}

fn canonical_name(name: &str) -> Vec<u8> {
    encode_name(&name.to_lowercase())
}

fn hmac_digest(alg: &str, key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    use sha1::Digest as _;
    use sha2::Digest as _;
    match alg {
        "hmac-md5.sig-alg.reg.int" => {
            // HMAC-MD5 via bloodyad's md5 primitive
            let hashed_key: Vec<u8> = if key.len() > 64 {
                bloodyad::ntlm::md5(key).to_vec()
            } else {
                key.to_vec()
            };
            let mut k = vec![0u8; 64];
            k[..hashed_key.len()].copy_from_slice(&hashed_key);
            let mut inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
            inner.extend_from_slice(data);
            let ih = bloodyad::ntlm::md5(&inner);
            let mut outer: Vec<u8> = k.iter().map(|b| b ^ 0x5C).collect();
            outer.extend_from_slice(&ih);
            Some(bloodyad::ntlm::md5(&outer).to_vec())
        }
        "hmac-sha1" => {
            let mut k = vec![0u8; 64];
            if key.len() > 64 {
                let h = sha1::Sha1::digest(key);
                k[..20].copy_from_slice(&h);
            } else {
                k[..key.len()].copy_from_slice(key);
            }
            let mut inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
            inner.extend_from_slice(data);
            let ih = sha1::Sha1::digest(&inner);
            let mut outer: Vec<u8> = k.iter().map(|b| b ^ 0x5C).collect();
            outer.extend_from_slice(&ih);
            Some(sha1::Sha1::digest(&outer).to_vec())
        }
        "hmac-sha256" | "hmac-sha256-128" => {
            let mut k = vec![0u8; 64];
            if key.len() > 64 {
                let h = sha2::Sha256::digest(key);
                k[..32].copy_from_slice(&h);
            } else {
                k[..key.len()].copy_from_slice(key);
            }
            let mut inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
            inner.extend_from_slice(data);
            let ih = sha2::Sha256::digest(&inner);
            let mut outer: Vec<u8> = k.iter().map(|b| b ^ 0x5C).collect();
            outer.extend_from_slice(&ih);
            Some(sha2::Sha256::digest(&outer).to_vec())
        }
        _ => None,
    }
}

fn mac_trunc_len(alg: &str, full: usize) -> usize {
    match alg {
        "hmac-sha256-128" => 16,
        _ => full,
    }
}

/// Sign a request message: returns the message with ARCOUNT incremented
/// and the TSIG RR appended (last additional record).
pub fn sign_message(
    msg: &[u8],
    key: &TsigKey,
    time_signed: u64,
    fudge: u16,
) -> anyhow::Result<Vec<u8>> {
    use base64::Engine as _;
    if msg.len() < 12 {
        anyhow::bail!("message too short to sign");
    }
    let secret = base64::engine::general_purpose::STANDARD
        .decode(key.secret_b64.trim())
        .map_err(|e| anyhow::anyhow!("TSIG secret base64 decode failed: {}", e))?;
    let alg_name = canonical_name(&key.alg);
    let mut variables = Vec::new();
    variables.extend_from_slice(&canonical_name(&key.name));
    variables.extend_from_slice(&CLASS_ANY.to_be_bytes()); // CLASS ANY
    variables.extend_from_slice(&0u32.to_be_bytes()); // TTL 0
    variables.extend_from_slice(&alg_name);
    variables.extend_from_slice(&((time_signed & 0xFFFF_FFFF_FFFF) as u64).to_be_bytes()[2..]); // 48-bit time
    variables.extend_from_slice(&fudge.to_be_bytes());
    variables.extend_from_slice(&0u16.to_be_bytes()); // Error = 0
    variables.extend_from_slice(&0u16.to_be_bytes()); // Other Len = 0

    let mut mac_input = msg.to_vec();
    mac_input.extend_from_slice(&variables);
    let full_mac = hmac_digest(&key.alg, &secret, &mac_input)
        .ok_or_else(|| anyhow::anyhow!("unsupported TSIG algorithm '{}'", key.alg))?;
    let mac = &full_mac[..mac_trunc_len(&key.alg, full_mac.len())];

    let orig_id = [msg[0], msg[1]];
    let mut rdata = Vec::new();
    rdata.extend_from_slice(&alg_name);
    rdata.extend_from_slice(&((time_signed & 0xFFFF_FFFF_FFFF) as u64).to_be_bytes()[2..]);
    rdata.extend_from_slice(&fudge.to_be_bytes());
    rdata.extend_from_slice(&(mac.len() as u16).to_be_bytes());
    rdata.extend_from_slice(mac);
    rdata.extend_from_slice(&orig_id);
    rdata.extend_from_slice(&0u16.to_be_bytes()); // Error
    rdata.extend_from_slice(&0u16.to_be_bytes()); // Other Len

    let mut signed = msg.to_vec();
    // ARCOUNT += 1
    let ar = u16::from_be_bytes([signed[10], signed[11]]).wrapping_add(1);
    signed[10..12].copy_from_slice(&ar.to_be_bytes());
    signed.extend_from_slice(&encode_name(&key.name));
    signed.extend_from_slice(&TYPE_TSIG.to_be_bytes());
    signed.extend_from_slice(&CLASS_ANY.to_be_bytes());
    signed.extend_from_slice(&0u32.to_be_bytes()); // TTL
    signed.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    signed.extend_from_slice(&rdata);
    Ok(signed)
}

/// TSIG error code from a response's TSIG RR (additional section), if any.
pub fn tsig_error_of(msg: &[u8]) -> Option<u16> {
    let parsed = parse_message(msg)?;
    for rr in &parsed.additional {
        if rr.rtype != TYPE_TSIG {
            continue;
        }
        let rd = &rr.rdata;
        if rd.len() < 4 {
            return None;
        }
        let other_len = u16::from_be_bytes([rd[rd.len() - 2], rd[rd.len() - 1]]) as usize;
        let err_pos = rd.len().checked_sub(2 + other_len + 2)?;
        if err_pos + 2 <= rd.len() {
            return Some(u16::from_be_bytes([rd[err_pos], rd[err_pos + 1]]));
        }
    }
    None
}

pub fn tsig_error_name(code: u16) -> &'static str {
    match code {
        16 => "BADSIG",
        17 => "BADKEY",
        18 => "BADTIME",
        _ => "TSIG-ERROR",
    }
}

pub fn rcode_name(rcode: u8) -> &'static str {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_encoding_and_roundtrip() {
        let enc = encode_name("_ldap._tcp.dc._msdcs.TEST.LOCAL");
        assert_eq!(enc[0], 5); // "_ldap"
        assert_eq!(*enc.last().unwrap(), 0);
        // a compressed message: header + name + pointer back to offset 12
        let mut msg = vec![0u8; 12];
        msg.extend_from_slice(&encode_name("test.local"));
        msg.extend_from_slice(&[0xC0, 12]); // pointer to "test.local"
        let mut p = 12;
        assert_eq!(parse_name(&msg, &mut p).unwrap(), "test.local");
        assert_eq!(parse_name(&msg, &mut p).unwrap(), "test.local");
        assert_eq!(p, msg.len());
    }

    #[test]
    fn query_roundtrip() {
        let q = build_query(0x1234, "example.com", TYPE_A);
        let m = parse_message(&q).unwrap();
        assert_eq!(m.id, 0x1234);
        assert_eq!(m.rcode, 0);
        // flags: RD set
        assert_eq!(m.flags & 0x0100, 0x0100);
    }

    #[test]
    fn parse_a_and_srv_answers() {
        // header: id, flags (QR), qd=1, an=2
        let mut msg = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        msg.extend_from_slice(&encode_name("www.example.com"));
        msg.extend_from_slice(&[0, 1, 0, 1]);
        // answer 1: A 93.184.216.34
        msg.extend_from_slice(&[0xC0, 12]);
        msg.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        // answer 2: SRV 10 20 389 dc1.example.com
        msg.extend_from_slice(&[0xC0, 12]);
        let srv = {
            let mut r = Vec::new();
            r.extend_from_slice(&10u16.to_be_bytes());
            r.extend_from_slice(&20u16.to_be_bytes());
            r.extend_from_slice(&389u16.to_be_bytes());
            r.extend_from_slice(&encode_name("dc1.example.com"));
            r
        };
        msg.extend_from_slice(&[0, 33, 0, 1, 0, 0, 0, 60, 0, srv.len() as u8]);
        msg.extend_from_slice(&srv);

        let m = parse_message(&msg).unwrap();
        assert_eq!(m.answers.len(), 2);
        assert_eq!(a_addr(&m.answers[0].rdata).unwrap(), "93.184.216.34");
        let (prio, _, port, target) = srv_target(&m.answers[1].rdata).unwrap();
        assert_eq!(prio, 10);
        assert_eq!(port, 389);
        assert_eq!(target, "dc1.example.com");
    }

    #[test]
    fn update_message_layout() {
        let add = update_add_a("host.test.local", "10.0.0.5").unwrap();
        let del = update_delete_name("old.test.local");
        let m = build_update(7, "test.local", &[add, del]);

        let parsed = parse_message(&m).unwrap();
        assert_eq!(parsed.id, 7);
        // opcode 5 in the flags
        assert_eq!((parsed.flags >> 11) & 0xF, 5);
        // the update RRs are in the authority section
        assert_eq!(parsed.authority.len(), 2);
        assert_eq!(parsed.authority[0].rtype, TYPE_A);
        assert_eq!(a_addr(&parsed.authority[0].rdata).unwrap(), "10.0.0.5");
        assert_eq!(parsed.authority[1].class, CLASS_ANY);
        assert_eq!(parsed.authority[1].rtype, TYPE_ANY);
    }

    #[test]
    fn invalid_inputs() {
        assert!(parse_message(&[0u8; 5]).is_none());
        assert!(a_addr(&[1, 2, 3]).is_none());
        assert!(update_add_a("x", "not-an-ip").is_none());
        assert_eq!(rcode_name(5), "REFUSED");
        assert_eq!(rcode_name(9), "NOTAUTH");
    }

    #[test]
    fn tsig_sign_matches_rfc8945_construction() {
        // Expected MAC computed independently (Python hmac per RFC 8945
        // 4.3: DNS message || TSIG variables).
        let add = update_add_a("host.test.local", "10.0.0.5").unwrap();
        let msg = build_update(0x1234, "test.local", &[add]);
        let key = TsigKey {
            name: "key.test.local".into(),
            secret_b64: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".into(),
            alg: "hmac-sha256".into(),
        };
        let signed = sign_message(&msg, &key, 1_700_000_000, 300).unwrap();
        let expected_mac: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&"6705d0d3b640beb984de04a2dcfe0ed9da759e9d274a1a4a80f0ffa21f8b8d34"[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        assert!(signed.windows(32).any(|w| w == expected_mac.as_slice()));
        // ARCOUNT incremented to 1 and TSIG lands in additional
        let parsed = parse_message(&signed).unwrap();
        assert_eq!(parsed.additional.len(), 1);
        assert_eq!(parsed.additional[0].rtype, TYPE_TSIG);
        assert_eq!(tsig_error_of(&signed), Some(0));
    }

    #[test]
    fn rdata_builders() {
        assert_eq!(build_rdata(TYPE_A, "10.0.0.5").unwrap(), vec![10, 0, 0, 5]);
        assert_eq!(build_rdata(TYPE_AAAA, "::1").unwrap().len(), 16);
        let mx = build_rdata(TYPE_MX, "10 mail.test.local").unwrap();
        assert_eq!(&mx[..2], &10u16.to_be_bytes());
        let srv = build_rdata(TYPE_SRV, "0 5 389 dc1.test.local").unwrap();
        assert_eq!(&srv[..6], &[0, 0, 0, 5, 0x01, 0x85]);
        let txt = build_rdata(TYPE_TXT, "hello").unwrap();
        assert_eq!(txt, vec![5, b'h', b'e', b'l', b'l', b'o']);
        assert!(build_rdata(TYPE_A, "not-an-ip").is_none());
        assert!(build_rdata(65280, "x").is_none());
    }
}

#[cfg(test)]
mod ttl_tests {
    use super::*;

    #[test]
    fn update_add_honors_ttl() {
        let rr = update_add("host.example.com", TYPE_A, "10.0.0.5", 42).unwrap();
        assert_eq!(rr.ttl, 42);
        assert_eq!(rr.class, CLASS_IN);
        assert_eq!(rr.rtype, TYPE_A);
    }

    #[test]
    fn update_add_rejects_bad_values() {
        assert!(update_add("x.example.com", TYPE_A, "not-an-ip", 300).is_none());
        assert!(update_add("x.example.com", TYPE_MX, "broken", 300).is_none());
    }
}