use reqwest::Url;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};
use tracing::{debug, info};

const SSDP_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
const SSDP_PORT: u16 = 1900;
const NATPMP_PORT: u16 = 5351;
const PORT_LEASE_SECS: u32 = 3600;
const RENEW_INTERVAL: Duration = Duration::from_secs(1800);
const RETRY_INTERVAL: Duration = Duration::from_secs(300);

fn detect_local_ipv4() -> Option<Ipv4Addr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("1.1.1.1:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

fn gateway_candidates(local_ip: Ipv4Addr) -> Vec<Ipv4Addr> {
    let [a, b, c, host] = local_ip.octets();
    let mut out = Vec::new();
    for candidate in [1u8, 254u8] {
        if candidate != host {
            out.push(Ipv4Addr::new(a, b, c, candidate));
        }
    }
    out
}

fn build_natpmp_map_request(port: u16, is_udp: bool, lease_secs: u32) -> [u8; 12] {
    let mut pkt = [0u8; 12];
    pkt[0] = 0; // version
    pkt[1] = if is_udp { 1 } else { 2 }; // opcode: 1=UDP, 2=TCP
    pkt[4..6].copy_from_slice(&port.to_be_bytes());
    pkt[6..8].copy_from_slice(&port.to_be_bytes());
    pkt[8..12].copy_from_slice(&lease_secs.to_be_bytes());
    pkt
}

async fn map_natpmp_proto(gateway: Ipv4Addr, port: u16, is_udp: bool, lease_secs: u32) -> bool {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
        return false;
    };
    if sock
        .connect(SocketAddr::V4(SocketAddrV4::new(gateway, NATPMP_PORT)))
        .await
        .is_err()
    {
        return false;
    }
    let req = build_natpmp_map_request(port, is_udp, lease_secs);
    if sock.send(&req).await.is_err() {
        return false;
    }
    let mut res = [0u8; 16];
    let Ok(Ok(len)) = timeout(Duration::from_millis(600), sock.recv(&mut res)).await else {
        return false;
    };
    let expected_opcode = req[1] + 128;
    len >= 16 && res[0] == 0 && res[1] == expected_opcode && u16::from_be_bytes([res[2], res[3]]) == 0
}

async fn try_natpmp(local_ip: Ipv4Addr, port: u16, lease_secs: u32) -> bool {
    for gw in gateway_candidates(local_ip) {
        let tcp_ok = map_natpmp_proto(gw, port, false, lease_secs).await;
        let udp_ok = map_natpmp_proto(gw, port, true, lease_secs).await;
        if tcp_ok || udp_ok {
            debug!(
                "[Torrent] NAT-PMP mapped port {} on {} (tcp={}, udp={})",
                port, gw, tcp_ok, udp_ok
            );
            return true;
        }
    }
    false
}

fn parse_ssdp_location(packet: &str) -> Option<String> {
    for line in packet.lines() {
        let trimmed = line.trim();
        if let Some((key, val)) = trimmed.split_once(':') {
            if key.trim().eq_ignore_ascii_case("LOCATION") {
                let raw = val.trim();
                let parsed = Url::parse(raw).ok()?;
                if parsed.scheme() != "http" {
                    return None;
                }
                if let Some(url::Host::Ipv4(ip)) = parsed.host() {
                    if ip.is_private() || ip.is_link_local() {
                        return Some(raw.to_string());
                    }
                }
            }
        }
    }
    None
}

fn xml_tag_value<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    Some(rest[..end].trim())
}

fn resolve_control_url(base_url: &str, control: &str) -> Option<String> {
    if control.starts_with("http://") || control.starts_with("https://") {
        return Some(control.to_string());
    }
    let base = Url::parse(base_url).ok()?;
    base.join(control).ok().map(|u| u.to_string())
}

fn extract_upnp_service(xml: &str, location_url: &str) -> Option<(String, String)> {
    let base = xml_tag_value(xml, "URLBase").unwrap_or(location_url);
    let mut cursor = xml;
    while let Some(start) = cursor.find("<service>") {
        let block_rest = &cursor[start + "<service>".len()..];
        let Some(end) = block_rest.find("</service>") else {
            break;
        };
        let service_block = &block_rest[..end];
        if let (Some(stype), Some(control)) = (
            xml_tag_value(service_block, "serviceType"),
            xml_tag_value(service_block, "controlURL"),
        ) {
            if stype.contains("WANIPConnection:") || stype.contains("WANPPPConnection:") {
                if let Some(resolved) = resolve_control_url(base, control) {
                    return Some((stype.to_string(), resolved));
                }
            }
        }
        cursor = &block_rest[end + "</service>".len()..];
    }
    None
}

async fn send_upnp_add_mapping(
    http: &reqwest::Client,
    control_url: &str,
    service_type: &str,
    local_ip: Ipv4Addr,
    port: u16,
    protocol: &str,
    lease_secs: u32,
) -> bool {
    let body = format!(
        r#"<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
  <s:Body>
    <u:AddPortMapping xmlns:u="{service_type}">
      <NewRemoteHost></NewRemoteHost>
      <NewExternalPort>{port}</NewExternalPort>
      <NewProtocol>{protocol}</NewProtocol>
      <NewInternalPort>{port}</NewInternalPort>
      <NewInternalClient>{local_ip}</NewInternalClient>
      <NewEnabled>1</NewEnabled>
      <NewPortMappingDescription>Delulu Core</NewPortMappingDescription>
      <NewLeaseDuration>{lease_secs}</NewLeaseDuration>
    </u:AddPortMapping>
  </s:Body>
</s:Envelope>"#
    );
    let soap_action = format!("\"{}#AddPortMapping\"", service_type);
    matches!(
        http.post(control_url)
            .timeout(Duration::from_secs(3))
            .header("Content-Type", "text/xml; charset=\"utf-8\"")
            .header("SOAPAction", soap_action)
            .body(body)
            .send()
            .await,
        Ok(resp) if resp.status().is_success()
    )
}

async fn try_upnp_igd(
    http: &reqwest::Client,
    local_ip: Ipv4Addr,
    port: u16,
    lease_secs: u32,
) -> bool {
    let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(local_ip, 0)).await else {
        return false;
    };
    let multicast = SocketAddr::V4(SocketAddrV4::new(SSDP_MULTICAST_ADDR, SSDP_PORT));
    for st in [
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
    ] {
        let msg = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {st}\r\n\r\n"
        );
        let _ = sock.send_to(msg.as_bytes(), multicast).await;
    }

    let mut locations = HashSet::new();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(1500);
    let mut buf = [0u8; 2048];
    while tokio::time::Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        match timeout(remaining, sock.recv_from(&mut buf)).await {
            Ok(Ok((len, _))) => {
                if let Ok(text) = std::str::from_utf8(&buf[..len]) {
                    if let Some(loc) = parse_ssdp_location(text) {
                        locations.insert(loc);
                    }
                }
            }
            _ => break,
        }
    }

    for loc in locations {
        let Ok(resp) = http
            .get(&loc)
            .timeout(Duration::from_secs(3))
            .send()
            .await
        else {
            continue;
        };
        let Ok(xml) = resp.text().await else {
            continue;
        };
        let Some((service_type, control_url)) = extract_upnp_service(&xml, &loc) else {
            continue;
        };
        let tcp_ok = send_upnp_add_mapping(
            http,
            &control_url,
            &service_type,
            local_ip,
            port,
            "TCP",
            lease_secs,
        )
        .await;
        let udp_ok = send_upnp_add_mapping(
            http,
            &control_url,
            &service_type,
            local_ip,
            port,
            "UDP",
            lease_secs,
        )
        .await;
        if tcp_ok || udp_ok {
            debug!(
                "[Torrent] UPnP IGD mapped port {} via {} (tcp={}, udp={})",
                port, control_url, tcp_ok, udp_ok
            );
            return true;
        }
    }
    false
}

/// Runs non-blocking UPnP IGD / NAT-PMP port mapping and renewal in the background.
pub async fn run_port_mapping_loop(http: reqwest::Client, port: u16) {
    let mut logged_once = false;
    loop {
        let mut mapped = false;
        if let Some(local_ip) = detect_local_ipv4() {
            if try_upnp_igd(&http, local_ip, port, PORT_LEASE_SECS).await {
                mapped = true;
            }
            if try_natpmp(local_ip, port, PORT_LEASE_SECS).await {
                mapped = true;
            }
        }
        if mapped && !logged_once {
            info!("[Torrent] External inbound port mapping active for port {}", port);
            logged_once = true;
        }
        sleep(if mapped { RENEW_INTERVAL } else { RETRY_INTERVAL }).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_upnp_service_pairs_wan_connection_control_url() {
        let xml = r#"
<root>
  <device>
    <serviceList>
      <service>
        <serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
        <controlURL>/ctl/L3F</controlURL>
      </service>
      <service>
        <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
        <controlURL>/ctl/IPConn</controlURL>
      </service>
    </serviceList>
  </device>
</root>"#;
        let (stype, url) =
            extract_upnp_service(xml, "http://192.168.1.1:5000/rootDesc.xml").unwrap();
        assert_eq!(stype, "urn:schemas-upnp-org:service:WANIPConnection:1");
        assert_eq!(url, "http://192.168.1.1:5000/ctl/IPConn");
    }

    #[test]
    fn parse_ssdp_location_accepts_only_private_http_gateways() {
        let valid = "HTTP/1.1 200 OK\r\nLocation: http://192.168.1.1:1900/desc.xml\r\n\r\n";
        assert_eq!(
            parse_ssdp_location(valid).as_deref(),
            Some("http://192.168.1.1:1900/desc.xml")
        );
        let public = "HTTP/1.1 200 OK\r\nLOCATION: http://8.8.8.8:1900/desc.xml\r\n\r\n";
        assert!(parse_ssdp_location(public).is_none());
    }

    #[tokio::test]
    async fn natpmp_roundtrip_verifies_packet_and_response() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(addr).await.unwrap();

        tokio::spawn(async move {
            let mut req = [0u8; 16];
            let (len, peer) = server.recv_from(&mut req).await.unwrap();
            assert_eq!(len, 12);
            assert_eq!(req[0], 0);
            assert_eq!(req[1], 2); // TCP
            let mut res = [0u8; 16];
            res[0] = 0;
            res[1] = 130;
            res[8..10].copy_from_slice(&req[4..6]);
            res[10..12].copy_from_slice(&req[6..8]);
            res[12..16].copy_from_slice(&3600u32.to_be_bytes());
            server.send_to(&res, peer).await.unwrap();
        });

        let req = build_natpmp_map_request(6881, false, 3600);
        client.send(&req).await.unwrap();
        let mut res = [0u8; 16];
        let len = client.recv(&mut res).await.unwrap();
        assert_eq!(len, 16);
        assert_eq!(res[1], 130);
    }
}
