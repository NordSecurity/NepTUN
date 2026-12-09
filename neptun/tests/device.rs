// Copyright (c) 2024 Nord Security. All rights reserved.
// Copyright (c) 2019-2024 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

// This module contains some integration tests for neptun
//
// # Prerequisites
// - sudo privileges
// - Docker
//
// # Supported platforms
// - Linux
// - macOS (local only, CI lacks Docker support on Apple Silicon runners)
//
// # Running
// Executing these tests with direct `cargo test` invocation requires several additional params.
// Use xtask convenience wrapper instead:
//     cargo xtask test               # runs tests for all features, including docker-tests
//     cargo xtask test docker-tests  # runs tests from this module only
#![cfg(all(unix, feature = "device"))]

use base64::encode as base64encode;
use hex::encode;
use neptun::device::tun::TunSocket;
use neptun::device::{DeviceConfig, DeviceHandle};
use neptun::x25519::{PublicKey, StaticSecret};
use rand_core::OsRng;
use ring::rand::{SecureRandom, SystemRandom};
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, sleep};
use std::time::Duration;
use tracing::debug;

static NEXT_IFACE_IDX: AtomicUsize = AtomicUsize::new(100); // utun 100+ should be vacant during testing on CI
static NEXT_PORT: AtomicUsize = AtomicUsize::new(61111); // Use ports starting with 61111, hoping we don't run into a taken port 🤷
static NEXT_IP: AtomicUsize = AtomicUsize::new(0xc0000200); // Use 192.0.2.0/24 for those tests, we might use more than 256 addresses though, usize must be >=32 bits on all supported platforms
static NEXT_IP_V6: AtomicUsize = AtomicUsize::new(0); // Use the 2001:db8:: address space, append this atomic counter for bottom 32 bits

fn next_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(
        NEXT_IP.fetch_add(1, Ordering::Relaxed) as u32
    ))
}

fn next_ip_v6() -> IpAddr {
    let addr = 0x2001_0db8_0000_0000_0000_0000_0000_0000_u128
        + u128::from(NEXT_IP_V6.fetch_add(1, Ordering::Relaxed) as u32);

    IpAddr::V6(Ipv6Addr::from(addr))
}

fn next_port() -> u16 {
    NEXT_PORT.fetch_add(1, Ordering::Relaxed) as u16
}

/// Represents an allowed IP and cidr for a peer
struct AllowedIp {
    ip: IpAddr,
    cidr: u8,
}

/// Represents a single peer running in a container
struct Peer {
    key: StaticSecret,
    endpoint: SocketAddr,
    allowed_ips: Vec<AllowedIp>,
    container_name: Option<String>,
}

/// Represents a single WireGuard interface on local machine
struct WGHandle {
    device: DeviceHandle,
    name: String,
    addr_v4: IpAddr,
    addr_v6: IpAddr,
    started: bool,
    peers: Vec<Arc<Peer>>,
}

impl Drop for Peer {
    fn drop(&mut self) {
        if let Some(name) = &self.container_name {
            Command::new("docker")
                .args([
                    "stop", // Run docker
                    &name[5..],
                ])
                .status()
                .ok();

            std::fs::remove_file(name).ok();
            std::fs::remove_file(format!("{}.ngx", name)).ok();
        }
    }
}

impl Peer {
    /// Create a new peer with a given endpoint and a list of allowed IPs
    fn new(endpoint: SocketAddr, allowed_ips: Vec<AllowedIp>) -> Peer {
        Peer {
            key: StaticSecret::random_from_rng(OsRng),
            endpoint,
            allowed_ips,
            container_name: None,
        }
    }

    /// Creates a new configuration file that can be used by wg-quick
    fn gen_wg_conf(&self, local_key: &PublicKey, local_addr: &IpAddr, local_port: u16) -> String {
        let mut conf = String::from("[Interface]\n");
        // Each allowed ip, becomes a possible address in the config
        for ip in &self.allowed_ips {
            let _ = writeln!(conf, "Address = {}/{}", ip.ip, ip.cidr);
        }

        // The local endpoint port is the remote listen port
        let _ = writeln!(conf, "ListenPort = {}", self.endpoint.port());
        // HACK: this should consume the key so it can't be reused instead of cloning and serializing
        let _ = writeln!(conf, "PrivateKey = {}", base64encode(self.key.to_bytes()));

        // We are the peer
        let _ = writeln!(conf, "[Peer]");
        let _ = writeln!(conf, "PublicKey = {}", base64encode(local_key.as_bytes()));
        let _ = writeln!(conf, "AllowedIPs = {}", local_addr);
        let _ = write!(conf, "Endpoint = 127.0.0.1:{}", local_port);

        conf
    }

    /// Create a simple nginx config, that will respond with the peer public key
    fn gen_nginx_conf(&self) -> String {
        format!(
            "server {{\n\
                 listen 80;\n\
                 listen [::]:80;\n\
                 location / {{\n\
                 return 200 '{}';\n\
                 }}\n\
                 }}",
            encode(PublicKey::from(&self.key).as_bytes())
        )
    }

    fn start_in_container(&mut self, local_key: &PublicKey, local_addr: &IpAddr, local_port: u16) {
        let peer_config = self.gen_wg_conf(local_key, local_addr, local_port);
        let peer_config_file = temp_path();
        std::fs::write(&peer_config_file, peer_config).unwrap();
        let nginx_config = self.gen_nginx_conf();
        let nginx_config_file = format!("{}.ngx", peer_config_file);
        std::fs::write(&nginx_config_file, nginx_config).unwrap();

        Command::new("docker")
            .args([
                "run",                 // Run docker
                "-d",                  // In detached mode
                "--cap-add=NET_ADMIN", // Grant permissions to open a tunnel
                "--device=/dev/net/tun",
                "--sysctl", // Enable ipv6
                "net.ipv6.conf.all.disable_ipv6=0",
                "--sysctl",
                "net.ipv6.conf.default.disable_ipv6=0",
                "-p", // Open port for the endpoint
                &format!("{0}:{0}/udp", self.endpoint.port()),
                "-v", // Map the generated WireGuard config file
                &format!("{}:/wireguard/wg.conf", peer_config_file),
                "-v", // Map the nginx config file
                &format!("{}:/etc/nginx/conf.d/default.conf", nginx_config_file),
                "--rm", // Cleanup
                "--name",
                &peer_config_file[5..],
                "vkrasnov/wireguard-test",
            ])
            .status()
            .expect("Failed to run docker");

        self.container_name = Some(peer_config_file);
    }

    fn connect(&self) -> std::net::TcpStream {
        let http_addr = SocketAddr::new(self.allowed_ips[0].ip, 80);
        for _i in 0..5 {
            let res = std::net::TcpStream::connect(http_addr);
            if let Err(err) = res {
                println!("failed to connect: {:?}", err);
                std::thread::sleep(std::time::Duration::from_millis(100));
                continue;
            }

            return res.unwrap();
        }

        panic!("failed to connect");
    }

    fn get_request(&self) -> String {
        let mut tcp_conn = self.connect();

        write!(
            tcp_conn,
            "GET / HTTP/1.1\nHost: localhost\nAccept: */*\nConnection: close\n\n"
        )
        .unwrap();

        tcp_conn
            .set_read_timeout(Some(std::time::Duration::from_secs(60)))
            .ok();

        let mut reader = BufReader::new(tcp_conn);
        let mut line = String::new();
        let mut response = String::new();
        let mut len = 0usize;

        // Read response code
        if reader.read_line(&mut line).is_ok() && !line.starts_with("HTTP/1.1 200") {
            return response;
        }
        line.clear();

        // Read headers
        while reader.read_line(&mut line).is_ok() {
            if line.trim() == "" {
                break;
            }

            {
                let parsed_line: Vec<&str> = line.split(':').collect();
                if parsed_line.len() < 2 {
                    return response;
                }

                let (key, val) = (parsed_line[0], parsed_line[1]);
                if key.to_lowercase() == "content-length" {
                    len = match val.trim().parse() {
                        Err(_) => return response,
                        Ok(len) => len,
                    };
                }
            }
            line.clear();
        }

        // Read body
        let mut buf = [0u8; 256];
        while len > 0 {
            let to_read = len.min(buf.len());
            if reader.read_exact(&mut buf[..to_read]).is_err() {
                return response;
            }
            response.push_str(&String::from_utf8_lossy(&buf[..to_read]));
            len -= to_read;
        }

        response
    }
}

impl WGHandle {
    /// Create a new interface for the tunnel with the given address
    fn init(addr_v4: IpAddr, addr_v6: IpAddr) -> WGHandle {
        WGHandle::init_with_config(
            addr_v4,
            addr_v6,
            DeviceConfig {
                use_connected_socket: true,
                open_uapi_socket: true,
                protect: Arc::new(neptun::device::MakeExternalNeptunNoop),
                firewall_process_inbound_callback: None,
                firewall_process_outbound_callback: None,
                skt_buffer_size: None,
            },
        )
    }

    /// Create a new interface for the tunnel with the given address
    fn init_with_config(addr_v4: IpAddr, addr_v6: IpAddr, config: DeviceConfig) -> WGHandle {
        // Generate a new name, utun100+ should work on macOS and Linux
        let name = format!("utun{}", NEXT_IFACE_IDX.fetch_add(1, Ordering::Relaxed));
        debug!("Init with config, tun name: {name}");
        let device = DeviceHandle::new(&name, config).unwrap();
        WGHandle {
            device,
            name,
            addr_v4,
            addr_v6,
            started: false,
            peers: vec![],
        }
    }

    /// Starts the tunnel
    fn start(&mut self) {
        configure_utun(&self.name, self.addr_v4, self.addr_v6, &self.peers);
        self.started = true;
    }

    fn wg_uapi_device_cmd(&self, cmd: &str) -> String {
        self.device.send_uapi_cmd(cmd)
    }

    fn wg_uapi_socket_cmd(&self, cmd: &str) -> String {
        let path = format!("/var/run/wireguard/{}.sock", self.name);
        let mut socket = UnixStream::connect(path).unwrap();
        socket.write(cmd.as_bytes()).unwrap();
        socket.shutdown(std::net::Shutdown::Write).unwrap();

        let mut ret = String::new();
        socket.read_to_string(&mut ret).unwrap();
        ret
    }

    /// Issue a get command on the interface
    fn wg_get(&self) -> String {
        self.wg_uapi_socket_cmd("get=1\n\n")
    }

    /// Issue a set command on the interface
    fn wg_set(&self, setting: &str) -> String {
        self.wg_uapi_socket_cmd(&format!("set=1\n{}\n\n", setting))
    }

    /// Assign a listen_port to the interface
    fn wg_set_port(&self, port: u16) -> String {
        self.wg_set(&format!("listen_port={}", port))
    }

    /// Assign a private_key to the interface
    fn wg_set_key(&self, key: StaticSecret) -> String {
        self.wg_set(&format!("private_key={}", encode(key.to_bytes())))
    }

    /// Assign a peer to the interface (with public_key, endpoint and a series of nallowed_ip)
    fn wg_set_peer(&self, key: &PublicKey, ep: &SocketAddr, allowed_ips: &[AllowedIp]) -> String {
        let mut req = format!("public_key={}\nendpoint={}", encode(key.as_bytes()), ep);
        for AllowedIp { ip, cidr } in allowed_ips {
            let _ = write!(req, "\nallowed_ip={}/{}", ip, cidr);
        }

        self.wg_set(&req)
    }

    /// Set a peer's supported ciphers, adding the peer if it doesn't exist yet
    fn wg_set_peer_ciphers(&self, key: &PublicKey, ciphers: Option<&str>) -> String {
        let mut cmd = format!("public_key={}", encode(key.as_bytes()));
        if let Some(ciphers) = ciphers {
            let _ = write!(cmd, "\nsupported_ciphers={ciphers}");
        }
        self.wg_set(&cmd)
    }

    /// Add a new known peer
    fn add_peer(&mut self, peer: Arc<Peer>) {
        self.wg_set_peer(
            &PublicKey::from(&peer.key),
            &peer.endpoint,
            &peer.allowed_ips,
        );
        self.peers.push(peer);
    }
}

/// Create a new filename in the /tmp dir
fn temp_path() -> String {
    let mut path = String::from("/tmp/");
    let mut buf = [0u8; 32];
    SystemRandom::new().fill(&mut buf[..]).unwrap();
    path.push_str(&encode(buf));
    path
}

fn wg_with_private_key() -> WGHandle {
    let wg = WGHandle::init("192.0.2.0".parse().unwrap(), "::2".parse().unwrap());
    assert_eq!(
        wg.wg_set_key(StaticSecret::random_from_rng(OsRng)),
        "errno=0\n\n"
    );
    wg
}

fn peer_supported_ciphers<'a>(get: &'a str, key: &PublicKey) -> Option<&'a str> {
    let key = encode(key.as_bytes());
    get.split("public_key=")
        .find(|section| section.starts_with(key.as_str()))?
        .lines()
        .find_map(|line| line.strip_prefix("supported_ciphers="))
}

#[test]
/// Test if wireguard starts and creates a unix socket that we can read from
fn test_wireguard_get() {
    let wg = WGHandle::init("192.0.2.0".parse().unwrap(), "::2".parse().unwrap());
    let response = wg.wg_get();
    assert!(response.ends_with("errno=0\n\n"));
}

#[test]
/// Test that send_uapi_cmd interface works correctly
fn test_wireguard_get_on_device() {
    let wg = WGHandle::init("192.0.2.0".parse().unwrap(), "::2".parse().unwrap());
    let response = wg.wg_uapi_device_cmd("get=1\n\n");
    assert!(response.ends_with("errno=0\n\n"));
}

#[test]
#[cfg(not(target_os = "macos"))] // macOS implementation does not support UAPI command chaining within a single connection
fn test_wireguard_uapi_chaining() {
    let wg = WGHandle::init("192.0.2.0".parse().unwrap(), "::2".parse().unwrap());

    let response = wg.wg_uapi_socket_cmd("get=1\n\nget=1\n\n");
    assert_eq!(response.matches("errno=0\n\n").count(), 2);

    let response = wg.wg_uapi_socket_cmd("get=1\n\nset=1\nlisten_port=12345\n\nget=1\n\n");
    assert_eq!(response.matches("errno=0\n\n").count(), 3);
}

#[test]
fn test_wireguard_uapi_set_without_proper_ending() {
    let wg = WGHandle::init("192.0.2.0".parse().unwrap(), "::2".parse().unwrap());

    // Even though according to the uapi specification this is not a valid command
    // because the \n\n is missing, wireguard-go seems to accept it. That's why
    // we accept it too. This test tests that the last character is not being clipped
    // as it was done by the previous implementation.
    let response = wg.wg_uapi_socket_cmd("set=1\nlisten_port=12345");
    assert_eq!(response, "errno=0\n\n");
    let response = wg.wg_uapi_socket_cmd("get=1\n");
    assert_eq!(response, "listen_port=12345\nerrno=0\n\n");
}

#[test]
/// Test if wireguard starts and creates a unix socket that we can use to set settings
fn test_wireguard_set() {
    let port = next_port();
    let private_key = StaticSecret::random_from_rng(OsRng);

    let wg = WGHandle::init("192.0.2.0".parse().unwrap(), "::2".parse().unwrap());
    assert!(wg.wg_get().ends_with("errno=0\n\n"));
    assert_eq!(wg.wg_set_port(port), "errno=0\n\n");
    assert_eq!(wg.wg_set_key(private_key.clone()), "errno=0\n\n");

    // Check that the response matches what we expect
    assert_eq!(
        wg.wg_get(),
        format!(
            "private_key={}\nlisten_port={}\nerrno=0\n\n",
            encode(private_key.as_bytes()),
            port
        )
    );

    let peer_key = StaticSecret::random_from_rng(OsRng);
    let peer_pub_key = PublicKey::from(&peer_key);
    let endpoint = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(172, 0, 0, 1)), 50001);
    let allowed_ips = [
        AllowedIp {
            ip: IpAddr::V4(Ipv4Addr::new(172, 0, 0, 2)),
            cidr: 32,
        },
        AllowedIp {
            ip: IpAddr::V6(Ipv6Addr::new(0xf120, 0, 0, 2, 2, 2, 0, 0)),
            cidr: 100,
        },
    ];
    let supported_ciphers = "AEAD_CHACHA20_POLY1305";

    assert_eq!(
        wg.wg_set_peer(&peer_pub_key, &endpoint, &allowed_ips),
        "errno=0\n\n"
    );

    // Check that the response matches what we expect
    assert_eq!(
        wg.wg_get(),
        format!(
            "private_key={}\n\
                 listen_port={}\n\
                 public_key={}\n\
                 endpoint={}\n\
                 allowed_ip={}/{}\n\
                 allowed_ip={}/{}\n\
                 supported_ciphers={}\n\
                 rx_bytes=0\n\
                 tx_bytes=0\n\
                 errno=0\n\n",
            encode(private_key.as_bytes()),
            port,
            encode(peer_pub_key.as_bytes()),
            endpoint,
            allowed_ips[0].ip,
            allowed_ips[0].cidr,
            allowed_ips[1].ip,
            allowed_ips[1].cidr,
            supported_ciphers
        )
    );
}

#[test]
fn test_set_supported_ciphers_on_new_peer() {
    let wg = wg_with_private_key();
    let cases = &[
        (None, "AEAD_CHACHA20_POLY1305"),
        (
            Some("AEAD_AEGIS256"),
            "AEAD_CHACHA20_POLY1305,AEAD_AEGIS256",
        ),
        (
            Some("AEAD_AEGIS256X2,AEAD_CHACHA20_POLY1305"),
            "AEAD_CHACHA20_POLY1305,AEAD_AEGIS256X2",
        ),
        (
            Some("AEAD_AEGIS256X4,AEAD_CHACHA20_POLY1305,AEAD_AEGIS256X4"),
            "AEAD_CHACHA20_POLY1305,AEAD_AEGIS256X4",
        ),
    ];

    for &(ciphers, expected) in cases {
        let peer = PublicKey::from(&StaticSecret::random_from_rng(OsRng));
        assert_eq!(wg.wg_set_peer_ciphers(&peer, ciphers), "errno=0\n\n");
        assert_eq!(peer_supported_ciphers(&wg.wg_get(), &peer), Some(expected));
    }
}

#[test]
fn test_set_invalid_supported_ciphers_is_rejected() {
    let wg = wg_with_private_key();
    let peer = PublicKey::from(&StaticSecret::random_from_rng(OsRng));
    let initial = "AEAD_CHACHA20_POLY1305,AEAD_AEGIS256";
    assert_eq!(wg.wg_set_peer_ciphers(&peer, Some(initial)), "errno=0\n\n");

    let invalid = [
        "",
        "UNSUPPORTED_CIPHER",
        "AEAD_AEGIS256X2 ,AEAD_CHACHA20_POLY1305", // whitespace is not allowed
        "AEAD_AEGIS256X2,AEAD_CHACHA20_POLY1305,UNSUPPORTED_CIPHER",
    ];

    for ciphers in invalid {
        assert_eq!(
            wg.wg_set_peer_ciphers(&peer, Some(ciphers)),
            format!("errno={}\n\n", nix::errno::Errno::EINVAL as i32)
        );
        // supported ciphers on the peer has not changed from the initial values
        assert_eq!(peer_supported_ciphers(&wg.wg_get(), &peer), Some(initial));
    }
}

#[test]
fn test_update_supported_ciphers_replace_existing() {
    let wg = wg_with_private_key();
    let peer = PublicKey::from(&StaticSecret::random_from_rng(OsRng));

    // initialize ciphers on the peer
    let initial = "AEAD_CHACHA20_POLY1305,AEAD_AEGIS256,AEAD_AEGIS256X2";
    assert_eq!(wg.wg_set_peer_ciphers(&peer, Some(initial)), "errno=0\n\n");
    assert_eq!(peer_supported_ciphers(&wg.wg_get(), &peer), Some(initial));

    // update supported_ciphers
    let updated = "AEAD_CHACHA20_POLY1305";
    assert_eq!(wg.wg_set_peer_ciphers(&peer, Some(updated)), "errno=0\n\n");
    assert_eq!(peer_supported_ciphers(&wg.wg_get(), &peer), Some(updated));
}

#[test]
fn test_set_without_supported_ciphers_keeps_existing() {
    let wg = wg_with_private_key();
    let peer = PublicKey::from(&StaticSecret::random_from_rng(OsRng));

    // initialize ciphers on the peer
    let initial = "AEAD_CHACHA20_POLY1305,AEAD_AEGIS256,AEAD_AEGIS256X2";
    assert_eq!(wg.wg_set_peer_ciphers(&peer, Some(initial)), "errno=0\n\n");
    assert_eq!(peer_supported_ciphers(&wg.wg_get(), &peer), Some(initial));

    // no supported_ciphers is sent on update
    assert_eq!(wg.wg_set_peer_ciphers(&peer, None), "errno=0\n\n");
    assert_eq!(peer_supported_ciphers(&wg.wg_get(), &peer), Some(initial));
}

#[test]
fn test_supported_ciphers_do_not_carry_over_to_next_peer() {
    let wg = wg_with_private_key();
    let first = PublicKey::from(&StaticSecret::random_from_rng(OsRng));
    let second = PublicKey::from(&StaticSecret::random_from_rng(OsRng));

    let cmd = format!(
        "public_key={}\nsupported_ciphers=AEAD_AEGIS256\npublic_key={}",
        encode(first.as_bytes()),
        encode(second.as_bytes()),
    );
    assert_eq!(wg.wg_set(&cmd), "errno=0\n\n");

    let result = wg.wg_get();
    assert_eq!(
        peer_supported_ciphers(&result, &first),
        Some("AEAD_CHACHA20_POLY1305,AEAD_AEGIS256")
    );
    assert_eq!(
        peer_supported_ciphers(&result, &second),
        Some("AEAD_CHACHA20_POLY1305")
    );
}

/// Test if wireguard can handle simple ipv4 connections, don't use a connected socket
#[test]
fn test_wg_start_ipv4_non_connected() {
    let port = next_port();
    let private_key = StaticSecret::random_from_rng(OsRng);
    let public_key = PublicKey::from(&private_key);
    let addr_v4 = next_ip();
    let addr_v6 = next_ip_v6();

    let mut wg = WGHandle::init_with_config(
        addr_v4,
        addr_v6,
        DeviceConfig {
            use_connected_socket: false,
            open_uapi_socket: true,
            protect: Arc::new(neptun::device::MakeExternalNeptunNoop),
            firewall_process_inbound_callback: None,
            firewall_process_outbound_callback: None,
            skt_buffer_size: None,
        },
    );

    assert_eq!(wg.wg_set_port(port), "errno=0\n\n");
    assert_eq!(wg.wg_set_key(private_key), "errno=0\n\n");

    // Create a new peer whose endpoint is on this machine
    let mut peer = Peer::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), next_port()),
        vec![AllowedIp {
            ip: next_ip(),
            cidr: 32,
        }],
    );

    peer.start_in_container(&public_key, &addr_v4, port);

    let peer = Arc::new(peer);

    wg.add_peer(Arc::clone(&peer));
    wg.start();

    let response = peer.get_request();

    assert_eq!(response, encode(PublicKey::from(&peer.key).as_bytes()));
}

/// Test if wireguard can handle simple ipv4 connections
#[test]
fn test_wg_start_ipv4() {
    let port = next_port();
    let private_key = StaticSecret::random_from_rng(OsRng);
    let public_key = PublicKey::from(&private_key);
    let addr_v4 = next_ip();
    let addr_v6 = next_ip_v6();

    let mut wg = WGHandle::init(addr_v4, addr_v6);

    assert_eq!(wg.wg_set_port(port), "errno=0\n\n");
    assert_eq!(wg.wg_set_key(private_key), "errno=0\n\n");

    // Create a new peer whose endpoint is on this machine
    let mut peer = Peer::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), next_port()),
        vec![AllowedIp {
            ip: next_ip(),
            cidr: 32,
        }],
    );

    peer.start_in_container(&public_key, &addr_v4, port);

    let peer = Arc::new(peer);

    wg.add_peer(Arc::clone(&peer));
    wg.start();

    let response = peer.get_request();

    assert_eq!(response, encode(PublicKey::from(&peer.key).as_bytes()));
}

/// Test if wireguard can handle simple ipv4 connections
#[test_log::test]
fn test_wg_start_ipv4_and_switch_tun_interfaces() {
    let port = next_port();
    let private_key = StaticSecret::random_from_rng(OsRng);
    let public_key = PublicKey::from(&private_key);
    let addr_v4 = next_ip();
    let addr_v6 = next_ip_v6();

    let mut wg = WGHandle::init(addr_v4, addr_v6);

    assert_eq!(wg.wg_set_port(port), "errno=0\n\n");
    assert_eq!(wg.wg_set_key(private_key), "errno=0\n\n");

    // Create a new peer whose endpoint is on this machine
    let mut peer = Peer::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), next_port()),
        vec![AllowedIp {
            ip: next_ip(),
            cidr: 32,
        }],
    );

    peer.start_in_container(&public_key, &addr_v4, port);

    let peer = Arc::new(peer);

    wg.add_peer(Arc::clone(&peer));
    wg.start();

    let response = dbg!(peer.get_request());

    assert_eq!(response, encode(PublicKey::from(&peer.key).as_bytes()));

    // 1st switch to different utun

    let new_name = format!("utun{}", NEXT_IFACE_IDX.fetch_add(1, Ordering::Relaxed));
    let new_iface = TunSocket::new(&new_name).unwrap();

    remove_routing(&wg.name, &wg.peers);
    configure_utun(&new_name, wg.addr_v4, wg.addr_v6, &wg.peers);

    let old_name = wg.name;
    wg.name = new_name;
    wg.device.set_iface(new_iface).unwrap();

    #[cfg(target_os = "linux")]
    Command::new("ip")
        .args(["link", "delete", &old_name])
        .status()
        .expect("failed to delete old interface");

    #[cfg(target_os = "macos")]
    Command::new("ifconfig")
        .args([&old_name, "down"])
        .status()
        .expect("failed to delete old interface");

    let response = dbg!(peer.get_request());

    assert_eq!(response, encode(PublicKey::from(&peer.key).as_bytes()));

    let response = dbg!(peer.get_request());

    assert_eq!(response, encode(PublicKey::from(&peer.key).as_bytes()));

    // 2nd switch to different utun

    let new_name = format!("utun{}", NEXT_IFACE_IDX.fetch_add(1, Ordering::Relaxed));
    let new_iface = TunSocket::new(&new_name).unwrap();

    remove_routing(&wg.name, &wg.peers);
    configure_utun(&new_name, wg.addr_v4, wg.addr_v6, &wg.peers);

    let old_name = wg.name;
    wg.name = new_name;
    wg.device.set_iface(new_iface).unwrap();

    #[cfg(target_os = "linux")]
    Command::new("ip")
        .args(["link", "delete", &old_name])
        .status()
        .expect("failed to delete old interface");

    #[cfg(target_os = "macos")]
    Command::new("ifconfig")
        .args([&old_name, "down"])
        .status()
        .expect("failed to delete old interface");

    let response = dbg!(peer.get_request());

    assert_eq!(response, encode(PublicKey::from(&peer.key).as_bytes()));

    let response = dbg!(peer.get_request());

    assert_eq!(response, encode(PublicKey::from(&peer.key).as_bytes()));
}

/// Test if wireguard can handle simple ipv4 connections with no traffic for over Reject-After-Time
#[test]
fn test_wg_start_ipv4_traffic_flows_after_reject_after_time() {
    let port = next_port();
    let private_key = StaticSecret::random_from_rng(OsRng);
    let public_key = PublicKey::from(&private_key);
    let addr_v4 = next_ip();
    let addr_v6 = next_ip_v6();

    let mut wg = WGHandle::init(addr_v4, addr_v6);

    assert_eq!(wg.wg_set_port(port), "errno=0\n\n");
    assert_eq!(wg.wg_set_key(private_key), "errno=0\n\n");

    // Create a new peer whose endpoint is on this machine
    let mut peer = Peer::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), next_port()),
        vec![AllowedIp {
            ip: next_ip(),
            cidr: 32,
        }],
    );

    peer.start_in_container(&public_key, &addr_v4, port);

    let peer = Arc::new(peer);

    wg.add_peer(Arc::clone(&peer));
    wg.start();

    let response = peer.get_request();

    assert_eq!(response, encode(PublicKey::from(&peer.key).as_bytes()));

    sleep(Duration::from_secs(180 + 5));

    let response = peer.get_request();

    assert_eq!(response, encode(PublicKey::from(&peer.key).as_bytes()));
}

#[test]
/// Test if wireguard can handle simple ipv6 connections
fn test_wg_start_ipv6() {
    let port = next_port();
    let private_key = StaticSecret::random_from_rng(OsRng);
    let public_key = PublicKey::from(&private_key);
    let addr_v4 = next_ip();
    let addr_v6 = next_ip_v6();

    let mut wg = WGHandle::init(addr_v4, addr_v6);

    assert_eq!(wg.wg_set_port(port), "errno=0\n\n");
    assert_eq!(wg.wg_set_key(private_key), "errno=0\n\n");

    let mut peer = Peer::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), next_port()),
        vec![AllowedIp {
            ip: next_ip_v6(),
            cidr: 128,
        }],
    );

    peer.start_in_container(&public_key, &addr_v6, port);

    let peer = Arc::new(peer);

    wg.add_peer(Arc::clone(&peer));
    wg.start();

    let response = peer.get_request();

    assert_eq!(response, encode(PublicKey::from(&peer.key).as_bytes()));
}

/// Test if wireguard can handle connection with an ipv6 endpoint
#[test]
#[cfg(target_os = "linux")] // Can't make docker work with ipv6 on macOS ATM
fn test_wg_start_ipv6_endpoint() {
    let port = next_port();
    let private_key = StaticSecret::random_from_rng(OsRng);
    let public_key = PublicKey::from(&private_key);
    let addr_v4 = next_ip();
    let addr_v6 = next_ip_v6();

    let mut wg = WGHandle::init(addr_v4, addr_v6);

    assert_eq!(wg.wg_set_port(port), "errno=0\n\n");
    assert_eq!(wg.wg_set_key(private_key), "errno=0\n\n");

    let mut peer = Peer::new(
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)),
            next_port(),
        ),
        vec![AllowedIp {
            ip: next_ip_v6(),
            cidr: 128,
        }],
    );

    peer.start_in_container(&public_key, &addr_v6, port);

    let peer = Arc::new(peer);

    wg.add_peer(Arc::clone(&peer));
    wg.start();

    let response = peer.get_request();

    assert_eq!(response, encode(PublicKey::from(&peer.key).as_bytes()));
}

/// Test if wireguard can handle connection with an ipv6 endpoint
#[test]
#[cfg(target_os = "linux")] // Can't make docker work with ipv6 on macOS ATM
fn test_wg_start_ipv6_endpoint_not_connected() {
    let port = next_port();
    let private_key = StaticSecret::random_from_rng(OsRng);
    let public_key = PublicKey::from(&private_key);
    let addr_v4 = next_ip();
    let addr_v6 = next_ip_v6();

    let mut wg = WGHandle::init_with_config(
        addr_v4,
        addr_v6,
        DeviceConfig {
            use_connected_socket: false,
            open_uapi_socket: true,
            protect: Arc::new(neptun::device::MakeExternalNeptunNoop),
            firewall_process_inbound_callback: None,
            firewall_process_outbound_callback: None,
            skt_buffer_size: None,
        },
    );

    assert_eq!(wg.wg_set_port(port), "errno=0\n\n");
    assert_eq!(wg.wg_set_key(private_key), "errno=0\n\n");

    let mut peer = Peer::new(
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)),
            next_port(),
        ),
        vec![AllowedIp {
            ip: next_ip_v6(),
            cidr: 128,
        }],
    );

    peer.start_in_container(&public_key, &addr_v6, port);

    let peer = Arc::new(peer);

    wg.add_peer(Arc::clone(&peer));
    wg.start();

    let response = peer.get_request();

    assert_eq!(response, encode(PublicKey::from(&peer.key).as_bytes()));
}

/// Test many concurrent connections
#[test]
fn test_wg_concurrent() {
    let port = next_port();
    let private_key = StaticSecret::random_from_rng(OsRng);
    let public_key = PublicKey::from(&private_key);
    let addr_v4 = next_ip();
    let addr_v6 = next_ip_v6();

    let mut wg = WGHandle::init(addr_v4, addr_v6);

    assert_eq!(wg.wg_set_port(port), "errno=0\n\n");
    assert_eq!(wg.wg_set_key(private_key), "errno=0\n\n");

    for _ in 0..5 {
        // Create a new peer whose endpoint is on this machine
        let mut peer = Peer::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), next_port()),
            vec![AllowedIp {
                ip: next_ip(),
                cidr: 32,
            }],
        );

        peer.start_in_container(&public_key, &addr_v4, port);

        let peer = Arc::new(peer);

        wg.add_peer(Arc::clone(&peer));
    }

    wg.start();

    let mut threads = vec![];

    for p in wg.peers {
        let pub_key = PublicKey::from(&p.key);
        threads.push(thread::spawn(move || {
            for _ in 0..100 {
                let response = p.get_request();
                assert_eq!(response, encode(pub_key.as_bytes()));
            }
        }));
    }

    for t in threads {
        t.join().unwrap();
    }
}

/// Test many concurrent connections
#[test]
fn test_wg_concurrent_v6() {
    let port = next_port();
    let private_key = StaticSecret::random_from_rng(OsRng);
    let public_key = PublicKey::from(&private_key);
    let addr_v4 = next_ip();
    let addr_v6 = next_ip_v6();

    let mut wg = WGHandle::init(addr_v4, addr_v6);

    assert_eq!(wg.wg_set_port(port), "errno=0\n\n");
    assert_eq!(wg.wg_set_key(private_key), "errno=0\n\n");

    for _ in 0..5 {
        // Create a new peer whose endpoint is on this machine
        let mut peer = Peer::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), next_port()),
            vec![AllowedIp {
                ip: next_ip_v6(),
                cidr: 128,
            }],
        );

        peer.start_in_container(&public_key, &addr_v6, port);

        let peer = Arc::new(peer);

        wg.add_peer(Arc::clone(&peer));
    }

    wg.start();

    let mut threads = vec![];

    for p in wg.peers {
        let pub_key = PublicKey::from(&p.key);
        threads.push(thread::spawn(move || {
            for _ in 0..100 {
                let response = p.get_request();
                assert_eq!(response, encode(pub_key.as_bytes()));
            }
        }));
    }

    for t in threads {
        t.join().unwrap();
    }
}

#[cfg(target_os = "linux")]
fn remove_routing(name: &str, peers: &[Arc<Peer>]) {
    for p in peers {
        for r in &p.allowed_ips {
            Command::new("ip")
                .args([
                    "route",
                    "del",
                    &format!("{}/{}", r.ip, r.cidr),
                    "dev",
                    &name,
                ])
                .status()
                .expect("failed to add route");
        }
    }
}

#[cfg(target_os = "macos")]
fn remove_routing(name: &str, peers: &[Arc<Peer>]) {
    for p in peers {
        for r in &p.allowed_ips {
            let inet_flag = match r.ip {
                IpAddr::V4(_) => "-inet",
                IpAddr::V6(_) => "-inet6",
            };
            Command::new("route")
                .args([
                    "-q",
                    "-n",
                    "delete",
                    inet_flag,
                    &format!("{}/{}", r.ip, r.cidr),
                    "-interface",
                    name,
                ])
                .status()
                .expect("failed to delete route");
        }
    }
}

#[cfg(target_os = "linux")]
fn configure_utun(name: &str, addr_v4: IpAddr, addr_v6: IpAddr, peers: &[Arc<Peer>]) {
    Command::new("ip")
        .args(["address", "add", &addr_v4.to_string(), "dev", &name])
        .status()
        .expect("failed to assign ip to tunnel");

    Command::new("ip")
        .args(["address", "add", &addr_v6.to_string(), "dev", &name])
        .status()
        .expect("failed to assign ipv6 to tunnel");

    // Start the tunnel
    Command::new("ip")
        .args(["link", "set", "mtu", "1400", "up", "dev", &name])
        .status()
        .expect("failed to start the tunnel");

    for p in peers {
        for r in &p.allowed_ips {
            Command::new("ip")
                .args([
                    "route",
                    "add",
                    &format!("{}/{}", r.ip, r.cidr),
                    "dev",
                    &name,
                ])
                .status()
                .expect("failed to add route");
        }
    }
}

#[cfg(target_os = "macos")]
fn configure_utun(name: &str, addr_v4: IpAddr, addr_v6: IpAddr, peers: &[Arc<Peer>]) {
    Command::new("ifconfig")
        .args([name, &addr_v4.to_string(), &addr_v4.to_string(), "alias"])
        .status()
        .expect("failed to assign ip to tunnel");

    // Assign the ipv6 address to the interface
    Command::new("ifconfig")
        .args([
            name,
            "inet6",
            &addr_v6.to_string(),
            "prefixlen",
            "128",
            "alias",
        ])
        .status()
        .expect("failed to assign ipv6 to tunnel");

    // Set MTU and bring up the interface
    Command::new("ifconfig")
        .args([name, "mtu", "1400", "up"])
        .status()
        .expect("failed to start the tunnel");

    // Add routes for each peer's allowed IPs
    for p in peers {
        for r in &p.allowed_ips {
            let inet_flag = match r.ip {
                IpAddr::V4(_) => "-inet",
                IpAddr::V6(_) => "-inet6",
            };

            Command::new("route")
                .args([
                    "-q",
                    "-n",
                    "add",
                    inet_flag,
                    &format!("{}/{}", r.ip, r.cidr),
                    "-interface",
                    name,
                ])
                .status()
                .expect("failed to add route");
        }
    }
}
