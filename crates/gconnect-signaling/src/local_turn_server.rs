use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::UdpSocket;
use turn::auth::{AuthHandler, generate_auth_key};
use turn::relay::relay_static::RelayAddressGeneratorStatic;
use turn::server::config::{ConnConfig, ServerConfig};
use turn::server::Server;
use webrtc::util::vnet::net::Net;

use crate::config::IceServerConfig;

struct StaticAuthHandler {
    cred_map: HashMap<String, Vec<u8>>,
}

impl AuthHandler for StaticAuthHandler {
    fn auth_handle(
        &self,
        username: &str,
        _realm: &str,
        _src_addr: SocketAddr,
    ) -> Result<Vec<u8>, turn::Error> {
        self.cred_map
            .get(username)
            .cloned()
            .ok_or(turn::Error::ErrFakeErr)
    }
}

/// Real pure-Rust RFC 5766 TURN server for automated forced-TURN relay verification
/// without requiring external coturn installations.
pub struct LocalTurnServer {
    server: Server,
    port: u16,
    username: String,
    password: String,
}

impl LocalTurnServer {
    pub async fn start(username: &str, password: &str) -> anyhow::Result<Self> {
        let realm = "g-connect.local".to_string();
        let conn = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        let port = conn.local_addr()?.port();

        let mut cred_map = HashMap::new();
        cred_map.insert(
            username.to_string(),
            generate_auth_key(username, &realm, password),
        );

        let server = Server::new(ServerConfig {
            conn_configs: vec![ConnConfig {
                conn,
                relay_addr_generator: Box::new(RelayAddressGeneratorStatic {
                    relay_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    address: "127.0.0.1".to_string(),
                    net: Arc::new(Net::new(None)),
                }),
            }],
            realm,
            auth_handler: Arc::new(StaticAuthHandler { cred_map }),
            channel_bind_timeout: std::time::Duration::from_secs(300),
            alloc_close_notify: None,
        })
        .await?;

        Ok(Self {
            server,
            port,
            username: username.to_string(),
            password: password.to_string(),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn ice_server_config(&self) -> IceServerConfig {
        IceServerConfig {
            urls: vec![format!("turn:127.0.0.1:{}?transport=udp", self.port)],
            username: Some(self.username.clone()),
            credential: Some(self.password.clone()),
        }
    }

    pub async fn close(self) -> anyhow::Result<()> {
        self.server.close().await?;
        Ok(())
    }
}
