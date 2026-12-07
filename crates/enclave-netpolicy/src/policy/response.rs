use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum TcpResponse {
    Reset,
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum HttpResponse {
    #[serde(rename = "403-page")]
    Page403,
    Reset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum TlsResponse {
    Close,
    Alert,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResponsePolicy {
    #[serde(default = "default_tcp_response")]
    pub tcp: TcpResponse,
    #[serde(default = "default_http_response")]
    pub http: HttpResponse,
    #[serde(default = "default_tls_response")]
    pub tls: TlsResponse,
}

fn default_tcp_response() -> TcpResponse {
    TcpResponse::Reset
}

fn default_http_response() -> HttpResponse {
    HttpResponse::Page403
}

fn default_tls_response() -> TlsResponse {
    TlsResponse::Close
}

impl Default for ResponsePolicy {
    fn default() -> Self {
        Self {
            tcp: TcpResponse::Reset,
            http: HttpResponse::Page403,
            tls: TlsResponse::Close,
        }
    }
}
