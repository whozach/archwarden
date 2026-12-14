//! VirusTotal hash lookups (API v3).
//!
//! Only SHA-256 hashes are sent. Files are never uploaded: uploading shares
//! the file's contents with VirusTotal and its partners, which is not
//! something an antivirus should do without being asked.

use std::time::Duration;

use serde::Deserialize;

pub const DEFAULT_BASE_URL: &str = "https://www.virustotal.com/api/v3";
pub const API_KEY_ENV: &str = "VIRUSTOTAL_API_KEY";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, serde::Serialize)]
pub struct AnalysisStats {
    #[serde(default)]
    pub malicious: u32,
    #[serde(default)]
    pub suspicious: u32,
    #[serde(default)]
    pub harmless: u32,
    #[serde(default)]
    pub undetected: u32,
}

impl AnalysisStats {
    /// Number of engines that produced a verdict.
    pub fn engines(&self) -> u32 {
        self.malicious + self.suspicious + self.harmless + self.undetected
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Lookup {
    /// VirusTotal has analyzed a file with this hash.
    Found(AnalysisStats),
    /// VirusTotal has never seen this hash. This says nothing either way.
    Unknown,
}

#[derive(Debug, thiserror::Error)]
pub enum VtError {
    #[error("VirusTotal rejected the API key")]
    Unauthorized,
    #[error("VirusTotal rate limit or quota exceeded (the free tier allows 4 lookups per minute)")]
    RateLimited,
    #[error("VirusTotal request failed: {0}")]
    Http(#[from] ureq::Error),
}

#[derive(Deserialize)]
struct FileResponse {
    data: FileData,
}

#[derive(Deserialize)]
struct FileData {
    attributes: FileAttributes,
}

#[derive(Deserialize)]
struct FileAttributes {
    #[serde(default)]
    last_analysis_stats: AnalysisStats,
}

pub struct VirusTotal {
    agent: ureq::Agent,
    base_url: String,
    api_key: String,
}

impl VirusTotal {
    pub fn new(api_key: String) -> Self {
        Self::with_base_url(api_key, DEFAULT_BASE_URL.to_owned())
    }

    pub fn with_base_url(api_key: String, base_url: String) -> Self {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .into();
        Self {
            agent,
            base_url,
            api_key,
        }
    }

    /// Ask VirusTotal what its engines say about the file with this SHA-256.
    pub fn lookup(&self, sha256: &str) -> Result<Lookup, VtError> {
        let url = format!("{}/files/{sha256}", self.base_url);
        let response = self
            .agent
            .get(&url)
            .header("x-apikey", &self.api_key)
            .call();
        match response {
            Ok(mut resp) => {
                let body: FileResponse = resp.body_mut().read_json()?;
                Ok(Lookup::Found(body.data.attributes.last_analysis_stats))
            }
            Err(ureq::Error::StatusCode(404)) => Ok(Lookup::Unknown),
            Err(ureq::Error::StatusCode(401 | 403)) => Err(VtError::Unauthorized),
            Err(ureq::Error::StatusCode(429)) => Err(VtError::RateLimited),
            Err(e) => Err(e.into()),
        }
    }
}

/// Link to the human-readable report for a hash.
pub fn report_url(sha256: &str) -> String {
    format!("https://www.virustotal.com/gui/file/{sha256}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    /// Serve one canned HTTP response; returns the base URL and a handle that
    /// yields the request head the server received.
    fn serve_once(status: &str, body: &str) -> (String, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut head = String::new();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                head.push_str(&line);
            }
            stream.write_all(response.as_bytes()).unwrap();
            head
        });
        (url, handle)
    }

    fn lookup(status: &str, body: &str) -> (Result<Lookup, VtError>, String) {
        let (url, server) = serve_once(status, body);
        let result = VirusTotal::with_base_url("test-key".into(), url).lookup("abc123");
        (result, server.join().unwrap())
    }

    #[test]
    fn parses_analysis_stats_and_sends_key_header() {
        let body = r#"{"data": {"attributes": {"last_analysis_stats":
            {"malicious": 61, "suspicious": 1, "harmless": 0, "undetected": 8, "timeout": 0}}}}"#;
        let (result, head) = lookup("200 OK", body);
        let Lookup::Found(stats) = result.unwrap() else {
            panic!("expected a report");
        };
        assert_eq!(
            (stats.malicious, stats.suspicious, stats.engines()),
            (61, 1, 70)
        );
        assert!(head.starts_with("GET /files/abc123 "), "{head}");
        assert!(head.to_lowercase().contains("x-apikey: test-key"), "{head}");
    }

    #[test]
    fn maps_http_statuses() {
        assert_eq!(lookup("404 Not Found", "{}").0.unwrap(), Lookup::Unknown);
        assert!(matches!(
            lookup("401 Unauthorized", "{}").0,
            Err(VtError::Unauthorized)
        ));
        assert!(matches!(
            lookup("429 Too Many Requests", "{}").0,
            Err(VtError::RateLimited)
        ));
        assert!(matches!(
            lookup("500 Internal Server Error", "{}").0,
            Err(VtError::Http(_))
        ));
    }
}
