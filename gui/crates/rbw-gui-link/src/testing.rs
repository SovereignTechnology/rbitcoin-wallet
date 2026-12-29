//! What the tests of this crate share: a folder of their own, and a server that answers as it is told.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::thread::{self, JoinHandle};

use rbw_json::Value;

/// A folder that goes with its value.
pub struct Folder(PathBuf);

impl Folder {
    /// An empty one. The name is the test's.
    pub fn new(name: &str) -> Folder {
        let folder = format!("rbw-gui-link-{}-{name}", std::process::id());
        let folder = std::env::temp_dir().join(folder);
        fs::create_dir(&folder).expect("a folder");
        Folder(folder)
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// Writes a file, and the folder it is in.
    pub fn write(&self, name: &str, text: &str) {
        let path = self.path(name);
        fs::create_dir_all(path.parent().expect("a folder")).expect("the folder");
        fs::write(path, text).expect("a file");
    }

    pub fn remove(&self, name: &str) {
        fs::remove_file(self.path(name)).expect("a file");
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A reply with this body.
pub fn reply(status: u16, body: &str) -> Vec<u8> {
    let length = body.len();
    format!("HTTP/1.1 {status} Text\r\nContent-Length: {length}\r\n\r\n{body}").into_bytes()
}

/// An address of this machine at which nobody listens: [`serve`] never does at this host.
pub fn nobody() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.9:0").expect("a port");
    listener.local_addr().expect("its address")
}

/// A server that takes a connection for each answer, one after the other, and then ends with the requests it got.
pub fn serve(answers: Vec<Vec<u8>>) -> (SocketAddr, JoinHandle<Vec<String>>) {
    serve_at("127.0.0.1", answers)
}

/// The same at a host of its own, for a test that goes on when the server has ended: at the shared one the server of
/// another test may get the port then.
pub fn serve_at(host: &str, answers: Vec<Vec<u8>>) -> (SocketAddr, JoinHandle<Vec<String>>) {
    let each = answers.into_iter().map(|answer| vec![answer]);
    serve_connections(host, each.collect())
}

/// A server that gives these answers on its first connection, those on its second one, and so on.
pub fn serve_each(connections: Vec<Vec<Vec<u8>>>) -> (SocketAddr, JoinHandle<Vec<String>>) {
    serve_connections("127.0.0.1", connections)
}

fn serve_connections(
    host: &str,
    connections: Vec<Vec<Vec<u8>>>,
) -> (SocketAddr, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind((host, 0)).expect("a port");
    let address = listener.local_addr().expect("its address");
    let thread = thread::spawn(move || {
        let mut requests = Vec::new();
        for answers in connections {
            let (mut stream, _) = listener.accept().expect("a connection");
            for answer in answers {
                requests.push(read(&mut stream));
                stream.write_all(&answer).expect("the answer");
            }
        }
        requests
    });
    (address, thread)
}

/// Reads a whole request.
fn read(stream: &mut TcpStream) -> String {
    let mut request = String::new();
    let mut buffer = [0; 4096];
    loop {
        if let Some((head, body)) = request.split_once("\r\n\r\n") {
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("Content-Length: "));
            let length: usize = length.map_or(0, |length| length.parse().expect("a length"));
            if body.len() >= length {
                return request;
            }
        }
        let count = stream.read(&mut buffer).expect("a request");
        assert!(count > 0, "{request}");
        request.push_str(std::str::from_utf8(&buffer[..count]).expect("text"));
    }
}

/// The JSON that a request carries.
pub fn json(request: &str) -> Value {
    let (_, body) = request.split_once("\r\n\r\n").expect("a head");
    Value::read(body).expect("JSON")
}
