//! What the stand-in target of `fake_pg` answers once it has read a first
//! message, by script.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc::UnboundedSender;

use super::fake_pg::{BACKEND_PID, BACKEND_SECRET, CANCEL_REQUEST_CODE, Event, Script, message};

fn error(code: &str, text: &str) -> Vec<u8> {
    message(
        b'E',
        format!("SFATAL\0VFATAL\0C{code}\0M{text}\0\0").as_bytes(),
    )
}

pub async fn backend<S>(
    mut stream: S,
    first: Vec<u8>,
    script: Script,
    events: UnboundedSender<Event>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let code = u32::from_be_bytes([first[0], first[1], first[2], first[3]]);
    if code == CANCEL_REQUEST_CODE {
        let pid = u32::from_be_bytes([first[4], first[5], first[6], first[7]]);
        let _ = events.send(Event::Cancel(pid, first[8..].to_vec()));
        return;
    }
    let mut fields = first[4..]
        .split(|&b| b == 0)
        .map(|field| String::from_utf8(field.to_vec()).unwrap());
    let mut params = Vec::new();
    while let (Some(name), Some(value)) = (fields.next(), fields.next()) {
        if name.is_empty() {
            break;
        }
        params.push((name, value));
    }
    let _ = events.send(Event::Startup(params));

    let ok = message(b'R', &0u32.to_be_bytes());
    let mut key = BACKEND_PID.to_be_bytes().to_vec();
    key.extend(BACKEND_SECRET);
    let mut greeting = ok.clone();
    greeting.extend(message(b'S', b"server_version\x0017.0\0"));
    greeting.extend(message(b'K', &key));
    greeting.extend(message(b'S', b"client_encoding\0UTF8\0"));
    greeting.extend(message(b'Z', b"I"));

    match script {
        Script::RefusePassword => {
            let refusal = error(
                "28P01",
                "password authentication failed for user \"demo_ro\" from host 10.9.8.7",
            );
            let _ = stream.write_all(&refusal).await;
        }
        Script::RefuseSession => {
            let mut answer = ok;
            answer.extend(error("53300", "too many connections for role \"demo_ro\""));
            let _ = stream.write_all(&answer).await;
        }
        Script::AskCleartext => {
            let _ = stream.write_all(&message(b'R', &3u32.to_be_bytes())).await;
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest).await;
            assert!(rest.is_empty(), "the proxy sent something: {rest:?}");
        }
        Script::TakeToken | Script::RefuseToken => {
            let _ = stream.write_all(&message(b'R', &3u32.to_be_bytes())).await;
            assert_eq!(stream.read_u8().await.unwrap(), b'p');
            let len = stream.read_u32().await.unwrap() as usize;
            let mut password = vec![0u8; len - 4];
            stream.read_exact(&mut password).await.unwrap();
            assert_eq!(password.pop(), Some(0), "the password is not terminated");
            let _ = events.send(Event::Password(String::from_utf8(password).unwrap()));
            if matches!(script, Script::RefuseToken) {
                let refusal = error("28000", "PAM authentication failed for user \"demo_ro\"");
                let _ = stream.write_all(&refusal).await;
            } else {
                stream.write_all(&greeting).await.unwrap();
                echo(&mut stream).await;
                let _ = events.send(Event::Closed);
            }
        }
        Script::CloseIdle => {
            stream.write_all(&greeting).await.unwrap();
            stream.shutdown().await.unwrap();
            // Kept open: only the proxy closing ends this.
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest).await;
        }
        Script::HangUp => {
            stream.write_all(&greeting).await.unwrap();
            let _ = stream.read_u8().await;
        }
        Script::Answer => {
            stream.write_all(&greeting).await.unwrap();
            super::answering::answer(&mut stream).await;
            let _ = events.send(Event::Closed);
        }
        Script::Echo => {
            stream.write_all(&greeting).await.unwrap();
            echo(&mut stream).await;
            let _ = events.send(Event::Closed);
        }
    }
    let _ = stream.shutdown().await;
}

/// Sends back every byte until the peer closes.
async fn echo<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) {
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if stream.write_all(&buffer[..n]).await.is_err() {
                    break;
                }
            }
        }
    }
}
