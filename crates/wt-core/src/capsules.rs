//! The CONNECT stream's capsule loop.
//!
//! draft §6: a WebTransport session lives exactly as long as its CONNECT
//! stream. Capsules on that stream carry close and drain signals, and the
//! stream ending closes the session whether or not a capsule said so.

use crate::session::Session;
use crate::CloseInfo;
use bytes::BytesMut;
use wt_proto::frame::{frame_type, Frame};
use wt_proto::{varint, Capsule};

/// Reads capsules from a session's CONNECT stream until the session ends,
/// then removes it from its connection's registry.
///
/// The registry is what routes incoming streams and datagrams to a session, so
/// an entry left behind keeps the whole session alive for as long as the
/// connection lasts. On a pooled connection that is unbounded growth, so
/// deregistration happens here, on every path out of the loop.
pub async fn watch_connect_stream(
    stream: quinn::RecvStream,
    session: Session,
    connection: Option<crate::connection::Connection>,
) {
    let id = session.id();
    read_capsules(stream, session).await;

    let Some(connection) = connection else { return };
    connection.registry().remove(id);

    // A QUIC connection outlives its sessions on purpose: pooling puts several
    // on one connection. But once the last one ends nothing will use it again,
    // and quinn would hold it open until the idle timeout, retaining its state
    // the whole time. Closing here is what makes session churn cost nothing.
    if connection.registry().is_empty() {
        connection.quinn().close(0u32.into(), b"");
    }
}

/// Turns the bytes of a CONNECT stream into capsules.
///
/// RFC 9297 §3.2: capsules are the CONNECT request's content, and HTTP/3
/// carries content in DATA frames (RFC 9114 §4.1). So the stream is first read
/// as frames, the DATA payloads are joined, and capsules are read from that.
/// Other frames (trailers, reserved types) are ignored, as RFC 9114 §9 asks.
#[derive(Default)]
pub(crate) struct ConnectStreamDecoder {
    /// Stream bytes not yet forming a whole frame.
    frames: BytesMut,
    /// DATA payload bytes not yet forming a whole capsule.
    content: BytesMut,
}

impl ConnectStreamDecoder {
    /// Takes the next bytes read from the stream and returns every capsule
    /// they complete, in order.
    pub(crate) fn push(&mut self, bytes: &[u8]) -> Result<Vec<Capsule>, String> {
        self.frames.extend_from_slice(bytes);
        let mut pending = self.frames.split().freeze();
        loop {
            match Frame::decode(&mut pending) {
                Ok(Some(Frame::Data(payload))) => self.content.extend_from_slice(&payload),
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(e) => return Err(format!("malformed frame on the CONNECT stream: {e}")),
            }
        }
        self.frames.extend_from_slice(&pending);

        let mut capsules = Vec::new();
        loop {
            let mut probe = self.content.clone().freeze();
            match Capsule::decode(&mut probe) {
                Ok(Some(capsule)) => {
                    self.content = BytesMut::from(&probe[..]);
                    capsules.push(capsule);
                }
                Ok(None) => break,
                Err(e) => return Err(format!("malformed capsule: {e}")),
            }
        }
        Ok(capsules)
    }
}

async fn read_capsules(mut stream: quinn::RecvStream, session: Session) {
    let mut decoder = ConnectStreamDecoder::default();
    let mut chunk = [0u8; 4096];

    loop {
        match stream.read(&mut chunk).await {
            Ok(Some(n)) => match decoder.push(&chunk[..n]) {
                Ok(capsules) => {
                    for capsule in capsules {
                        match capsule {
                            Capsule::CloseSession { code, reason } => {
                                session.close(CloseInfo { code, reason });
                                return;
                            }
                            Capsule::DrainSession => session.drain(),
                            // Flow-control capsules are milestone 3 work;
                            // unknown capsules are skipped per RFC 9297.
                            _ => {}
                        }
                    }
                }
                Err(e) => {
                    session.fail(e);
                    return;
                }
            },
            // A clean end of the CONNECT stream is equivalent to a close with
            // code 0 and no reason (draft §6).
            Ok(None) => {
                session.close(CloseInfo::default());
                return;
            }
            Err(e) => {
                session.fail(e.to_string());
                return;
            }
        }
    }
}

/// Encodes a capsule to send on a CONNECT stream, inside the HTTP/3 DATA
/// frame that carries it (see [`ConnectStreamDecoder`]).
pub fn encode(capsule: &Capsule) -> Result<Vec<u8>, wt_proto::CapsuleError> {
    let mut inner = Vec::new();
    capsule.encode(&mut inner)?;
    let mut buf = Vec::with_capacity(inner.len() + 16);
    varint::encode(&mut buf, frame_type::DATA)?;
    varint::encode(&mut buf, inner.len() as u64)?;
    buf.extend_from_slice(&inner);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    /// The bytes a close capsule puts on the wire must decode back to the same
    /// close information, since that is what the peer reports to its
    /// application.
    #[test]
    fn a_close_capsule_round_trips() {
        let capsule = Capsule::CloseSession {
            code: 42,
            reason: "bye".into(),
        };
        let encoded = encode(&capsule).unwrap();
        let mut decoder = ConnectStreamDecoder::default();
        assert_eq!(decoder.push(&encoded).unwrap(), vec![capsule]);
    }

    #[test]
    fn a_drain_capsule_round_trips() {
        let encoded = encode(&Capsule::DrainSession).unwrap();
        let mut decoder = ConnectStreamDecoder::default();
        assert_eq!(decoder.push(&encoded).unwrap(), vec![Capsule::DrainSession]);
    }

    /// RFC 9297 §3.2: capsules are the CONNECT request's content, which HTTP/3
    /// carries in DATA frames. A raw capsule reads to Chromium as an unknown
    /// frame type (0x2843) and is skipped, so a server close reached the
    /// browser as code 0 with no reason.
    #[test]
    fn an_encoded_capsule_travels_in_a_data_frame() {
        let capsule = Capsule::CloseSession {
            code: 7,
            reason: "1008|why".into(),
        };
        let mut wire = Bytes::from(encode(&capsule).unwrap());
        let Some(Frame::Data(mut payload)) = Frame::decode(&mut wire).unwrap() else {
            panic!("expected a DATA frame");
        };
        assert!(wire.is_empty(), "one DATA frame, nothing after it");
        assert_eq!(Capsule::decode(&mut payload).unwrap(), Some(capsule));
    }

    /// The bytes a browser sends: a close capsule inside a DATA frame, after an
    /// unknown frame that must be ignored, delivered one byte at a time.
    #[test]
    fn a_data_framed_close_from_a_browser_decodes() {
        let capsule = Capsule::CloseSession {
            code: 42,
            reason: "bye".into(),
        };
        let mut inner = Vec::new();
        capsule.encode(&mut inner).unwrap();
        let mut wire = bytes::BytesMut::new();
        Frame::Unknown {
            ty: 0x21,
            payload: Bytes::from_static(b"grease"),
        }
        .encode(&mut wire)
        .unwrap();
        Frame::Data(Bytes::from(inner)).encode(&mut wire).unwrap();

        let mut decoder = ConnectStreamDecoder::default();
        let mut seen = Vec::new();
        for byte in wire.iter() {
            seen.extend(decoder.push(&[*byte]).unwrap());
        }
        assert_eq!(seen, vec![capsule]);
    }

    /// A capsule split across two DATA frames is still one capsule.
    #[test]
    fn a_capsule_split_across_data_frames_decodes() {
        let capsule = Capsule::CloseSession {
            code: 1,
            reason: "split".into(),
        };
        let mut inner = Vec::new();
        capsule.encode(&mut inner).unwrap();
        let (a, b) = inner.split_at(3);
        let mut wire = bytes::BytesMut::new();
        Frame::Data(Bytes::copy_from_slice(a))
            .encode(&mut wire)
            .unwrap();
        Frame::Data(Bytes::copy_from_slice(b))
            .encode(&mut wire)
            .unwrap();

        let mut decoder = ConnectStreamDecoder::default();
        assert_eq!(decoder.push(&wire).unwrap(), vec![capsule]);
    }
}
