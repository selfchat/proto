//! Voice and video calls between two devices, from 0.20 (video from 0.27).
//!
//! 1. The caller sends [`Request::Ring`](crate::dm::Request::Ring) to each of
//!    the friend's devices over [`crate::dm`].
//! 2. The device that answers connects to the caller's device with [`ALPN`],
//!    opens one bi-stream and writes one [`Answer`] frame (framed like
//!    [`crate::dm`]: a 4-byte big-endian length, then JSON). The caller
//!    answers with one [`Answered`] frame. Only the first device to answer
//!    gets [`Answered::Ok`]; the caller tells the others to stop ringing.
//! 3. Both sides then send audio as QUIC datagrams on that connection, each
//!    one an [`AudioPacket`]: [`FRAME_MS`] of Opus at [`SAMPLE_RATE`], mono.
//!    The connection is already encrypted end to end between the two
//!    devices, so the audio needs nothing more.
//! 4. Either side hangs up by closing the connection with [`HANG_UP`].
//!
//! iroh connects the two devices directly when it can and through a relay
//! when it can't; the call works the same either way.
//!
//! ## Group calls, from 0.23
//!
//! A call in a group is a mesh: every device in it has its own call
//! connection, as above, to every other one, at most [`MAX_GROUP_CALL`]
//! people. Each sends its voice, encoded once, on every connection.
//!
//! 1. The caller sends [`Request::Ring`](crate::dm::Request::Ring) with the
//!    group's chat id to every device of every other member. The receiver
//!    checks the chat is a group and the caller is in it.
//! 2. Ringing and answering work as for a direct call, except that each
//!    *person*'s first device to answer gets [`Answered::Joined`]: several
//!    people answer the same call. Their other devices stop ringing.
//! 3. [`Answered::Joined`] lists the devices already in the call. The new
//!    device connects to each of them and sends the same [`Answer`] frame
//!    with the same call id. A device in the call takes an [`Answer`] for
//!    its call from any member of the group, whether or not it rang them,
//!    and replies [`Answered::Joined`] too. Members who didn't answer the
//!    ring (or weren't ringing) join late the same way, through anyone in
//!    the call, using the call id from [`AppMessage::GroupCall`](crate::dm::AppMessage::GroupCall).
//! 4. Two devices that connect to each other at once keep the connection
//!    opened by the device whose id sorts first, and close the other with
//!    [`HANG_UP`].
//! 5. A device in a call with [`MAX_GROUP_CALL`] people already replies
//!    [`Answered::Full`].
//! 6. Hanging up closes all of a device's call connections; the call goes on
//!    for the others. Whoever is in the call sends
//!    [`AppMessage::GroupCall`](crate::dm::AppMessage::GroupCall) in the
//!    group when someone joins or leaves, so every device shows who's in it.
//!    The last one to leave sends it with nobody in the call, then
//!    [`AppMessage::Call`](crate::dm::AppMessage::Call) for the record.
//! 7. Each device tells the others when its microphone or sound is off,
//!    and that it's hanging up, with a [`StatusPacket`] datagram (also in
//!    direct calls).
//!
//! ## Why a call is relayed, from 0.25
//!
//! Each device also sends a [`NetworkPacket`] now and then: what it knows
//! about its own network (whether UDP gets out, whether its router is a
//! strict NAT, whether it's on Tailscale). Together with its own, a device
//! can say why a connection goes through a relay: one side's network, both
//! routers, or neither. It says nothing about where the device is.
//!
//! ## Video, from 0.27
//!
//! A device that can show video says so in its [`StatusPacket`]
//! (`video`). Only to such a device, it may send the picture from its
//! camera and its shared screen, each a *track* ([`VideoTrack`]), encoded
//! by the sending app with a codec it names (a WebCodecs codec string, such
//! as `avc1.42e01f` or `vp8`). Its [`StatusPacket`] says which tracks are
//! on (`camera`, `screen`); a track that's off shows the person's picture
//! again.
//!
//! Each encoded frame goes on a QUIC unidirectional stream of its own,
//! which holds one [`VideoFrame`] header and then the frame's bytes until
//! the stream ends. Frames are too big for a datagram, and a stream each
//! lets the sender give up on a late frame (by resetting its stream)
//! without holding up the next one or the voice. A receiver that missed a
//! frame waits for the next keyframe. Apps before 0.27 never say `video`,
//! so they're never sent a stream.
//!
//! Each device that can show video also says which codecs it can decode
//! ([`VideoCodecsPacket`]), now and then like its status. A sender encodes
//! with a codec every device it sends to can decode, the best it can
//! (AV1, then HEVC, VP9, H.264 and VP8), so a device whose graphics card
//! encodes AV1 uses it with others that can play it.
//!
//! ## Asking for a keyframe, from 0.39
//!
//! A device that can't decode a track any more (a frame was broken or
//! lost, or it fell behind) asks the sender for a keyframe with a
//! [`KeyframeRequest`] datagram, instead of waiting for the next one the
//! sender would make on its own. Datagrams can be lost, so it asks again
//! about once a second while it still can't decode. The sender answers
//! each device at most once a second, so asking often can't make it send
//! more. Senders before 0.39 ignore the datagram (an unknown kind).

use serde::{Deserialize, Serialize};

use crate::identity::DeviceCert;

/// ALPN for a voice call, version 1.
pub const ALPN: &[u8] = b"selfchat/call/1";

/// Audio sample rate, in Hz.
pub const SAMPLE_RATE: u32 = 48_000;
/// Audio in one packet, in milliseconds.
pub const FRAME_MS: u32 = 20;
/// Samples in one packet.
pub const FRAME_SAMPLES: usize = (SAMPLE_RATE * FRAME_MS / 1000) as usize;

/// Close code for hanging up.
pub const HANG_UP: u32 = 0;
/// Close code when the call couldn't go on (no audio for too long).
pub const LOST: u32 = 1;

/// The most people in one group call. A mesh doesn't scale past this:
/// larger calls are for community voice rooms.
pub const MAX_GROUP_CALL: usize = 5;

/// Largest Opus payload in one packet. Far above what 20 ms of voice needs,
/// and small enough for a datagram through a relay.
pub const MAX_PAYLOAD: usize = 1000;

/// "I'm answering this call", the first frame on a call connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Answer {
    /// The answering device. The caller checks it names the device that
    /// connected and belongs to the person it called.
    pub from: DeviceCert,
    /// The call id from the ring.
    pub call: String,
}

/// The reply to an [`Answer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Answered {
    /// You have the call. Audio starts now.
    Ok,
    /// The call is over, or another device answered first.
    Gone,
    /// From 0.23, in a group call: you're in. Audio starts now. `devices`
    /// are the others already in the call (not counting you and the device
    /// replying): connect to each of them too.
    Joined { devices: Vec<CallDevice> },
    /// From 0.23: the group call already has [`MAX_GROUP_CALL`] people.
    Full,
}

/// A device in a group call, so a new device can connect to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallDevice {
    /// The device's certificate: which device and whose it is.
    pub cert: DeviceCert,
    /// Where it was reached, as iroh addresses, so connecting doesn't wait
    /// for a lookup. May be empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addrs: Vec<String>,
}

/// The kind byte that starts an [`AudioPacket`].
const AUDIO: u8 = 1;

/// One datagram of audio: a kind byte (1), a 4-byte big-endian sequence
/// number, then the Opus payload. The sequence number goes up by one per
/// packet, so the receiver can put packets back in order and notice ones
/// that were lost. Datagrams of an unknown kind are ignored, so later
/// versions can add more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioPacket<'a> {
    pub seq: u32,
    pub opus: &'a [u8],
}

impl<'a> AudioPacket<'a> {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + self.opus.len());
        out.push(AUDIO);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(self.opus);
        out
    }

    /// `None` for a datagram of another kind, or one that's too short or
    /// too long.
    pub fn decode(datagram: &'a [u8]) -> Option<Self> {
        let (&kind, rest) = datagram.split_first()?;
        if kind != AUDIO || rest.len() < 4 || rest.len() - 4 > MAX_PAYLOAD {
            return None;
        }
        let seq = u32::from_be_bytes(rest[..4].try_into().ok()?);
        Some(Self { seq, opus: &rest[4..] })
    }
}

/// The kind byte that starts a [`StatusPacket`].
const STATUS: u8 = 2;
const STATUS_MUTED: u8 = 1;
const STATUS_SOUND_OFF: u8 = 2;
const STATUS_LEAVING: u8 = 4;
const STATUS_VIDEO: u8 = 8;
const STATUS_CAMERA: u8 = 16;
const STATUS_SCREEN: u8 = 32;

/// From 0.23: one datagram telling the other side your state: a kind byte
/// (2), then one byte of flags. Sent when it changes, and now and then
/// while it holds, since datagrams can be lost. Apps before 0.23 ignore it
/// (an unknown kind).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StatusPacket {
    /// Your microphone is off.
    pub muted: bool,
    /// You turned off sound: you hear nobody.
    pub sound_off: bool,
    /// You're hanging up, sent just before closing a group call's
    /// connections, so people hanging up at the same moment each know
    /// whether they're the last to leave.
    pub leaving: bool,
    /// From 0.27: you can show video, so the other side may send you its
    /// tracks. Never set by older apps, so they're never sent video.
    pub video: bool,
    /// From 0.27: your camera is on.
    pub camera: bool,
    /// From 0.27: you're sharing your screen.
    pub screen: bool,
}

impl StatusPacket {
    pub fn encode(&self) -> [u8; 2] {
        let mut flags = 0;
        if self.muted {
            flags |= STATUS_MUTED;
        }
        if self.sound_off {
            flags |= STATUS_SOUND_OFF;
        }
        if self.leaving {
            flags |= STATUS_LEAVING;
        }
        if self.video {
            flags |= STATUS_VIDEO;
        }
        if self.camera {
            flags |= STATUS_CAMERA;
        }
        if self.screen {
            flags |= STATUS_SCREEN;
        }
        [STATUS, flags]
    }

    /// `None` for a datagram of another kind or the wrong length. Flags this
    /// version doesn't know are ignored.
    pub fn decode(datagram: &[u8]) -> Option<Self> {
        match datagram {
            [STATUS, flags] => Some(Self {
                muted: flags & STATUS_MUTED != 0,
                sound_off: flags & STATUS_SOUND_OFF != 0,
                leaving: flags & STATUS_LEAVING != 0,
                video: flags & STATUS_VIDEO != 0,
                camera: flags & STATUS_CAMERA != 0,
                screen: flags & STATUS_SCREEN != 0,
            }),
            _ => None,
        }
    }
}

/// The first byte of a video stream.
const VIDEO: u8 = 4;
const VIDEO_KEYFRAME: u8 = 1;

/// Largest encoded frame accepted. A 1080p keyframe is far smaller.
pub const MAX_VIDEO_FRAME: usize = 4 * 1024 * 1024;
/// Longest codec string.
pub const MAX_CODEC: usize = 64;
/// Bytes in a [`VideoFrame`] header before its codec string.
const VIDEO_HEADER: usize = 1 + 1 + 1 + 4 + 8 + 2 + 2 + 1;

/// Which picture a video stream belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VideoTrack {
    /// The camera.
    Camera,
    /// A shared screen or window.
    Screen,
}

impl VideoTrack {
    fn byte(self) -> u8 {
        match self {
            VideoTrack::Camera => 0,
            VideoTrack::Screen => 1,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        match b {
            0 => Some(VideoTrack::Camera),
            1 => Some(VideoTrack::Screen),
            _ => None,
        }
    }
}

/// From 0.27: the start of a video stream, before the frame's bytes. A
/// kind byte (4), the track (0 camera, 1 screen), flags (1: a keyframe,
/// which decodes on its own), a 4-byte sequence number that goes up by one
/// per frame of the track, the frame's time in microseconds (8 bytes), its
/// width and height (2 bytes each), the codec string's length (1 byte) and
/// the codec string. Numbers are big-endian. The rest of the stream is the
/// encoded frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoFrame {
    pub track: VideoTrack,
    pub keyframe: bool,
    pub seq: u32,
    /// When the frame was captured, in microseconds on the sender's clock.
    /// Only the differences mean anything.
    pub timestamp_us: u64,
    pub width: u16,
    pub height: u16,
    /// The WebCodecs codec string the frame was encoded with.
    pub codec: String,
}

impl VideoFrame {
    /// The most bytes a video stream can hold: read no more than this.
    pub const MAX_STREAM: usize = VIDEO_HEADER + MAX_CODEC + MAX_VIDEO_FRAME;

    /// The header, then `data`: what to write on the frame's stream.
    /// `None` if the codec string is empty, too long or not plain, or the
    /// frame is empty or too big.
    pub fn encode(&self, data: &[u8]) -> Option<Vec<u8>> {
        if !valid_codec(&self.codec) || data.is_empty() || data.len() > MAX_VIDEO_FRAME {
            return None;
        }
        let mut out = Vec::with_capacity(VIDEO_HEADER + self.codec.len() + data.len());
        out.push(VIDEO);
        out.push(self.track.byte());
        out.push(if self.keyframe { VIDEO_KEYFRAME } else { 0 });
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.timestamp_us.to_be_bytes());
        out.extend_from_slice(&self.width.to_be_bytes());
        out.extend_from_slice(&self.height.to_be_bytes());
        out.push(self.codec.len() as u8);
        out.extend_from_slice(self.codec.as_bytes());
        out.extend_from_slice(data);
        Some(out)
    }

    /// Reads a whole stream: the header and the frame's bytes. `None` for
    /// anything else: another kind, an unknown track, a bad codec string, a
    /// frame that's empty or too big, or one that's cut short.
    pub fn decode(stream: &[u8]) -> Option<(Self, &[u8])> {
        if stream.len() < VIDEO_HEADER || stream[0] != VIDEO {
            return None;
        }
        let track = VideoTrack::from_byte(stream[1])?;
        let keyframe = stream[2] & VIDEO_KEYFRAME != 0;
        let seq = u32::from_be_bytes(stream[3..7].try_into().ok()?);
        let timestamp_us = u64::from_be_bytes(stream[7..15].try_into().ok()?);
        let width = u16::from_be_bytes(stream[15..17].try_into().ok()?);
        let height = u16::from_be_bytes(stream[17..19].try_into().ok()?);
        let codec_end = VIDEO_HEADER + stream[19] as usize;
        let codec = std::str::from_utf8(stream.get(VIDEO_HEADER..codec_end)?).ok()?;
        if !valid_codec(codec) {
            return None;
        }
        let data = &stream[codec_end..];
        if data.is_empty() || data.len() > MAX_VIDEO_FRAME {
            return None;
        }
        Some((Self { track, keyframe, seq, timestamp_us, width, height, codec: codec.to_owned() }, data))
    }
}

/// A codec string: a few plain characters, like `avc1.42e01f` or `vp8`.
fn valid_codec(codec: &str) -> bool {
    !codec.is_empty() && codec.len() <= MAX_CODEC && codec.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// The kind byte that starts a [`VideoCodecsPacket`].
const CODECS: u8 = 5;

/// A family of video codecs, as [`VideoCodecsPacket`] lists them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VideoCodec {
    H264,
    Vp8,
    Vp9,
    Av1,
    Hevc,
}

impl VideoCodec {
    /// Every family, in the order a sender prefers them: the newest and
    /// most efficient first.
    pub const BEST_FIRST: [VideoCodec; 5] = [VideoCodec::Av1, VideoCodec::Hevc, VideoCodec::Vp9, VideoCodec::H264, VideoCodec::Vp8];

    fn bit(self) -> u8 {
        match self {
            VideoCodec::H264 => 1,
            VideoCodec::Vp8 => 2,
            VideoCodec::Vp9 => 4,
            VideoCodec::Av1 => 8,
            VideoCodec::Hevc => 16,
        }
    }

    /// The family a WebCodecs codec string belongs to, if any.
    pub fn of(codec: &str) -> Option<Self> {
        let prefix = codec.split('.').next().unwrap_or("");
        match prefix {
            "avc1" | "avc3" => Some(VideoCodec::H264),
            "vp8" => Some(VideoCodec::Vp8),
            "vp09" | "vp9" => Some(VideoCodec::Vp9),
            "av01" => Some(VideoCodec::Av1),
            "hvc1" | "hev1" => Some(VideoCodec::Hevc),
            _ => None,
        }
    }
}

/// From 0.27: one datagram saying which codec families this device can
/// decode: a kind byte (5), then one byte with a bit for each (1 H.264,
/// 2 VP8, 4 VP9, 8 AV1, 16 HEVC). Bits a version doesn't know are ignored.
/// Apps before 0.27 ignore the datagram; a device that never sent one is
/// sent H.264 or VP8.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VideoCodecsPacket {
    pub codecs: Vec<VideoCodec>,
}

impl VideoCodecsPacket {
    pub fn encode(&self) -> [u8; 2] {
        [CODECS, self.codecs.iter().fold(0, |b, c| b | c.bit())]
    }

    /// `None` for a datagram of another kind or the wrong length.
    pub fn decode(datagram: &[u8]) -> Option<Self> {
        match datagram {
            [CODECS, bits] => Some(Self {
                codecs: VideoCodec::BEST_FIRST.into_iter().rev().filter(|c| bits & c.bit() != 0).collect(),
            }),
            _ => None,
        }
    }
}

/// The kind byte that starts a [`SharedSound`].
const SHARED_SOUND: u8 = 7;

/// From 0.43: one datagram of the sound of what someone shares, apart from
/// their voice: a kind byte (7), the sequence number (4 bytes, big endian),
/// then one 20 ms Opus packet in stereo. Sent only while their screen is on,
/// and it doesn't stop with their microphone. The sequence is its own. Apps
/// before 0.43 ignore it (an unknown kind).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedSound<'a> {
    pub seq: u32,
    pub opus: &'a [u8],
}

impl<'a> SharedSound<'a> {
    /// `None` without a packet, or with one too long for a datagram.
    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.opus.is_empty() || self.opus.len() > MAX_PAYLOAD {
            return None;
        }
        Some([&[SHARED_SOUND][..], &self.seq.to_be_bytes(), self.opus].concat())
    }

    pub fn decode(datagram: &'a [u8]) -> Option<Self> {
        let (&kind, rest) = datagram.split_first()?;
        if kind != SHARED_SOUND || rest.len() < 5 || rest.len() - 4 > MAX_PAYLOAD {
            return None;
        }
        let seq = u32::from_be_bytes(rest[..4].try_into().ok()?);
        Some(Self { seq, opus: &rest[4..] })
    }
}

/// The kind byte that starts a [`KeyframeRequest`].
const KEYFRAME_REQUEST: u8 = 6;

/// From 0.39: one datagram asking the other side for a keyframe of one of
/// its tracks, because this device can't decode the track without one: a
/// kind byte (6), then the track's byte as in a [`VideoFrame`]. Apps before
/// 0.39 ignore it (an unknown kind).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyframeRequest {
    pub track: VideoTrack,
}

impl KeyframeRequest {
    pub fn encode(&self) -> [u8; 2] {
        [KEYFRAME_REQUEST, self.track.byte()]
    }

    /// `None` for a datagram of another kind or the wrong length, or a
    /// track this version doesn't know.
    pub fn decode(datagram: &[u8]) -> Option<Self> {
        match datagram {
            [KEYFRAME_REQUEST, track] => Some(Self { track: VideoTrack::from_byte(*track)? }),
            _ => None,
        }
    }
}

/// The kind byte that starts a [`NetworkPacket`].
const NETWORK: u8 = 3;
const NET_UDP_KNOWN: u8 = 1;
const NET_UDP: u8 = 2;
const NET_NAT_KNOWN: u8 = 4;
const NET_STRICT_NAT: u8 = 8;
const NET_TAILSCALE: u8 = 16;

/// From 0.25: one datagram telling the other side about your network, so
/// both can tell why the call is relayed: a kind byte (3), then one byte of
/// flags. Sent now and then, since datagrams can be lost and networks
/// change. Apps before 0.25 ignore it (an unknown kind).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetworkPacket {
    /// UDP gets out of your network, which direct connections need. `None`
    /// until your device has checked.
    pub udp: Option<bool>,
    /// Your router gives each connection a different outside address (a
    /// strict or carrier-grade NAT), which hole punching can't get through
    /// when the other side has one too. `None` until known.
    pub strict_nat: Option<bool>,
    /// You're on Tailscale, which connects its devices directly.
    pub tailscale: bool,
}

impl NetworkPacket {
    pub fn encode(&self) -> [u8; 2] {
        let mut flags = 0;
        if let Some(udp) = self.udp {
            flags |= NET_UDP_KNOWN;
            if udp {
                flags |= NET_UDP;
            }
        }
        if let Some(strict) = self.strict_nat {
            flags |= NET_NAT_KNOWN;
            if strict {
                flags |= NET_STRICT_NAT;
            }
        }
        if self.tailscale {
            flags |= NET_TAILSCALE;
        }
        [NETWORK, flags]
    }

    /// `None` for a datagram of another kind or the wrong length. Flags this
    /// version doesn't know are ignored.
    pub fn decode(datagram: &[u8]) -> Option<Self> {
        match datagram {
            [NETWORK, flags] => Some(Self {
                udp: (flags & NET_UDP_KNOWN != 0).then_some(flags & NET_UDP != 0),
                strict_nat: (flags & NET_NAT_KNOWN != 0).then_some(flags & NET_STRICT_NAT != 0),
                tailscale: flags & NET_TAILSCALE != 0,
            }),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dm::{decode_frame_body, encode_frame};
    use crate::identity::{DeviceKey, RecoveryWords};

    #[test]
    fn shared_sound_is_told_apart_from_a_voice() {
        let sound = SharedSound { seq: 9, opus: &[1, 2, 3] };
        let data = sound.encode().unwrap();
        assert_eq!(SharedSound::decode(&data), Some(sound));
        assert_eq!(AudioPacket::decode(&data), None);
        assert_eq!(SharedSound::decode(&data[..5]), None);
        assert_eq!(SharedSound { seq: 0, opus: &[] }.encode(), None);
        assert_eq!(SharedSound { seq: 0, opus: &[0; MAX_PAYLOAD + 1] }.encode(), None);
    }

    #[test]
    fn audio_packets_round_trip() {
        let p = AudioPacket { seq: 0x0102_0304, opus: &[9, 8, 7] };
        let bytes = p.encode();
        assert_eq!(bytes, vec![1, 1, 2, 3, 4, 9, 8, 7]);
        assert_eq!(AudioPacket::decode(&bytes), Some(p));
    }

    #[test]
    fn other_datagrams_are_ignored() {
        assert_eq!(AudioPacket::decode(&[]), None);
        assert_eq!(AudioPacket::decode(&[1, 0, 0]), None);
        assert_eq!(AudioPacket::decode(&[2, 0, 0, 0, 1, 5]), None);
        let big = AudioPacket { seq: 1, opus: &[0; MAX_PAYLOAD + 1] }.encode();
        assert_eq!(AudioPacket::decode(&big), None);
    }

    #[test]
    fn answers_are_framed_json() {
        let cert = RecoveryWords::generate().identity().certify(&DeviceKey::generate(), 1);
        let a = Answer { from: cert, call: "k".into() };
        let frame = encode_frame(&a).unwrap();
        assert_eq!(decode_frame_body::<Answer>(&frame[4..]).unwrap(), a);
        assert_eq!(serde_json::to_string(&Answered::Gone).unwrap(), r#"{"type":"gone"}"#);
    }

    #[test]
    fn status_packets_round_trip() {
        let p = StatusPacket { muted: true, sound_off: false, leaving: true, ..Default::default() };
        assert_eq!(p.encode(), [2, 5]);
        assert_eq!(StatusPacket::decode(&p.encode()), Some(p));
        // Audio isn't a status, and a status isn't audio.
        assert_eq!(StatusPacket::decode(&[1, 0, 0, 0, 1, 5]), None);
        assert_eq!(AudioPacket::decode(&p.encode()), None);
        // Flags from a later version are ignored.
        assert_eq!(StatusPacket::decode(&[2, 0x80]), Some(StatusPacket::default()));
    }

    #[test]
    fn video_and_its_tracks_are_status_flags() {
        let p = StatusPacket { video: true, camera: true, ..Default::default() };
        assert_eq!(p.encode(), [2, 8 | 16]);
        assert_eq!(StatusPacket::decode(&p.encode()), Some(p));
        let sharing = StatusPacket { video: true, screen: true, ..Default::default() };
        assert_eq!(StatusPacket::decode(&sharing.encode()), Some(sharing));
        // An older app's status says it can't show video.
        assert!(!StatusPacket::decode(&[2, 1]).unwrap().video);
    }

    fn frame() -> VideoFrame {
        VideoFrame {
            track: VideoTrack::Screen,
            keyframe: true,
            seq: 7,
            timestamp_us: 0x0102_0304_0506_0708,
            width: 1920,
            height: 1080,
            codec: "avc1.42e01f".into(),
        }
    }

    #[test]
    fn video_frames_round_trip() {
        let f = frame();
        let bytes = f.encode(&[1, 2, 3]).unwrap();
        assert_eq!(&bytes[..3], &[4, 1, 1]);
        assert_eq!(bytes[19] as usize, "avc1.42e01f".len());
        let (got, data) = VideoFrame::decode(&bytes).unwrap();
        assert_eq!(got, f);
        assert_eq!(data, &[1, 2, 3]);
        let camera = VideoFrame { track: VideoTrack::Camera, keyframe: false, codec: "vp8".into(), ..frame() };
        let (got, _) = VideoFrame::decode(&camera.encode(&[9]).unwrap()).unwrap();
        assert_eq!(got, camera);
    }

    #[test]
    fn codec_lists_round_trip_and_name_families() {
        let p = VideoCodecsPacket { codecs: vec![VideoCodec::H264, VideoCodec::Vp8, VideoCodec::Av1] };
        assert_eq!(p.encode(), [5, 1 | 2 | 8]);
        let got = VideoCodecsPacket::decode(&p.encode()).unwrap();
        assert_eq!(got.codecs.len(), 3);
        assert!(got.codecs.contains(&VideoCodec::Av1));
        // Bits from a later version are ignored, and other datagrams aren't lists.
        assert_eq!(VideoCodecsPacket::decode(&[5, 0x80]).unwrap().codecs, vec![]);
        assert_eq!(VideoCodecsPacket::decode(&[2, 1]), None);
        assert_eq!(StatusPacket::decode(&p.encode()), None);
        for (s, c) in [("avc1.640028", VideoCodec::H264), ("vp8", VideoCodec::Vp8), ("vp09.00.40.08", VideoCodec::Vp9), ("av01.0.08M.08", VideoCodec::Av1), ("hvc1.1.6.L120.B0", VideoCodec::Hevc)] {
            assert_eq!(VideoCodec::of(s), Some(c), "{s}");
        }
        assert_eq!(VideoCodec::of("mp4a.40.2"), None);
    }

    #[test]
    fn keyframe_requests_round_trip() {
        for (track, byte) in [(VideoTrack::Camera, 0), (VideoTrack::Screen, 1)] {
            let p = KeyframeRequest { track };
            assert_eq!(p.encode(), [6, byte]);
            assert_eq!(KeyframeRequest::decode(&p.encode()), Some(p));
            // Older apps see a kind they don't know.
            assert_eq!(StatusPacket::decode(&p.encode()), None);
            assert_eq!(VideoCodecsPacket::decode(&p.encode()), None);
            assert_eq!(NetworkPacket::decode(&p.encode()), None);
            assert_eq!(AudioPacket::decode(&p.encode()), None);
        }
        // A track from a later version, other kinds and other lengths.
        assert_eq!(KeyframeRequest::decode(&[6, 9]), None);
        assert_eq!(KeyframeRequest::decode(&[2, 0]), None);
        assert_eq!(KeyframeRequest::decode(&[6]), None);
        assert_eq!(KeyframeRequest::decode(&[6, 0, 0]), None);
    }

    #[test]
    fn bad_video_frames_are_refused() {
        let ok = frame().encode(&[1]).unwrap();
        // Cut short, or no frame at all.
        assert_eq!(VideoFrame::decode(&ok[..10]), None);
        assert_eq!(VideoFrame::decode(&ok[..ok.len() - 1]), None);
        assert_eq!(frame().encode(&[]), None);
        // Another kind, or an unknown track.
        let mut other = ok.clone();
        other[0] = 2;
        assert_eq!(VideoFrame::decode(&other), None);
        let mut track = ok.clone();
        track[1] = 9;
        assert_eq!(VideoFrame::decode(&track), None);
        // Codec strings: plain, short, not empty.
        let long = "a".repeat(MAX_CODEC + 1);
        for codec in ["", "avc1 42e01f", "vp8\n", long.as_str()] {
            assert_eq!(VideoFrame { codec: codec.into(), ..frame() }.encode(&[1]), None, "{codec:?}");
        }
        let mut sneaky = ok.clone();
        sneaky[20] = b'\n';
        assert_eq!(VideoFrame::decode(&sneaky), None);
        // Too big.
        assert_eq!(frame().encode(&vec![0; MAX_VIDEO_FRAME + 1]), None);
        // Audio isn't video.
        assert_eq!(VideoFrame::decode(&AudioPacket { seq: 1, opus: &[0; 30] }.encode()), None);
    }

    #[test]
    fn network_packets_round_trip() {
        let p = NetworkPacket { udp: Some(true), strict_nat: Some(true), tailscale: false };
        assert_eq!(p.encode(), [3, 1 | 2 | 4 | 8]);
        assert_eq!(NetworkPacket::decode(&p.encode()), Some(p));
        // Not checked yet is told apart from no.
        let unknown = NetworkPacket::default();
        assert_eq!(unknown.encode(), [3, 0]);
        assert_eq!(NetworkPacket::decode(&[3, 1]).unwrap().udp, Some(false));
        assert_eq!(NetworkPacket::decode(&[3, 0]).unwrap().udp, None);
        // It isn't a status or audio, and they aren't it.
        assert_eq!(StatusPacket::decode(&p.encode()), None);
        assert_eq!(AudioPacket::decode(&p.encode()), None);
        assert_eq!(NetworkPacket::decode(&[2, 1]), None);
        // Flags from a later version are ignored.
        assert_eq!(NetworkPacket::decode(&[3, 0x80]), Some(NetworkPacket::default()));
    }

    #[test]
    fn group_call_replies_are_framed_json() {
        let cert = RecoveryWords::generate().identity().certify(&DeviceKey::generate(), 1);
        let joined = Answered::Joined { devices: vec![CallDevice { cert, addrs: vec!["1.2.3.4:5".into()] }] };
        let frame = encode_frame(&joined).unwrap();
        assert_eq!(decode_frame_body::<Answered>(&frame[4..]).unwrap(), joined);
        assert_eq!(serde_json::to_string(&Answered::Full).unwrap(), r#"{"type":"full"}"#);
        // Replies from 0.20 still read.
        assert_eq!(serde_json::from_str::<Answered>(r#"{"type":"ok"}"#).unwrap(), Answered::Ok);
    }

    #[test]
    fn a_frame_is_twenty_milliseconds() {
        assert_eq!(FRAME_SAMPLES, 960);
    }
}
