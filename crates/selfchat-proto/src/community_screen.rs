//! Optional screen sharing and game activity inside one voice channel.
//! The app sends a presence datagram every two seconds. The server echoes
//! it to acknowledge support and forwards it only to other participating
//! seats in this community and channel. Forget it after six seconds.
//! Each low-priority unidirectional stream carries one screen frame.
//! Check the seat AND channel against the connection before forwarding.
//! The channel matters because a moderator can move a seat without changing its id.
use crate::call::{VideoFrame, VideoTrack};
use serde::{Deserialize, Serialize};

const PRESENCE: u8 = 18;
const SCREEN: u8 = 19;
pub const MAX_PRESENCE: usize = 1024;
pub const MAX_SCREEN: usize = VideoFrame::MAX_STREAM + 261;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GameActivity {
    pub title: String,
    pub details: String,
    pub join: String,
    /// Unix seconds when you started playing.
    pub started: u64,
}

impl GameActivity {
    pub fn valid(&self) -> bool {
        !self.title.trim().is_empty()
            && self.title.len() <= 96
            && self.details.len() <= 160
            && self.join.len() <= 512
            && (self.join.is_empty() || self.join.starts_with("https://"))
            && ![&self.title, &self.details, &self.join]
                .iter()
                .any(|s| s.chars().any(char::is_control))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Presence {
    pub seat: u32,
    pub channel: String,
    pub screen: bool,
    pub game: Option<GameActivity>,
}

impl Presence {
    pub fn encode(&self) -> Option<Vec<u8>> {
        if self.channel.is_empty()
            || self.channel.len() > 255
            || self.game.as_ref().is_some_and(|g| !g.valid())
        {
            return None;
        }
        let mut bytes = vec![PRESENCE];
        serde_json::to_writer(&mut bytes, self).ok()?;
        (bytes.len() <= MAX_PRESENCE).then_some(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_PRESENCE || bytes.first() != Some(&PRESENCE) {
            return None;
        }
        let p: Self = serde_json::from_slice(&bytes[1..]).ok()?;
        p.encode()?;
        Some(p)
    }
}

pub struct Screen<'a> {
    pub seat: u32,
    pub channel: &'a str,
    pub frame: &'a [u8],
}

impl<'a> Screen<'a> {
    pub fn encode(&self) -> Option<Vec<u8>> {
        let n = u8::try_from(self.channel.len()).ok()?;
        if n == 0 || VideoFrame::decode(self.frame)?.0.track != VideoTrack::Screen {
            return None;
        }
        Some(
            [
                &[SCREEN, n][..],
                &self.seat.to_be_bytes(),
                self.channel.as_bytes(),
                self.frame,
            ]
            .concat(),
        )
    }

    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        if bytes.first() != Some(&SCREEN) || bytes.len() > MAX_SCREEN {
            return None;
        }
        let end = 6 + *bytes.get(1)? as usize;
        let channel = std::str::from_utf8(bytes.get(6..end)?).ok()?;
        let frame = bytes.get(end..)?;
        if channel.is_empty() || VideoFrame::decode(frame)?.0.track != VideoTrack::Screen {
            return None;
        }
        Some(Self {
            seat: u32::from_be_bytes(bytes[2..6].try_into().ok()?),
            channel,
            frame,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presence_is_bounded_and_optional() {
        let mut p = Presence {
            seat: 4,
            channel: "games".into(),
            screen: true,
            game: None,
        };
        assert_eq!(Presence::decode(&p.encode().unwrap()), Some(p.clone()));
        p.game = Some(GameActivity {
            title: "Chess".into(),
            details: "Round 2".into(),
            join: "https://example.org/play".into(),
            started: 30,
        });
        assert_eq!(Presence::decode(&p.encode().unwrap()), Some(p.clone()));
        p.game.as_mut().unwrap().join = "file:///local".into();
        assert!(p.encode().is_none());
        assert!(Presence::decode(&[PRESENCE; MAX_PRESENCE + 1]).is_none());
    }

    #[test]
    fn only_whole_screen_frames_with_a_seat_and_channel() {
        let mut video = VideoFrame {
            track: VideoTrack::Screen,
            keyframe: true,
            seq: 3,
            timestamp_us: 5,
            width: 640,
            height: 360,
            codec: "vp8".into(),
        };
        let frame = video.encode(&[1]).unwrap();
        let screen = Screen {
            seat: 42,
            channel: "games",
            frame: &frame,
        };
        let bytes = screen.encode().unwrap();
        for n in 0..bytes.len() {
            assert!(Screen::decode(&bytes[..n]).is_none());
        }
        let read = Screen::decode(&bytes).unwrap();
        assert_eq!(
            (read.seat, read.channel, read.frame),
            (42, "games", &frame[..])
        );
        video.track = VideoTrack::Camera;
        assert!(Screen {
            frame: &video.encode(&[1]).unwrap(),
            ..screen
        }
        .encode()
        .is_none());
    }
}
