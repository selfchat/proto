//! Roles and permissions in a community, and the one function that decides
//! what someone may do somewhere ([`permissions`]). It's here, in the
//! shared protocol, so the community server (which enforces it) and the
//! app (which shows only what you can do) always agree.
//!
//! **Roles** have a name, an optional colour, a position (higher is above)
//! and permissions. Every community has the built-in [`EVERYONE`] role at
//! position 0, which every member has. The owner is above every role and
//! may do everything.
//!
//! **Overrides** change what roles (or one member) may do in a category or
//! channel: each [`PermissionOverride`] allows some permissions and denies
//! others; anything it doesn't name follows the community. A channel
//! [`follows its category`](crate::community::Channel::follows_category)
//! until it gets overrides of its own.
//!
//! Order, lowest first: the roles' permissions together; then overrides for
//! [`EVERYONE`]; then the member's other roles' overrides (denies, then
//! allows); then the member's own override. [`Permission::ManageCommunity`]
//! allows everything everywhere. Without [`Permission::ViewChannel`] in a
//! channel, nothing else is allowed there.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// The role every member has.
pub const EVERYONE: &str = "everyone";

/// The ready-made colours a role can have, by name. A role can also have a
/// colour of its own ([`valid_role_color`]).
pub const ROLE_COLORS: &[&str] = &["volt", "aqua", "sky", "lilac", "rose", "amber"];

/// Whether `color` can be a role's colour: one of [`ROLE_COLORS`], or
/// `#rrggbb` (lowercase) on servers with the `"roleColors"` feature. Apps
/// that don't know the colour show the usual text colour instead.
pub fn valid_role_color(color: &str) -> bool {
    ROLE_COLORS.contains(&color) || (crate::dm::hex_color(color) && !color.bytes().any(|b| b.is_ascii_uppercase()))
}

/// Something a role can let people do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub enum Permission {
    /// See a channel and read its messages.
    ViewChannel,
    SendMessages,
    AttachFiles,
    AddReactions,
    /// Mention every member at once.
    MentionEveryone,
    /// Delete and pin other people's messages.
    ManageMessages,
    JoinVoice,
    Speak,
    /// Turn off someone else's microphone in a voice channel.
    MuteOthers,
    /// Move someone to another voice channel.
    MoveOthers,
    /// Add, change, move and delete channels and categories, and their
    /// overrides.
    ManageChannels,
    /// Make, change and give roles below your own.
    ManageRoles,
    /// Make invites.
    Invite,
    RemoveMembers,
    BanMembers,
    /// Add, rename and remove the community's own emoji.
    ManageEmoji,
    /// See which version the community server runs. It tells people what
    /// the server is running, so nobody has it unless they're given it.
    SeeServerVersion,
    /// Everything, everywhere, like the owner (except removing the owner).
    ManageCommunity,
    /// A permission a newer server knows: never allowed by this copy.
    #[serde(other)]
    Unknown,
}

impl Permission {
    /// Every permission, in the order apps list them.
    pub const ALL: &'static [Permission] = &[
        Permission::ViewChannel,
        Permission::SendMessages,
        Permission::AttachFiles,
        Permission::AddReactions,
        Permission::MentionEveryone,
        Permission::ManageMessages,
        Permission::JoinVoice,
        Permission::Speak,
        Permission::MuteOthers,
        Permission::MoveOthers,
        Permission::ManageChannels,
        Permission::ManageRoles,
        Permission::Invite,
        Permission::RemoveMembers,
        Permission::BanMembers,
        Permission::ManageEmoji,
        Permission::SeeServerVersion,
        Permission::ManageCommunity,
    ];

    /// Whether a channel or category override can change it. The others
    /// (roles, members, the community) only follow roles.
    pub fn per_channel(self) -> bool {
        matches!(
            self,
            Permission::ViewChannel
                | Permission::SendMessages
                | Permission::AttachFiles
                | Permission::AddReactions
                | Permission::MentionEveryone
                | Permission::ManageMessages
                | Permission::JoinVoice
                | Permission::Speak
                | Permission::MuteOthers
                | Permission::MoveOthers
                | Permission::ManageChannels
        )
    }

    /// What [`EVERYONE`] may do in a new community.
    pub const EVERYONE_DEFAULT: &'static [Permission] = &[
        Permission::ViewChannel,
        Permission::SendMessages,
        Permission::AttachFiles,
        Permission::AddReactions,
        Permission::JoinVoice,
        Permission::Speak,
        Permission::Invite,
    ];

    /// What the Moderators role a new community starts with may do, on top
    /// of [`Self::EVERYONE_DEFAULT`].
    pub const MODERATOR_DEFAULT: &'static [Permission] = &[
        Permission::MentionEveryone,
        Permission::ManageMessages,
        Permission::MuteOthers,
        Permission::MoveOthers,
        Permission::ManageChannels,
        Permission::RemoveMembers,
        Permission::BanMembers,
    ];
}

/// A role in a community.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct CommunityRole {
    /// [`EVERYONE`] for the built-in role, otherwise random.
    pub id: String,
    pub name: String,
    /// One of [`ROLE_COLORS`], or a colour of its own as `#rrggbb`
    /// ([`valid_role_color`]): names of people with this role show in it
    /// (the highest role with a colour wins). Each app draws it readable on
    /// its own theme.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    /// Higher is above; [`EVERYONE`] is 0.
    pub position: u32,
    /// Members with it show in their own group in the member list.
    #[serde(default)]
    pub listed: bool,
    #[serde(default)]
    pub permissions: Vec<Permission>,
}

/// Who an override is for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum OverrideTarget {
    Role { id: String },
    Member { identity: String },
}

/// What one role or member may do differently in a category or channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct PermissionOverride {
    pub who: OverrideTarget,
    #[serde(default)]
    pub allow: Vec<Permission>,
    #[serde(default)]
    pub deny: Vec<Permission>,
}

/// Where a permission is asked about.
#[derive(Debug, Clone, Copy, Default)]
pub struct Place<'a> {
    /// The category's overrides, if the place is in (or is) a category.
    pub category: Option<&'a [PermissionOverride]>,
    /// The channel's own overrides and whether it follows its category
    /// instead, if the place is a channel.
    pub channel: Option<(&'a [PermissionOverride], bool)>,
}

impl<'a> Place<'a> {
    /// The community as a whole: roles only.
    pub fn community() -> Self {
        Self::default()
    }

    pub fn category(overrides: &'a [PermissionOverride]) -> Self {
        Self { category: Some(overrides), channel: None }
    }

    pub fn channel(
        overrides: &'a [PermissionOverride],
        follows_category: bool,
        category: Option<&'a [PermissionOverride]>,
    ) -> Self {
        Self { category, channel: Some((overrides, follows_category)) }
    }

    fn overrides(&self) -> Option<&'a [PermissionOverride]> {
        match (self.channel, self.category) {
            (Some((_, true)), Some(category)) => Some(category),
            (Some((own, _)), _) => Some(own),
            (None, category) => category,
        }
    }

    fn is_channel(&self) -> bool {
        self.channel.is_some()
    }
}

/// Someone in a community, as [`permissions`] needs them.
#[derive(Debug, Clone, Copy)]
pub struct Who<'a> {
    pub identity: &'a str,
    /// The community's owner.
    pub owner: bool,
    /// Their roles, besides [`EVERYONE`].
    pub roles: &'a [String],
}

/// What `who` may do at `place`, given the community's `roles`.
pub fn permissions(who: Who<'_>, roles: &[CommunityRole], place: Place<'_>) -> BTreeSet<Permission> {
    let all = || Permission::ALL.iter().copied().collect::<BTreeSet<_>>();
    if who.owner {
        return all();
    }
    let has = |id: &str| id == EVERYONE || who.roles.iter().any(|r| r == id);
    let mut set: BTreeSet<Permission> = roles
        .iter()
        .filter(|r| has(&r.id))
        .flat_map(|r| r.permissions.iter().copied())
        .filter(|p| *p != Permission::Unknown)
        .collect();
    if set.contains(&Permission::ManageCommunity) {
        return all();
    }
    if let Some(overrides) = place.overrides() {
        let apply = |set: &mut BTreeSet<Permission>, deny: &mut dyn Iterator<Item = Permission>, allow: &mut dyn Iterator<Item = Permission>| {
            for p in deny.filter(|p| p.per_channel()) {
                set.remove(&p);
            }
            for p in allow.filter(|p| p.per_channel()) {
                set.insert(p);
            }
        };
        let everyone = overrides.iter().filter(|o| matches!(&o.who, OverrideTarget::Role { id } if id == EVERYONE));
        let theirs: Vec<&PermissionOverride> = overrides
            .iter()
            .filter(|o| matches!(&o.who, OverrideTarget::Role { id } if id != EVERYONE && has(id)))
            .collect();
        let mine = overrides.iter().filter(|o| matches!(&o.who, OverrideTarget::Member { identity } if identity == who.identity));
        for o in everyone {
            apply(&mut set, &mut o.deny.iter().copied(), &mut o.allow.iter().copied());
        }
        apply(
            &mut set,
            &mut theirs.iter().flat_map(|o| o.deny.iter().copied()),
            &mut theirs.iter().flat_map(|o| o.allow.iter().copied()),
        );
        for o in mine {
            apply(&mut set, &mut o.deny.iter().copied(), &mut o.allow.iter().copied());
        }
    }
    if place.is_channel() && !set.contains(&Permission::ViewChannel) {
        set.retain(|p| !p.per_channel());
    }
    set
}

/// Where someone stands: the position of their highest role, above every
/// role for the owner. You can only manage roles, and remove people,
/// strictly below you.
pub fn rank(who: Who<'_>, roles: &[CommunityRole]) -> u32 {
    if who.owner {
        return u32::MAX;
    }
    roles.iter().filter(|r| who.roles.iter().any(|id| id == &r.id)).map(|r| r.position).max().unwrap_or(0)
}

/// The colour someone's name shows in: their highest role with one.
pub fn role_color<'a>(member_roles: &[String], roles: &'a [CommunityRole]) -> Option<&'a str> {
    roles
        .iter()
        .filter(|r| member_roles.iter().any(|id| id == &r.id) && r.color.is_some())
        .max_by_key(|r| r.position)
        .and_then(|r| r.color.as_deref())
}

/// A report of a message or a person, for a community's moderators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub id: String,
    pub community: String,
    /// Who reported, by identity.
    pub by: String,
    /// The person reported: the message's author, or whoever was reported.
    pub identity: String,
    /// The message reported, if it was one, and its text when reported (it
    /// may be edited or deleted since).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    #[serde(default)]
    pub text: String,
    /// What the reporter said, at most [`crate::community::limits::TOPIC`] characters.
    #[serde(default)]
    pub reason: String,
    /// Seconds since the epoch.
    pub at: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use Permission::*;

    fn role(id: &str, position: u32, permissions: &[Permission]) -> CommunityRole {
        CommunityRole { id: id.into(), name: id.into(), color: None, position, listed: false, permissions: permissions.to_vec() }
    }

    fn roles() -> Vec<CommunityRole> {
        vec![
            role(EVERYONE, 0, &[ViewChannel, SendMessages, AddReactions, Invite]),
            role("mods", 2, &[ManageMessages, RemoveMembers]),
            role("helpers", 1, &[AttachFiles]),
        ]
    }

    fn who<'a>(identity: &'a str, roles: &'a [String]) -> Who<'a> {
        Who { identity, owner: false, roles }
    }

    fn deny(who: OverrideTarget, p: &[Permission]) -> PermissionOverride {
        PermissionOverride { who, allow: vec![], deny: p.to_vec() }
    }

    fn allow(who: OverrideTarget, p: &[Permission]) -> PermissionOverride {
        PermissionOverride { who, allow: p.to_vec(), deny: vec![] }
    }

    fn everyone() -> OverrideTarget {
        OverrideTarget::Role { id: EVERYONE.into() }
    }

    #[test]
    fn roles_add_up_and_the_owner_may_do_everything() {
        let roles = roles();
        let none: Vec<String> = vec![];
        let mods = vec!["mods".to_string()];
        let plain = permissions(who("alice", &none), &roles, Place::community());
        assert!(plain.contains(&SendMessages) && !plain.contains(&ManageMessages));
        let modded = permissions(who("bob", &mods), &roles, Place::community());
        assert!(modded.contains(&SendMessages) && modded.contains(&ManageMessages));
        let owner = Who { identity: "carol", owner: true, roles: &none };
        assert_eq!(permissions(owner, &roles, Place::community()).len(), Permission::ALL.len());
    }

    #[test]
    fn manage_community_allows_everything() {
        let mut roles = roles();
        roles.push(role("admins", 3, &[ManageCommunity]));
        let admins = vec!["admins".to_string()];
        let hidden = [deny(everyone(), &[ViewChannel])];
        let set = permissions(who("dave", &admins), &roles, Place::channel(&hidden, false, None));
        assert!(set.contains(&ViewChannel) && set.contains(&BanMembers));
    }

    #[test]
    fn a_channel_can_hide_from_everyone_but_a_role() {
        let roles = roles();
        let none: Vec<String> = vec![];
        let mods = vec!["mods".to_string()];
        let own = [deny(everyone(), &[ViewChannel]), allow(OverrideTarget::Role { id: "mods".into() }, &[ViewChannel])];
        let place = Place::channel(&own, false, None);
        let alice = permissions(who("alice", &none), &roles, place);
        assert!(!alice.iter().any(|p| p.per_channel()), "nothing in a channel you can't see");
        assert!(alice.contains(&Invite), "what isn't about the channel stays");
        assert!(permissions(who("bob", &mods), &roles, place).contains(&SendMessages));
    }

    #[test]
    fn a_member_override_wins_over_their_roles() {
        let roles = roles();
        let mods = vec!["mods".to_string()];
        let own = [
            allow(OverrideTarget::Role { id: "mods".into() }, &[ManageMessages]),
            deny(OverrideTarget::Member { identity: "bob".into() }, &[SendMessages]),
        ];
        let set = permissions(who("bob", &mods), &roles, Place::channel(&own, false, None));
        assert!(!set.contains(&SendMessages) && set.contains(&ManageMessages));
    }

    #[test]
    fn a_channel_follows_its_category_until_it_has_its_own() {
        let roles = roles();
        let none: Vec<String> = vec![];
        let category = [deny(everyone(), &[SendMessages])];
        let own = [allow(everyone(), &[AttachFiles])];
        let following = permissions(who("alice", &none), &roles, Place::channel(&own, true, Some(&category)));
        assert!(!following.contains(&SendMessages) && !following.contains(&AttachFiles));
        let not = permissions(who("alice", &none), &roles, Place::channel(&own, false, Some(&category)));
        assert!(not.contains(&SendMessages) && not.contains(&AttachFiles));
    }

    #[test]
    fn overrides_cant_touch_community_permissions() {
        let roles = roles();
        let none: Vec<String> = vec![];
        let own = [allow(everyone(), &[BanMembers, ManageRoles])];
        let set = permissions(who("alice", &none), &roles, Place::channel(&own, false, None));
        assert!(!set.contains(&BanMembers) && !set.contains(&ManageRoles));
    }

    #[test]
    fn rank_and_colour_come_from_the_highest_role() {
        let mut roles = roles();
        roles[1].color = Some("sky".into());
        roles[2].color = Some("rose".into());
        let both = vec!["helpers".to_string(), "mods".to_string()];
        assert_eq!(rank(who("bob", &both), &roles), 2);
        assert_eq!(role_color(&both, &roles), Some("sky"));
        let none: Vec<String> = vec![];
        assert_eq!(rank(who("alice", &none), &roles), 0);
        assert_eq!(rank(Who { identity: "c", owner: true, roles: &none }, &roles), u32::MAX);
    }

    #[test]
    fn unknown_permissions_are_never_allowed() {
        let p: Vec<Permission> = serde_json::from_str(r#"["sendMessages","flyToTheMoon"]"#).unwrap();
        assert_eq!(p, vec![SendMessages, Unknown]);
        let roles = vec![role(EVERYONE, 0, &p)];
        let none: Vec<String> = vec![];
        assert!(!permissions(who("a", &none), &roles, Place::community()).contains(&Unknown));
    }

    #[test]
    fn a_role_can_have_a_colour_of_its_own() {
        for ok in ["volt", "amber", "#12ab9f"] {
            assert!(valid_role_color(ok), "{ok}");
        }
        for no in ["", "green", "#12AB9F", "#12ab9", "12ab9f", "gradient:#111111,#222222,90", "#12ab9f;x"] {
            assert!(!valid_role_color(no), "{no}");
        }
    }

    #[test]
    fn the_servers_version_is_for_people_given_it() {
        let none: Vec<String> = vec![];
        let plain = role(EVERYONE, 0, Permission::EVERYONE_DEFAULT);
        let moderators = role("mods", 1, Permission::MODERATOR_DEFAULT);
        let keepers = role("keepers", 2, &[SeeServerVersion]);
        let managers = role("managers", 3, &[ManageCommunity]);
        let roles = [managers, keepers, moderators, plain];
        let sees = |ids: &[&str], owner: bool| {
            let ids: Vec<String> = ids.iter().map(|s| s.to_string()).collect();
            permissions(Who { identity: "a", owner, roles: &ids }, &roles, Place::community()).contains(&SeeServerVersion)
        };
        assert!(!sees(&[], false));
        assert!(!sees(&["mods"], false), "moderators don't have it to start with");
        assert!(sees(&["keepers"], false));
        assert!(sees(&["managers"], false));
        assert!(permissions(Who { identity: "a", owner: true, roles: &none }, &roles, Place::community()).contains(&SeeServerVersion));
        assert!(!SeeServerVersion.per_channel());
        assert_eq!(serde_json::to_value(SeeServerVersion).unwrap(), "seeServerVersion");
    }
}
