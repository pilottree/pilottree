//! An AI's permissions.

mod common;

use common::*;
use pilottree_core::authz::{AiPolicy, Effect, Verdict};

/// Every combination of the three things an AI's permission is the strictest
/// of, against expected answers written out by hand.
///
/// Rows: the node's AI policy and the capability's class. Columns: what the
/// owner gets (allow, approval, deny), and within each the grant made to the
/// owner's AI (none, allow, approval, deny). A = allow, P = approval, D = deny.
#[test]
fn the_ai_matrix() {
    #[rustfmt::skip]
    let expected: [(AiPolicy, &str, &str); 8] = [
        //                          owner: allow  approval  deny
        //                       AI grant: -APD   -APD      -APD
        (AiPolicy::Off,      READ,        "DDDD   DDDD      DDDD"),
        (AiPolicy::Off,      EXEC,        "DDDD   DDDD      DDDD"),
        (AiPolicy::Read,     READ,        "AAPD   PPPD      DDDD"),
        (AiPolicy::Read,     EXEC,        "DDDD   DDDD      DDDD"),
        (AiPolicy::Approval, READ,        "AAPD   PPPD      DDDD"),
        (AiPolicy::Approval, EXEC,        "PPPD   PPPD      DDDD"),
        (AiPolicy::Full,     READ,        "AAPD   PPPD      DDDD"),
        (AiPolicy::Full,     EXEC,        "AAPD   PPPD      DDDD"),
    ];
    let owner_effects = [Effect::Allow, Effect::Approval, Effect::Deny];
    let ai_grants = [
        None,
        Some(Effect::Allow),
        Some(Effect::Approval),
        Some(Effect::Deny),
    ];

    let mut checked = 0;
    for (policy, capability, row) in expected {
        let mut cells = row.chars().filter(|cell| !cell.is_whitespace());
        for owner_effect in owner_effects {
            for ai_grant in ai_grants {
                let mut world = World::tree(&[(1, 0)]);
                world.policy(1, policy);
                world.grant(user(1), 0, VIEW, Effect::Allow);
                world.grant(user(1), 1, capability, owner_effect);
                if let Some(effect) = ai_grant {
                    world.grant(ai_of(1), 1, capability, effect);
                }
                let expected_effect = match cells.next().expect("twelve cells in a row") {
                    'A' => Effect::Allow,
                    'P' => Effect::Approval,
                    'D' => Effect::Deny,
                    other => panic!("unexpected cell {other}"),
                };
                assert_eq!(
                    world.effect(ai(1), 1, capability),
                    expected_effect,
                    "policy {policy:?}, {capability}, owner {owner_effect:?}, AI grant {ai_grant:?}"
                );
                // The owner is never affected by any of it.
                assert_eq!(world.effect(human(1), 1, capability), owner_effect);
                checked += 1;
            }
        }
        assert_eq!(cells.next(), None, "twelve cells in a row");
    }
    assert_eq!(checked, 96);
}

/// root(0) ─ 1 ─ 2, account 1 allowed everything an AI can use, policy full.
fn world() -> World {
    let mut world = World::tree(&[(1, 0), (2, 1), (3, 0)]);
    world.policy(0, AiPolicy::Full);
    for capability in [VIEW, READ, EXEC, GRANT_MANAGE] {
        world.grant(user(1), 0, capability, Effect::Allow);
    }
    world
}

#[test]
fn an_emergency_stop_denies_the_ai_at_and_below_the_node_only() {
    let mut world = world();
    world.halt(1);
    for capability in [VIEW, READ, EXEC] {
        assert_eq!(
            world.effect(ai(1), 1, capability),
            Effect::Deny,
            "{capability} on the node"
        );
        assert_eq!(
            world.effect(ai(1), 2, capability),
            Effect::Deny,
            "{capability} below"
        );
        assert_eq!(
            world.effect(ai(1), 3, capability),
            Effect::Allow,
            "{capability} elsewhere"
        );
        assert_eq!(
            world.effect(human(1), 2, capability),
            Effect::Allow,
            "{capability} for the owner"
        );
    }
    let Verdict::Ai(verdict) = world.decide(ai(1), 2, EXEC).capability else {
        panic!("an AI's verdict")
    };
    assert_eq!(verdict.halted_at, Some(node(1)));
}

#[test]
fn a_capability_not_usable_by_an_ai_is_denied_whatever_the_policy() {
    let world = world();
    assert_eq!(world.effect(human(1), 1, GRANT_MANAGE), Effect::Allow);
    assert_eq!(world.effect(ai(1), 1, GRANT_MANAGE), Effect::Deny);
    let Verdict::Ai(verdict) = world.decide(ai(1), 1, GRANT_MANAGE).capability else {
        panic!("an AI's verdict")
    };
    assert!(!verdict.ai_usable);
    assert_eq!(verdict.owner.effect, Effect::Allow);
}

#[test]
fn the_nearest_policy_applies_and_no_policy_is_off() {
    let mut world = world();
    world.policy(1, AiPolicy::Read);
    assert_eq!(
        world.effect(ai(1), 3, EXEC),
        Effect::Allow,
        "the root's policy"
    );
    assert_eq!(world.effect(ai(1), 1, EXEC), Effect::Deny, "the node's own");
    assert_eq!(
        world.effect(ai(1), 2, EXEC),
        Effect::Deny,
        "inherited from the parent"
    );
    assert_eq!(world.effect(ai(1), 2, READ), Effect::Allow);
    world.policy(2, AiPolicy::Approval);
    assert_eq!(
        world.effect(ai(1), 2, EXEC),
        Effect::Approval,
        "a node may be looser than its parent"
    );

    let Verdict::Ai(verdict) = world.decide(ai(1), 2, EXEC).capability else {
        panic!("an AI's verdict")
    };
    assert_eq!(
        (verdict.policy.policy, verdict.policy.node),
        (AiPolicy::Approval, Some(node(2)))
    );

    let mut bare = World::tree(&[(1, 0)]);
    for capability in [VIEW, READ] {
        bare.grant(user(1), 0, capability, Effect::Allow);
    }
    assert_eq!(bare.effect(ai(1), 1, READ), Effect::Deny);
    let Verdict::Ai(verdict) = bare.decide(ai(1), 1, READ).capability else {
        panic!("an AI's verdict")
    };
    assert_eq!(
        (verdict.policy.policy, verdict.policy.node),
        (AiPolicy::Off, None)
    );
}

#[test]
fn a_grant_to_the_ai_narrows_and_never_widens() {
    let mut world = world();
    // Allowing the AI what its owner lacks gives it nothing.
    world.grant(ai_of(1), 0, NODE_MANAGE, Effect::Allow);
    assert_eq!(world.effect(ai(1), 1, NODE_MANAGE), Effect::Deny);
    // Nor does it lift the policy.
    world.policy(1, AiPolicy::Read);
    world.grant(ai_of(1), 1, EXEC, Effect::Allow);
    assert_eq!(world.effect(ai(1), 1, EXEC), Effect::Deny);
    // It narrows, and among the AI's own grants the nearest decides.
    world.grant(ai_of(1), 0, READ, Effect::Deny);
    assert_eq!(world.effect(ai(1), 3, READ), Effect::Deny);
    assert_eq!(world.effect(human(1), 3, READ), Effect::Allow);
    world.grant(ai_of(1), 2, READ, Effect::Allow);
    assert_eq!(world.effect(ai(1), 2, READ), Effect::Allow);
}

#[test]
fn a_grant_to_one_persons_ai_is_not_about_the_person_or_anyone_elses_ai() {
    let mut world = world();
    for capability in [VIEW, EXEC] {
        world.grant(user(2), 0, capability, Effect::Allow);
    }
    world.grant(ai_of(1), 0, EXEC, Effect::Deny);
    assert_eq!(world.effect(ai(1), 1, EXEC), Effect::Deny);
    assert_eq!(world.effect(human(1), 1, EXEC), Effect::Allow);
    assert_eq!(world.effect(ai(2), 1, EXEC), Effect::Allow);
    // And a grant to the person's AI is not a grant to the person.
    world.grant(ai_of(3), 0, VIEW, Effect::Allow);
    assert_eq!(world.effect(human(3), 1, VIEW), Effect::Deny);
}

#[test]
fn the_ai_needs_view_too() {
    let mut world = world();
    world.grant(ai_of(1), 1, VIEW, Effect::Deny);
    assert_eq!(world.effect(ai(1), 1, EXEC), Effect::Deny);
    assert_eq!(world.effect(ai(1), 2, READ), Effect::Deny);
    assert_eq!(world.effect(ai(1), 3, EXEC), Effect::Allow);
    assert_eq!(world.effect(human(1), 1, EXEC), Effect::Allow);
}

#[test]
fn the_ai_follows_its_owners_roles_and_expiries() {
    let mut world = World::tree(&[(1, 0)]);
    world.policy(0, AiPolicy::Full).member(9, 2);
    world.grant(members_of(9), 0, VIEW, Effect::Allow);
    world.grant_until(
        members_of(9),
        0,
        EXEC,
        Effect::Allow,
        Some(minutes_from_now(5)),
    );
    assert_eq!(
        world.decide_at(ai(2), 1, EXEC, minutes_from_now(4)).effect,
        Effect::Allow
    );
    assert_eq!(
        world.decide_at(ai(2), 1, EXEC, minutes_from_now(5)).effect,
        Effect::Deny
    );
    assert_eq!(
        world.effect(ai(1), 1, EXEC),
        Effect::Deny,
        "account 1 is not in the role"
    );
}
