//! A person's permissions: one test per rule of
//! `docs/decisions/0002-authorization-rules.md`.

mod common;

use common::*;
use pilottree_core::authz::{
    AccountId, Actor, AuthzError, Effect, NodeId, Request, Resolution, Snapshot, SnapshotError,
    Source, Verdict,
};
use uuid::Uuid;

/// root(0) ─ 1 ─ 2
///         └ 3
fn world() -> World {
    let mut world = World::tree(&[(1, 0), (2, 1), (3, 0)]);
    // Everyone in role 9 sees the whole tree; accounts 1 and 2 are in it.
    world.member(9, 1).member(9, 2);
    world.grant(members_of(9), 0, VIEW, Effect::Allow);
    world
}

#[test]
fn nothing_is_allowed_without_a_grant() {
    let world = World::tree(&[(1, 0)]);
    for (capability, _, _) in CAPABILITIES {
        assert_eq!(
            world.effect(human(1), 1, capability),
            Effect::Deny,
            "{capability}"
        );
    }
}

#[test]
fn a_grant_reaches_the_nodes_below() {
    let mut world = world();
    world.grant(user(1), 1, EXEC, Effect::Allow);
    assert_eq!(world.effect(human(1), 1, EXEC), Effect::Allow);
    assert_eq!(world.effect(human(1), 2, EXEC), Effect::Allow);
    assert_eq!(
        world.effect(human(1), 0, EXEC),
        Effect::Deny,
        "not the node above"
    );
    assert_eq!(
        world.effect(human(1), 3, EXEC),
        Effect::Deny,
        "not the node beside"
    );
    assert_eq!(
        world.effect(human(2), 1, EXEC),
        Effect::Deny,
        "not someone else"
    );
}

#[test]
fn the_nearest_node_decides_allow_below_deny() {
    let mut world = world();
    world.grant(user(1), 0, EXEC, Effect::Deny);
    world.grant(user(1), 1, EXEC, Effect::Allow);
    assert_eq!(world.effect(human(1), 2, EXEC), Effect::Allow);
    assert_eq!(world.effect(human(1), 3, EXEC), Effect::Deny);
}

#[test]
fn the_nearest_node_decides_deny_below_allow() {
    let mut world = world();
    world.grant(user(1), 0, EXEC, Effect::Allow);
    world.grant(user(1), 1, EXEC, Effect::Deny);
    assert_eq!(world.effect(human(1), 2, EXEC), Effect::Deny);
    assert_eq!(world.effect(human(1), 3, EXEC), Effect::Allow);
}

#[test]
fn on_one_node_the_strictest_grant_wins() {
    let mut world = world();
    world.member(8, 1);
    world.grant(user(1), 1, EXEC, Effect::Allow);
    world.grant(members_of(9), 1, EXEC, Effect::Approval);
    assert_eq!(world.effect(human(1), 1, EXEC), Effect::Approval);
    world.grant(members_of(8), 1, EXEC, Effect::Deny);
    assert_eq!(world.effect(human(1), 1, EXEC), Effect::Deny);
    assert_eq!(
        world.effect(human(2), 1, EXEC),
        Effect::Approval,
        "account 2 is not in role 8"
    );
}

/// The consequence of "the nearest node decides" that the simulation page
/// has to make visible: a role's grant further down outranks a personal
/// denial further up.
#[test]
fn a_personal_grant_and_a_roles_grant_rank_the_same() {
    let mut world = world();
    world.grant(user(1), 0, EXEC, Effect::Deny);
    world.grant(members_of(9), 2, EXEC, Effect::Allow);
    assert_eq!(world.effect(human(1), 2, EXEC), Effect::Allow);
    assert_eq!(world.effect(human(1), 1, EXEC), Effect::Deny);
}

#[test]
fn a_grant_stops_counting_at_its_expiry() {
    let mut world = world();
    world.grant(user(1), 0, EXEC, Effect::Approval);
    world.grant_until(user(1), 1, EXEC, Effect::Allow, Some(minutes_from_now(10)));
    assert_eq!(
        world
            .decide_at(human(1), 1, EXEC, minutes_from_now(9))
            .effect,
        Effect::Allow
    );
    // At the expiry itself the grant is gone, and the node above decides again.
    assert_eq!(
        world
            .decide_at(human(1), 1, EXEC, minutes_from_now(10))
            .effect,
        Effect::Approval
    );
    assert_eq!(
        world
            .decide_at(human(1), 1, EXEC, minutes_from_now(11))
            .effect,
        Effect::Approval
    );
}

#[test]
fn an_expired_denial_no_longer_denies() {
    let mut world = world();
    world.grant(user(1), 0, EXEC, Effect::Allow);
    world.grant_until(user(1), 1, EXEC, Effect::Deny, Some(minutes_from_now(-1)));
    assert_eq!(world.effect(human(1), 1, EXEC), Effect::Allow);
}

#[test]
fn every_capability_needs_view() {
    let mut world = World::tree(&[(1, 0)]);
    world.grant(user(1), 0, EXEC, Effect::Allow);
    assert_eq!(
        world.effect(human(1), 1, EXEC),
        Effect::Deny,
        "no view at all"
    );
    world.grant(user(1), 0, VIEW, Effect::Allow);
    assert_eq!(world.effect(human(1), 1, EXEC), Effect::Allow);
    world.grant(user(1), 1, VIEW, Effect::Deny);
    assert_eq!(
        world.effect(human(1), 1, EXEC),
        Effect::Deny,
        "view denied on the node itself"
    );
    assert_eq!(world.effect(human(1), 0, EXEC), Effect::Allow);
}

#[test]
fn no_capability_implies_another() {
    let mut world = world();
    world.grant(user(1), 0, EXEC, Effect::Allow);
    world.grant(user(1), 0, GRANT_MANAGE, Effect::Allow);
    assert_eq!(world.effect(human(1), 1, READ), Effect::Deny);
    assert_eq!(world.effect(human(1), 1, NODE_MANAGE), Effect::Deny);
}

#[test]
fn view_cannot_wait_for_an_approval() {
    let mut world = World::tree(&[(1, 0)]);
    world.grant(user(1), 0, VIEW, Effect::Approval);
    world.grant(user(1), 0, EXEC, Effect::Allow);
    assert_eq!(world.effect(human(1), 1, VIEW), Effect::Deny);
    assert_eq!(world.effect(human(1), 1, EXEC), Effect::Deny);
}

#[test]
fn the_decision_names_the_grants_that_decided() {
    let mut world = world();
    world.member(8, 1);
    let far = world.grant(user(1), 0, EXEC, Effect::Deny);
    let allow = world.grant(user(1), 1, EXEC, Effect::Allow);
    let first = world.grant(members_of(9), 1, EXEC, Effect::Approval);
    let second = world.grant(members_of(8), 1, EXEC, Effect::Approval);
    let decision = world.decide(human(1), 2, EXEC);
    assert_eq!(decision.effect, Effect::Approval);
    let Verdict::Human(Resolution {
        source: Source::Grants { node: at, grants },
        ..
    }) = decision.capability
    else {
        panic!("a person's verdict from grants");
    };
    assert_eq!(at, node(1));
    assert_eq!(grants, vec![first, second]);
    assert!(!grants.contains(&far) && !grants.contains(&allow));

    let view = decision.view.expect("exec depends on view");
    assert_eq!(view.effect(), Effect::Allow);

    let nothing = world.decide(human(3), 2, EXEC);
    assert_eq!(
        nothing.capability,
        Verdict::Human(Resolution {
            effect: Effect::Deny,
            source: Source::NoGrant
        })
    );
}

#[test]
fn evaluate_all_covers_every_registered_capability() {
    let mut world = world();
    world.grant(user(1), 0, EXEC, Effect::Allow);
    let all = world
        .snapshot()
        .evaluate_all(human(1), node(2), now())
        .unwrap();
    assert_eq!(all.len(), CAPABILITIES.len());
    for (key, decision) in &all {
        assert_eq!(
            decision.effect,
            world.effect(human(1), 2, key.as_str()),
            "{key}"
        );
    }
}

#[test]
fn a_question_that_cannot_be_answered_is_an_error_not_an_allowance() {
    let world = world();
    let snapshot = world.snapshot();
    let ask = |actor: Actor, node: NodeId, capability: &str| {
        snapshot.evaluate(&Request {
            actor,
            node,
            capability,
            now: now(),
        })
    };
    let nowhere = NodeId(Uuid::from_u128(1));
    let nobody = AccountId(Uuid::from_u128(2));
    assert_eq!(
        ask(human(1), nowhere, VIEW),
        Err(AuthzError::UnknownNode(nowhere))
    );
    assert_eq!(
        ask(human(1), node(1), "fly"),
        Err(AuthzError::UnknownCapability("fly".into()))
    );
    assert_eq!(
        ask(Actor::Human(nobody), node(1), VIEW),
        Err(AuthzError::UnknownAccount(nobody))
    );
    assert_eq!(
        ask(Actor::Ai { owner: nobody }, node(1), VIEW),
        Err(AuthzError::UnknownAccount(nobody))
    );
}

#[test]
fn a_snapshot_refuses_rows_that_do_not_make_a_tree() {
    let world = world();
    let build = |change: &dyn Fn(&mut pilottree_core::authz::SnapshotData)| {
        let mut data = world.data();
        change(&mut data);
        Snapshot::build(data).map(|_| ())
    };
    assert_eq!(build(&|_| {}), Ok(()));
    assert_eq!(
        build(&|data| data.nodes.clear()),
        Err(SnapshotError::NoRoot)
    );
    assert_eq!(
        build(&|data| data.nodes[1].parent = None),
        Err(SnapshotError::MultipleRoots(node(0), node(1)))
    );
    assert_eq!(
        build(&|data| data.nodes[1].parent = Some(node(77))),
        Err(SnapshotError::UnknownParent(node(1)))
    );
    // 1 → 2 → 1
    assert_eq!(
        build(&|data| data.nodes[1].parent = Some(node(2))),
        Err(SnapshotError::Cycle(node(1)))
    );
    assert_eq!(
        build(&|data| data.capabilities.retain(|def| def.key.as_str() != VIEW)),
        Err(SnapshotError::MissingCoreCapability(VIEW))
    );
    assert_eq!(
        build(&|data| data.halts.push(node(77))),
        Err(SnapshotError::HaltOnUnknownNode(node(77)))
    );
    let duplicate = world.grants[0].id;
    assert_eq!(
        build(&|data| data.grants.push(data.grants[0].clone())),
        Err(SnapshotError::DuplicateGrant(duplicate))
    );
}
